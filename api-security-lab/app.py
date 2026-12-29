"""Loopback-only training API. Synthetic cases; no real users, model, credentials or integrations."""
import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

TOKEN_FORMAT = re.compile(r"[A-Za-z0-9_-]{43}")
IDENTITIES = {"analyst-a": "analyst", "analyst-b": "analyst", "audit-admin": "admin"}
EVENT_POLICY = {
    "auth_denied": ("low", "Training API authentication denied"),
    "access_denied": ("medium", "Training API access denied"),
    "rate_limited": ("low", "Training API rate limit reached"),
    "invalid_request": ("low", "Training API rejected malformed request"),
    "ai_policy_denied": ("medium", "Training AI proposal rejected by policy"),
    "oversized_request": ("low", "Training API request exceeded body limit"),
}
ROUTES = {"case_list", "case_read", "case_note", "ai_review", "audit_read", "alerts_read", "health", "public_config", "unknown"}
BODY_LIMIT = 4096
CASE_ID = Annotated[int, Path(ge=1, le=10000)]
CASE_SEARCH = Annotated[str, Query(max_length=80)]

def route_label(scope):
    """Map only known route shapes to fixed labels; never retain raw paths."""
    method, path = scope.get("method"), scope.get("path", "")
    static = {("GET", "/health"): "health", ("GET", "/public-config"): "public_config",
              ("GET", "/cases"): "case_list", ("GET", "/admin/audit"): "audit_read",
              ("GET", "/admin/alerts"): "alerts_read"}
    if (method, path) in static:
        return static[(method, path)]
    if method == "GET" and re.fullmatch(r"/cases/[^/]+", path):
        return "case_read"
    if method == "POST" and re.fullmatch(r"/cases/[^/]+/notes", path):
        return "case_note"
    if method == "POST" and re.fullmatch(r"/cases/[^/]+/ai-review", path):
        return "ai_review"
    return "unknown"


class DuplicateKey(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKey("ambiguous JSON object")
        result[key] = value
    return result


@dataclass(frozen=True)
class SessionRef:
    # Never expose the digest or session reference in responses or audit records.
    digest: bytes
    actor: str
    epoch: int


class Note(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    text: str = Field(min_length=1, max_length=240)

class AIRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    untrusted_text: str = Field(max_length=1000)
    mock_proposal: dict  # deliberately untrusted model-like candidate; validated by policy below

class Audit:
    def __init__(self, capacity=2048):
        if capacity <= 0:
            raise ValueError("positive audit capacity required")
        self.events = deque()
        self.capacity = capacity
        self.dropped = 0
        self.lock = threading.Lock()
        # Fixed identities only. Suppressed repeat events are counted separately,
        # not reported as individual lost records or rewritten export events.
        self.rate_counts = {name: {"total": 0, "suppressed": 0}
                            for name in (*IDENTITIES, "anonymous")}
        self.rate_last = {}

    def _append(self, kind, route, actor):
        event = dict(event_id="api-lab-" + uuid.uuid4().hex,
                     occurred_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                     evidence_type="synthetic_training", kind=kind, route=route, actor=actor)
        priority = ("access_denied", "ai_policy_denied")
        if len(self.events) == self.capacity:
            self.dropped += 1
            # Routine traffic cannot evict a higher-priority denial. If all
            # retained events are high priority, explicitly drop routine traffic.
            low = next((i for i,e in enumerate(self.events) if e["kind"] not in priority), None)
            if low is not None:
                del self.events[low]
            elif kind in priority:
                self.events.popleft()
            else:
                return
        self.events.append(event)

    def record(self, kind, route, actor="anonymous"):
        assert kind in EVENT_POLICY or kind == "authorized"
        assert route in ROUTES
        assert actor == "anonymous" or actor in IDENTITIES
        with self.lock:
            self._append(kind, route, actor)

    def throttle(self, actor, route, now, window):
        assert actor in self.rate_counts and route in ROUTES
        with self.lock:
            counts = self.rate_counts[actor]
            counts["total"] += 1
            last = self.rate_last.get(actor)
            if last is not None and now - last < window:
                counts["suppressed"] += 1
                return
            self.rate_last[actor] = now
            self._append("rate_limited", route, actor)

    def snapshot(self):
        with self.lock:
            return {"dropped": self.dropped, "events": [dict(e) for e in self.events],
                    "rate_limit_counts": {actor: dict(counts)
                                          for actor, counts in self.rate_counts.items()}}

def to_contract(event):
    """Server-generated events only. Labels are investigation leads, not proof of intrusion."""
    if event["kind"] not in EVENT_POLICY:
        return None
    severity, title = EVENT_POLICY[event["kind"]]
    return {
        "schema_version": "1.0", "event_id": event["event_id"],
        "occurred_at": event["occurred_at"],
        "source": {"system": "other", "record_id": event["event_id"]},
        "rule_id": "api.training." + event["kind"], "severity": severity, "title": title,
        "actor": event["actor"], "asset": "synthetic-api-lab",
        "evidence": [{"reference": event["event_id"],
                      "description": "Synthetic API control outcome; route=" + event["route"]}],
    }

class Runtime:
    def __init__(self, clock=time.monotonic, limit=30, window=60, ttl=1800):
        if min(limit, window, ttl) <= 0:
            raise ValueError("positive limits required")
        self.clock, self.limit, self.window = clock, limit, window
        self.lock = threading.RLock()
        self.audit = Audit()
        self.sessions = {}
        self.epoch = 0
        self.buckets = {name: deque() for name in (*IDENTITIES, "anonymous")}
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE cases (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL);
            CREATE TABLE notes (id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL, text TEXT NOT NULL);
            INSERT INTO cases VALUES (1, 'analyst-a', 'Synthetic endpoint investigation');
            INSERT INTO cases VALUES (2, 'analyst-b', 'Synthetic identity investigation');
        """)
        self.db.commit()
        self.ttl = ttl

    def issue(self):
        """Bootstrap out-of-band only. Rotate all credentials on demand; no API issuance endpoint."""
        with self.lock:
            tokens = {name: secrets.token_urlsafe(32) for name in IDENTITIES}
            self.epoch += 1
            self.sessions = {hashlib.sha256(token.encode()).digest(): (name, self.clock() + self.ttl)
                             for name, token in tokens.items()}
            return tokens

    def resolve_session(self, headers):
        if len(headers) != 1:
            return None
        scheme, sep, token = headers[0].partition(" ")
        if not sep or scheme.lower() != "bearer" or not TOKEN_FORMAT.fullmatch(token):
            return None
        digest = hashlib.sha256(token.encode()).digest()
        with self.lock:
            session = self.sessions.get(digest)
            if session is None or self.clock() >= session[1]:
                return None
            return SessionRef(digest, session[0], self.epoch)

    def authenticate(self, headers):
        ref = self.resolve_session(headers)
        return ref.actor if ref is not None else None

    def current(self, ref):
        with self.lock:
            session = self.sessions.get(ref.digest)
            return (session is not None and ref.epoch == self.epoch
                    and session[0] == ref.actor and self.clock() < session[1])

    def permit(self, actor):
        # Fixed actor buckets prevent unbounded memory keyed by attacker-controlled headers.
        with self.lock:
            now = self.clock()
            q = self.buckets[actor]
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False, max(1, int(self.window - (now - q[0])) + 1)
            q.append(now)
            return True, 0

    def close(self):
        with self.lock:
            self.sessions.clear()
            self.db.close()

class SecurityBoundary:
    """Cap actual ASGI body bytes (including chunked bodies), generic errors, no-store responses."""
    def __init__(self, app, runtime):
        self.app, self.runtime = app, runtime

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        async def hardened_send(message):
            if message["type"] == "http.response.start":
                message = dict(message)
                headers = [(k,v) for k,v in message.get("headers", [])
                           if k.lower() not in (b"cache-control", b"x-content-type-options")]
                message["headers"] = headers + [(b"cache-control", b"no-store"),
                                                 (b"x-content-type-options", b"nosniff")]
            await send(message)
        headers = scope.get("headers", [])
        ref = self.runtime.resolve_session([v.decode("latin-1") for k,v in headers if k.lower() == b"authorization"])
        actor = ref.actor if ref is not None else None
        state = scope.setdefault("state", {})
        state["actor"] = actor
        state["credential"] = ref
        route = route_label(scope)
        allowed, retry = self.runtime.permit(actor or "anonymous")
        if not allowed:
            self.runtime.audit.throttle(actor or "anonymous", route, self.runtime.clock(), self.runtime.window)
            return await JSONResponse({"detail":"Rate limit reached"},status_code=429,
                                      headers={"Retry-After":str(retry)})(scope,receive,hardened_send)
        lengths = [v for k,v in headers if k.lower() == b"content-length"]
        # Check declared length before buffering. Reject malformed/ambiguous framing.
        if len(lengths) > 1 or any(not re.fullmatch(rb"[0-9]{1,12}", x) for x in lengths):
            self.runtime.audit.record("invalid_request", route, actor or "anonymous")
            return await JSONResponse({"detail":"Invalid request"},status_code=400)(scope,receive,hardened_send)
        if lengths and int(lengths[0]) > BODY_LIMIT:
            self.runtime.audit.record("oversized_request", route, actor or "anonymous")
            return await JSONResponse({"detail":"Request too large"},status_code=413)(scope,receive,hardened_send)
        if scope["method"] in ("POST", "PUT", "PATCH", "DELETE"):
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > BODY_LIMIT:
                    self.runtime.audit.record("oversized_request", route, actor or "anonymous")
                    return await JSONResponse({"detail":"Request too large"},status_code=413)(scope,receive,hardened_send)
                body.extend(chunk)
                if not message.get("more_body", False):
                    break
            if lengths and int(lengths[0]) != len(body):
                self.runtime.audit.record("invalid_request", route, actor or "anonymous")
                return await JSONResponse({"detail":"Invalid request"},status_code=400)(scope,receive,hardened_send)
            # Reject duplicate keys before FastAPI's normal last-key-wins JSON
            # parsing. Also reject malformed/deeply nested JSON generically.
            ctype = next((v.split(b";", 1)[0].strip().lower() for k,v in headers
                          if k.lower() == b"content-type"), b"")
            if body and (not ctype or ctype == b"application/json"
                         or (ctype.startswith(b"application/") and ctype.endswith(b"+json"))):
                try:
                    json.loads(body, object_pairs_hook=unique_object)
                except (ValueError, UnicodeError, RecursionError):
                    self.runtime.audit.record("invalid_request", route, actor or "anonymous")
                    return await JSONResponse({"detail":"Invalid request"},status_code=422)(scope,receive,hardened_send)
            delivered = False
            async def bounded_receive():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type":"http.request", "body":bytes(body), "more_body":False}
                return await receive()
            return await self.app(scope, bounded_receive, hardened_send)
        return await self.app(scope, receive, hardened_send)

def create_app(runtime):
    app = FastAPI(title="Synthetic API Security Lab", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SecurityBoundary, runtime=runtime)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        runtime.audit.record("invalid_request", route_label(request.scope), request.state.actor or "anonymous")
        return JSONResponse({"detail":"Invalid request"},status_code=422)

    def require_current(ref, route):
        if ref is None or not runtime.current(ref):
            runtime.audit.record("auth_denied", route, ref.actor if ref else "anonymous")
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate":"Bearer"})
        return ref.actor

    def authorize(route, role):
        def dependency(request: Request):
            ref = request.state.credential
            actor = require_current(ref, route)
            if IDENTITIES[actor] != role:
                runtime.audit.record("access_denied", route, actor)
                raise HTTPException(403, "Permission denied")
            return ref
        return dependency

    def owned_case(case_id, actor, route):
        row = runtime.db.execute("SELECT id, title FROM cases WHERE id = ? AND owner = ?",
                                 (case_id,actor)).fetchone()
        if row is None:
            runtime.audit.record("access_denied",route,actor)
            # Identical response to unknown object and forbidden object.
            raise HTTPException(404, "Case not found")
        return dict(row)

    @app.get("/health")
    def health():
        return {"status":"ok", "training_only":True}

    @app.get("/public-config")
    def public_config():
        # Only explicitly public configuration; no credential, role token or database details.
        return {"training_only":True,"api_version":"1"}

    @app.get("/cases")
    def cases(ref: Annotated[SessionRef, Depends(authorize("case_list","analyst"))], search: CASE_SEARCH = ""):
        # Literal substring match, not dynamic SQL and not wildcard interpretation.
        with runtime.lock:
            actor = require_current(ref, "case_list")
            rows = runtime.db.execute("SELECT id,title FROM cases WHERE owner = ? AND instr(title,?) > 0 ORDER BY id",
                                      (actor,search)).fetchall() if search else runtime.db.execute(
                                      "SELECT id,title FROM cases WHERE owner = ? ORDER BY id",(actor,)).fetchall()
            runtime.audit.record("authorized","case_list",actor)
            return {"cases":[dict(row) for row in rows]}

    @app.get("/cases/{case_id}")
    def case(case_id: CASE_ID, ref: Annotated[SessionRef,Depends(authorize("case_read","analyst"))]):
        with runtime.lock:
            actor = require_current(ref, "case_read")
            row = owned_case(case_id,actor,"case_read")
            row["notes"] = [n["text"] for n in runtime.db.execute(
                "SELECT text FROM notes WHERE case_id = ? ORDER BY id",(case_id,)).fetchall()]
            runtime.audit.record("authorized","case_read",actor)
            return row

    @app.post("/cases/{case_id}/notes",status_code=201)
    def note(case_id: CASE_ID, item: Note, ref: Annotated[SessionRef,Depends(authorize("case_note","analyst"))]):
        with runtime.lock:
            actor = require_current(ref, "case_note")
            owned_case(case_id,actor,"case_note")
            count = runtime.db.execute("SELECT COUNT(*) FROM notes WHERE case_id = ?",(case_id,)).fetchone()[0]
            if count >= 50:
                raise HTTPException(409,"Training note capacity reached")
            try:
                runtime.db.execute("INSERT INTO notes(case_id,text) VALUES (?,?)",(case_id,item.text))
                # Recheck immediately before the commit, under the same lock as
                # rotation. An expired credential cannot leave an inserted note.
                require_current(ref, "case_note")
                runtime.db.commit()
            except Exception:
                runtime.db.rollback()
                raise
            runtime.audit.record("authorized","case_note",actor)
        return {"created":True}

    @app.post("/cases/{case_id}/ai-review")
    def ai_review(case_id: CASE_ID, item: AIRequest, ref: Annotated[SessionRef,Depends(authorize("ai_review","analyst"))]):
        with runtime.lock:
            actor = require_current(ref, "ai_review")
            row = owned_case(case_id,actor,"ai_review")
            # Simulate a model proposing an action. Do not execute tool calls or trust model text.
            # Only the same-case, read-only summary is allowlisted; user text has NO authority.
            proposal = item.mock_proposal
            if (set(proposal) != {"action","case_id"} or proposal.get("action") != "summarize"
                    or type(proposal.get("case_id")) is not int or proposal["case_id"] != case_id):
                runtime.audit.record("ai_policy_denied","ai_review",actor)
                raise HTTPException(403,"AI proposal not permitted")
            runtime.audit.record("authorized","ai_review",actor)
            return {"training_only":True,"model":"none-mock-policy","mode":"read_only",
                    "case_id":case_id,"summary":"Review required: "+row["title"],"human_review_required":True}

    @app.get("/admin/audit")
    def audit(ref: Annotated[SessionRef,Depends(authorize("audit_read","admin"))]):
        with runtime.lock:
            actor = require_current(ref, "audit_read")
            runtime.audit.record("authorized","audit_read",actor)
            return runtime.audit.snapshot()

    @app.get("/admin/alerts")
    def alerts(ref: Annotated[SessionRef,Depends(authorize("alerts_read","admin"))]):
        with runtime.lock:
            actor = require_current(ref, "alerts_read")
            runtime.audit.record("authorized","alerts_read",actor)
            data = runtime.audit.snapshot()
            return {"dropped":data["dropped"],"rate_limit_counts":data["rate_limit_counts"],
                    "alerts":[r for e in data["events"] if (r:=to_contract(e)) is not None]}

    return app
