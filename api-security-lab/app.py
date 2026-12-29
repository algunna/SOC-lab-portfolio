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
ROUTES = {"case_list", "case_read", "case_note", "ai_review", "audit_read", "alerts_read", "unknown"}
BODY_LIMIT = 4096
CASE_ID = Annotated[int, Path(ge=1, le=10000)]
CASE_SEARCH = Annotated[str, Query(max_length=80)]

class Note(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    text: str = Field(min_length=1, max_length=240)

class AIRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    untrusted_text: str = Field(max_length=1000)
    mock_proposal: dict  # deliberately untrusted model-like candidate; validated by policy below

class Audit:
    def __init__(self, capacity=2048):
        self.events = deque(maxlen=capacity)
        self.dropped = 0
        self.lock = threading.Lock()

    def record(self, kind, route, actor="anonymous"):
        # Fixed server-selected metadata only: never log request body, token, search, raw URL or IP.
        assert kind in EVENT_POLICY or kind == "authorized"
        assert route in ROUTES
        assert actor == "anonymous" or actor in IDENTITIES
        event = dict(event_id="api-lab-" + uuid.uuid4().hex,
                     occurred_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                     evidence_type="synthetic_training", kind=kind, route=route, actor=actor)
        with self.lock:
            if len(self.events) == self.events.maxlen:
                self.dropped += 1
            self.events.append(event)

    def snapshot(self):
        with self.lock:
            return {"dropped": self.dropped, "events": [dict(e) for e in self.events]}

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
            self.sessions = {hashlib.sha256(token.encode()).digest(): (name, self.clock() + self.ttl)
                             for name, token in tokens.items()}
            return tokens

    def authenticate(self, headers):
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
            return session[0]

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
        actor = self.runtime.authenticate([v.decode("latin-1") for k,v in headers if k.lower() == b"authorization"])
        scope.setdefault("state", {})["actor"] = actor
        allowed, retry = self.runtime.permit(actor or "anonymous")
        if not allowed:
            self.runtime.audit.record("rate_limited", "unknown", actor or "anonymous")
            return await JSONResponse({"detail":"Rate limit reached"},status_code=429,
                                      headers={"Retry-After":str(retry)})(scope,receive,hardened_send)
        lengths = [v for k,v in headers if k.lower() == b"content-length"]
        # Check declared length before buffering. Reject malformed/ambiguous framing.
        if len(lengths) > 1 or any(not re.fullmatch(rb"[0-9]{1,12}", x) for x in lengths):
            self.runtime.audit.record("invalid_request", "unknown")
            return await JSONResponse({"detail":"Invalid request"},status_code=400)(scope,receive,hardened_send)
        if lengths and int(lengths[0]) > BODY_LIMIT:
            self.runtime.audit.record("oversized_request", "unknown")
            return await JSONResponse({"detail":"Request too large"},status_code=413)(scope,receive,hardened_send)
        if scope["method"] in ("POST", "PUT", "PATCH", "DELETE"):
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > BODY_LIMIT:
                    self.runtime.audit.record("oversized_request", "unknown")
                    return await JSONResponse({"detail":"Request too large"},status_code=413)(scope,receive,hardened_send)
                body.extend(chunk)
                if not message.get("more_body", False):
                    break
            if lengths and int(lengths[0]) != len(body):
                self.runtime.audit.record("invalid_request", "unknown")
                return await JSONResponse({"detail":"Invalid request"},status_code=400)(scope,receive,hardened_send)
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
        runtime.audit.record("invalid_request", "unknown")
        return JSONResponse({"detail":"Invalid request"},status_code=422)

    def authorize(route, role):
        def dependency(request: Request):
            actor = request.state.actor
            if actor is None:
                runtime.audit.record("auth_denied", route)
                raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate":"Bearer"})
            if IDENTITIES[actor] != role:
                runtime.audit.record("access_denied", route, actor)
                raise HTTPException(403, "Permission denied")
            return actor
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
    def cases(actor: Annotated[str, Depends(authorize("case_list","analyst"))], search: CASE_SEARCH = ""):
        # Literal substring match, not dynamic SQL and not wildcard interpretation.
        with runtime.lock:
            rows = runtime.db.execute("SELECT id,title FROM cases WHERE owner = ? AND instr(title,?) > 0 ORDER BY id",
                                      (actor,search)).fetchall() if search else runtime.db.execute(
                                      "SELECT id,title FROM cases WHERE owner = ? ORDER BY id",(actor,)).fetchall()
        runtime.audit.record("authorized","case_list",actor)
        return {"cases":[dict(row) for row in rows]}

    @app.get("/cases/{case_id}")
    def case(case_id: CASE_ID, actor: Annotated[str,Depends(authorize("case_read","analyst"))]):
        with runtime.lock:
            row = owned_case(case_id,actor,"case_read")
            row["notes"] = [n["text"] for n in runtime.db.execute(
                "SELECT text FROM notes WHERE case_id = ? ORDER BY id",(case_id,)).fetchall()]
        runtime.audit.record("authorized","case_read",actor)
        return row

    @app.post("/cases/{case_id}/notes",status_code=201)
    def note(case_id: CASE_ID, item: Note, actor: Annotated[str,Depends(authorize("case_note","analyst"))]):
        with runtime.lock:
            owned_case(case_id,actor,"case_note")
            count = runtime.db.execute("SELECT COUNT(*) FROM notes WHERE case_id = ?",(case_id,)).fetchone()[0]
            if count >= 50:
                raise HTTPException(409,"Training note capacity reached")
            runtime.db.execute("INSERT INTO notes(case_id,text) VALUES (?,?)",(case_id,item.text))
            runtime.db.commit()
        runtime.audit.record("authorized","case_note",actor)
        return {"created":True}

    @app.post("/cases/{case_id}/ai-review")
    def ai_review(case_id: CASE_ID, item: AIRequest, actor: Annotated[str,Depends(authorize("ai_review","analyst"))]):
        with runtime.lock:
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
    def audit(actor: Annotated[str,Depends(authorize("audit_read","admin"))]):
        runtime.audit.record("authorized","audit_read",actor)
        return runtime.audit.snapshot()

    @app.get("/admin/alerts")
    def alerts(actor: Annotated[str,Depends(authorize("alerts_read","admin"))]):
        runtime.audit.record("authorized","alerts_read",actor)
        data = runtime.audit.snapshot()
        return {"dropped":data["dropped"],"alerts":[r for e in data["events"] if (r:=to_contract(e)) is not None]}

    return app
