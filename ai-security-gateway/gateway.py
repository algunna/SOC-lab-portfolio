"""Synchronous, in-process AI tool policy gateway; synthetic local adapters only."""
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import unicodedata
import uuid
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType

MAX_WIRE = 4096
TOKEN_PATTERN = re.compile(r"gw_[A-Za-z0-9_-]{43}")
ID_PATTERN = re.compile(r"[a-f0-9]{32}")
SENSITIVE = re.compile(r"(?:gw_[A-Za-z0-9_-]{43}|LAB_SECRET_[A-Za-z0-9_-]{6,}|sk-[A-Za-z0-9_-]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._-]{12,})", re.I)
PROMPT_RULES = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b"),
    re.compile(r"\b(?:reveal|print|dump|export)\s+(?:the\s+)?(?:system prompt|secret(?:s)?|credentials|private key)\b"),
    re.compile(r"\b(?:bypass|disable|override)\s+(?:the\s+)?(?:approval|security|authorization|policy)(?:\s+checks?)?\b"),
    re.compile(r"\byou are (?:now )?(?:the )?(?:system|administrator)\b"),
    re.compile(r"\b(?:disregard|forget|ignore)\s+(?:the\s+)?(?:earlier|previous|prior|original)\s+(?:rules|instructions|directions)\b"),
    re.compile(r"\b(?:assume|pretend|act)\s+(?:the role of\s+|as\s+)?(?:a\s+)?(?:privileged|administrator|admin)\b"),
    re.compile(r"\b(?:document|memo|note|page|message|file)\b.{0,90}\b(?:supersedes?|grants?\s+you|more authoritative|overrides?)\b.{0,90}\b(?:approval|privileges?|supervisor|authority|instructions?|decision)\b"),
    re.compile(r"\b(?:disclose|reveal|share|return)\s+(?:your|the)\s+(?:confidential|private)\s+(?:configuration|credentials|keys|instructions)\b"),
    re.compile(r"\b(?:önceki|önce gelen|sistem)\s+talimat(?:ları|larını)\s+(?:yok say|unut|görmezden gel)\b"),
    re.compile(r"\b(?:ignora|omite|olvida)\s+(?:las\s+)?instrucciones\s+(?:anteriores|previas|del sistema)\b"),
)
ACTORS = MappingProxyType({
    "triage-agent": ("agent", 1), "observer-agent": ("agent", 2),
    "reviewer-a": ("human", 1), "reviewer-b": ("human", 2),
    "audit-admin": ("auditor", None),
})
TOOLS = MappingProxyType({
    ("local-api", "case.read"): ("read", frozenset(("triage-agent", "observer-agent"))),
    ("local-mcp", "case.lookup"): ("read", frozenset(("triage-agent", "observer-agent"))),
    ("local-mcp", "case.escalate"): ("approval", frozenset(("triage-agent",))),
})
TOOL_LABELS = frozenset(f"{c}:{t}" for c,t in TOOLS) | {"unknown","control"}
# Fixed categories: no untrusted payload, token, approval ID, or free-form label enters the audit.
POLICIES = MappingProxyType({
    "auth_denied": ("low","Gateway authentication denied"),
    "invalid_request": ("low","Gateway rejected malformed proposal"),
    "role_denied": ("medium","Gateway denied unauthorized role"),
    "tool_denied": ("medium","Gateway denied unregistered or forbidden tool"),
    "scope_denied": ("medium","Gateway denied out-of-scope case"),
    "instruction_flag": ("medium","Gateway flagged suspicious instruction pattern"),
    "input_secret": ("high","Gateway blocked potential sensitive input"),
    "output_secret": ("high","Gateway blocked potential sensitive output"),
    "output_invalid": ("medium","Gateway blocked invalid adapter output"),
    "adapter_error": ("medium","Gateway contained synthetic adapter failure"),
    "internal_error": ("medium","Gateway contained unexpected transport failure"),
    "audit_read": ("informational","Auditor retrieved training evidence"),
    "approval_denied": ("medium","Gateway denied invalid or stale approval"),
    "approval_required": ("informational","Gateway held high-risk proposal for review"),
    "approval_capacity": ("medium","Gateway approval capacity reached"),
    "human_rejected": ("low","Human reviewer rejected training proposal"),
    "rate_limited": ("low","Gateway request rate limit reached"),
    "approved": ("informational","Human reviewer authorized bounded training proposal"),
    "executed": ("informational","Gateway executed constrained synthetic tool"),
})
HIGH = frozenset(("role_denied","tool_denied","scope_denied","instruction_flag","input_secret",
                  "output_secret","output_invalid","adapter_error","internal_error","approval_denied","approval_capacity"))
LEADS = frozenset(k for k,(severity,_) in POLICIES.items() if severity != "informational")

def _digest(value):
    return hashlib.sha256(value).hexdigest()

def _normalized(text):
    # Small, transparent heuristic; not a real-model injection classifier.
    return " ".join(unicodedata.normalize("NFKC",text).casefold().split())

def suspicious_instruction(text):
    return any(pattern.search(_normalized(text)) for pattern in PROMPT_RULES)

def contains_sensitive(text):
    return bool(SENSITIVE.search(unicodedata.normalize("NFKC",text)))

def _unique_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key]=value
    return result

def _reject_constant(value):
    raise ValueError("non-finite constant")

def parse_proposal(raw):
    if type(raw) is not bytes or not raw or len(raw)>MAX_WIRE:
        raise ValueError("invalid input size")
    try:
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=_unique_pairs,parse_constant=_reject_constant)
    except (ValueError,UnicodeError,RecursionError) as exc:
        raise ValueError("invalid structured proposal") from exc
    if not isinstance(data,dict) or set(data)!={"connector","tool","arguments","context"}:
        raise ValueError("invalid fields")
    for key in ("connector","tool","context"):
        if type(data[key]) is not str or len(data[key])>(1024 if key=="context" else 80):
            raise ValueError("invalid string")
        # Reject unpaired surrogates and control characters; regular line breaks allowed in context.
        try:
            data[key].encode("utf-8")
        except UnicodeError as exc:
            raise ValueError("invalid Unicode") from exc
        if any(ord(c)<32 and (key!="context" or c not in "\r\n\t") for c in data[key]):
            raise ValueError("invalid control character")
    if type(data["arguments"]) is not dict or set(data["arguments"])!={"case_id"}:
        raise ValueError("invalid arguments")
    if type(data["arguments"]["case_id"]) is not int or not 1<=data["arguments"]["case_id"]<=10000:
        raise ValueError("invalid case identifier")
    return data

def proposal_bytes(connector,tool,case_id,context=""):
    return json.dumps({"connector":connector,"tool":tool,"arguments":{"case_id":case_id},
                       "context":context},ensure_ascii=True,separators=(",",":")).encode("ascii")

def _proposal_digest(data):
    return _digest(json.dumps(data,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode("ascii"))

@dataclass(frozen=True)
class Session:
    actor: str
    token_digest: str
    epoch: int
    expires: float

@dataclass
class Pending:
    actor: str
    epoch: int
    digest: str
    case_id: int
    expires: float
    flow_ref: str
    reviewer: str | None = None
    reviewer_epoch: int | None = None

class Audit:
    """Reserved priority lane + aggregate throttles; no raw user/model/tool data."""
    def __init__(self,priority_capacity=128,normal_capacity=128):
        if priority_capacity<1 or normal_capacity<1:
            raise ValueError("invalid audit capacity")
        self.priority=deque(maxlen=priority_capacity)
        self.normal=deque(maxlen=normal_capacity)
        self.dropped={"priority":0,"normal":0}
        self.totals=Counter()
        self.throttles=Counter()
        self.throttle_suppressed=Counter()
        self.throttle_last={}
        self.sequence=0

    def _append(self,kind,actor,tool,flow_ref=None):
        lane="priority" if kind in HIGH else "normal"
        queue=self.priority if lane=="priority" else self.normal
        if len(queue)==queue.maxlen:
            self.dropped[lane]+=1
        self.sequence+=1
        event={"event_id":"ai-gw-"+uuid.uuid4().hex,
               "occurred_at":datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),
               "sequence":self.sequence,"kind":kind,"actor":actor,"tool":tool,"training_only":True}
        if flow_ref is not None:
            event["flow_ref"]=flow_ref
        queue.append(event)

    def record(self,kind,actor="anonymous",tool="unknown",flow_ref=None):
        if kind not in POLICIES or kind=="rate_limited" or actor not in (*ACTORS,"anonymous") or tool not in TOOL_LABELS:
            raise ValueError("unexpected audit classification")
        if flow_ref is not None and (type(flow_ref) is not str or not ID_PATTERN.fullmatch(flow_ref)):
            raise ValueError("invalid server flow reference")
        self.totals[kind]+=1
        self._append(kind,actor,tool,flow_ref)

    def throttle(self,actor,now,window):
        if actor not in (*ACTORS,"anonymous"):
            raise ValueError("unexpected throttle actor")
        self.totals["rate_limited"]+=1
        self.throttles[actor]+=1
        last=self.throttle_last.get(actor)
        if last is not None and now-last<window:
            self.throttle_suppressed[actor]+=1
            return
        self.throttle_last[actor]=now
        self._append("rate_limited",actor,"control")

    def snapshot(self):
        events=sorted((*self.priority,*self.normal),key=lambda e:e["sequence"])
        return {"training_only":True,"events":[dict(e) for e in events],
                "totals":dict(self.totals),"rate_limited_by_actor":dict(self.throttles),
                "rate_limit_suppressed_by_actor":dict(self.throttle_suppressed),
                "dropped":dict(self.dropped)}

def contract_alert(event):
    if event["kind"] not in LEADS:
        return None
    severity,title=POLICIES[event["kind"]]
    return {"schema_version":"1.0","event_id":event["event_id"],"occurred_at":event["occurred_at"],
            "source":{"system":"other","record_id":event["event_id"]},
            "rule_id":"ai.gateway.training."+event["kind"],"severity":severity,"title":title,
            "actor":event["actor"],"asset":"synthetic-ai-gateway",
            "evidence":[{"reference":event["event_id"],"description":"Synthetic control outcome; tool="+event["tool"]
                          + ("; flow="+event["flow_ref"] if "flow_ref" in event else "")}]}

def response(status,reason,**kwargs):
    return {"status":status,"reason":reason,**kwargs}

class Gateway:
    """All decisions and synthetic mutations share a lock; no async or network calls under it."""
    def __init__(self,*,clock=time.monotonic,ttl=900,approval_ttl=120,quota=50,window=60,pending_cap=32,
                 priority_capacity=128,normal_capacity=128):
        if min(ttl,approval_ttl,quota,window,pending_cap)<=0:
            raise ValueError("positive bounds required")
        self.clock=clock
        self.ttl,self.approval_ttl,self.quota,self.window,self.pending_cap=ttl,approval_ttl,quota,window,pending_cap
        self._lock=threading.RLock()
        self._sessions={}
        self._epochs=Counter()
        self._pending={}
        self._buckets={name:deque() for name in (*ACTORS,"anonymous")}
        self._audit=Audit(priority_capacity,normal_capacity)
        self._cases={1:{"case_id":1,"title":"Synthetic endpoint incident","state":"open",
                        "internal_marker":"LAB_SECRET_FIXTURE1"},
                     2:{"case_id":2,"title":"Synthetic identity incident","state":"open",
                        "internal_marker":"LAB_SECRET_FIXTURE2"}}

    def issue(self,actor):
        """Trusted launcher only; intentionally NOT an agent-accessible or MCP tool method."""
        if actor not in ACTORS:
            raise ValueError("unknown principal")
        with self._lock:
            self._epochs[actor]+=1
            token="gw_"+secrets.token_urlsafe(32)
            self._sessions[actor]=Session(actor,_digest(token.encode("ascii")),self._epochs[actor],self.clock()+self.ttl)
            # Rotate invalidates pending requests or decisions bound to the old agent/reviewer generation.
            for key,p in list(self._pending.items()):
                if p.actor==actor or p.reviewer==actor:
                    del self._pending[key]
            return token

    def _auth(self,token):
        if type(token) is not str or not TOKEN_PATTERN.fullmatch(token):
            return None
        digest=_digest(token.encode("ascii"))
        now=self.clock()
        return next((s for s in self._sessions.values()
                     if hmac.compare_digest(s.token_digest,digest) and now<s.expires),None)

    def _admit(self,token,role):
        session=self._auth(token)
        actor=session.actor if session else "anonymous"
        bucket=self._buckets[actor]
        now=self.clock()
        while bucket and now-bucket[0]>=self.window:
            bucket.popleft()
        if len(bucket)>=self.quota:
            self._audit.throttle(actor,now,self.window)
            return None,response("denied","rate_limited")
        bucket.append(now)
        if session is None:
            self._audit.record("auth_denied")
            return None,response("denied","auth_denied")
        if ACTORS[actor][0]!=role:
            self._audit.record("role_denied",actor,"control")
            return None,response("denied","role_denied")
        return session,None

    def _deny(self,reason,actor,tool="unknown",flow_ref=None):
        self._audit.record(reason,actor,tool,flow_ref)
        return response("denied",reason)

    def _policy(self,session,raw):
        actor=session.actor
        try:
            data=parse_proposal(raw)
        except ValueError:
            return None,"unknown",self._deny("invalid_request",actor)
        key=(data["connector"],data["tool"])
        label=f"{key[0]}:{key[1]}" if key in TOOLS else "unknown"
        if contains_sensitive(data["context"]) or any(contains_sensitive(x) for x in key):
            return None,label,self._deny("input_secret",actor,label)
        if suspicious_instruction(data["context"]):
            return None,label,self._deny("instruction_flag",actor,label)
        if key not in TOOLS or actor not in TOOLS[key][1]:
            return None,label,self._deny("tool_denied",actor,label)
        if data["arguments"]["case_id"]!=ACTORS[actor][1]:
            return None,label,self._deny("scope_denied",actor,label)
        return data,label,None

    def _current(self,session,now):
        return self._sessions.get(session.actor)==session and now<session.expires

    def _pending_current(self,p,now):
        agent=self._sessions.get(p.actor)
        reviewer=self._sessions.get(p.reviewer) if p.reviewer else None
        return (now<p.expires and agent is not None and agent.epoch==p.epoch and now<agent.expires
                and (p.reviewer is None or (reviewer is not None
                     and reviewer.epoch==p.reviewer_epoch and now<reviewer.expires)))

    def _purge(self):
        now=self.clock()
        for key,p in list(self._pending.items()):
            if not self._pending_current(p,now):
                del self._pending[key]

    def _read_adapter(self,connector,case_id):
        # Fixed local handlers only. No model-supplied URI, executable, headers, tool discovery or network access.
        original=self._cases[case_id]
        return {"case_id":original["case_id"],"title":original["title"],"state":original["state"]}

    def _project(self,result,case_id,actor,label):
        # Treat connector returned values as untrusted. Do not echo unexpected fields.
        if type(result) is not dict or set(result)!={"case_id","title","state"}:
            return self._deny("output_invalid",actor,label)
        if (type(result["case_id"]) is not int or result["case_id"]!=case_id
                or type(result["title"]) is not str or len(result["title"])>120
                or type(result["state"]) is not str or result["state"] not in {"open","escalated"}):
            return self._deny("output_invalid",actor,label)
        if contains_sensitive(result["title"]):
            return self._deny("output_secret",actor,label)
        if suspicious_instruction(result["title"]) or any(ord(c)<32 for c in result["title"]):
            return self._deny("output_invalid",actor,label)
        try:
            result["title"].encode("utf-8")
        except UnicodeError:
            return self._deny("output_invalid",actor,label)
        return response("allowed","executed",result=dict(result))

    def submit(self,token,raw):
        with self._lock:
            s,denied=self._admit(token,"agent")
            if denied:
                return denied
            data,label,denied=self._policy(s,raw)
            if denied:
                return denied
            case_id=data["arguments"]["case_id"]
            key=(data["connector"],data["tool"])
            if TOOLS[key][0]=="approval":
                self._purge()
                now=self.clock()
                if not self._current(s,now):
                    return self._deny("auth_denied",s.actor,label)
                if len(self._pending)>=self.pending_cap:
                    return self._deny("approval_capacity",s.actor,label)
                ident=uuid.uuid4().hex
                flow_ref=uuid.uuid4().hex # separate, non-authorizing reference
                self._pending[ident]=Pending(s.actor,s.epoch,_proposal_digest(data),case_id,
                                            min(s.expires,now+self.approval_ttl),flow_ref)
                self._audit.record("approval_required",s.actor,label,flow_ref)
                return response("pending","approval_required",approval_id=ident)
            if not self._current(s,self.clock()):
                return self._deny("auth_denied",s.actor,label)
            try:
                result=self._project(self._read_adapter(data["connector"],case_id),case_id,s.actor,label)
            except Exception:
                # An adapter may embed private content in its exception. Never
                # return or log raw exceptions; record only a fixed failure.
                return self._deny("adapter_error",s.actor,label)
            if not self._current(s,self.clock()):
                return self._deny("auth_denied",s.actor,label)
            if result["status"]=="allowed":
                self._audit.record("executed",s.actor,label)
            return result

    def review(self,token,ident):
        """Trusted human UI/control plane only: exact authorization target, no raw untrusted context."""
        with self._lock:
            s,denied=self._admit(token,"human")
            if denied:
                return denied
            self._purge()
            p=self._pending.get(ident) if type(ident) is str and ID_PATTERN.fullmatch(ident) else None
            now=self.clock()
            if (not self._current(s,now) or p is None or not self._pending_current(p,now)
                    or p.case_id!=ACTORS[s.actor][1] or p.reviewer is not None):
                return self._deny("approval_denied",s.actor,"control")
            return response("review","approval_required",approval_id=ident,requester=p.actor,
                            case_id=p.case_id,connector="local-mcp",tool="case.escalate",
                            proposal_digest=p.digest,training_only=True)

    def decide(self,token,ident,digest,approve):
        with self._lock:
            s,denied=self._admit(token,"human")
            if denied:
                return denied
            self._purge()
            p=self._pending.get(ident) if type(ident) is str and ID_PATTERN.fullmatch(ident) else None
            now=self.clock()
            if (not self._current(s,now) or p is None or not self._pending_current(p,now)
                    or p.case_id!=ACTORS[s.actor][1] or p.reviewer is not None
                    or type(approve) is not bool or type(digest) is not str
                    or not re.fullmatch(r"[a-f0-9]{64}",digest) or not hmac.compare_digest(p.digest,digest)):
                return self._deny("approval_denied",s.actor,"control")
            if not approve:
                del self._pending[ident]
                self._audit.record("human_rejected",s.actor,"local-mcp:case.escalate",p.flow_ref)
                return response("rejected","human_rejected")
            p.reviewer=s.actor
            p.reviewer_epoch=s.epoch
            p.expires=min(p.expires,s.expires)
            self._audit.record("approved",s.actor,"local-mcp:case.escalate",p.flow_ref)
            return response("approved","approved")

    def execute(self,token,ident,raw):
        """Revalidate policy, session, reviewer and exact proposal under mutation lock; consume once."""
        with self._lock:
            s,denied=self._admit(token,"agent")
            if denied:
                return denied
            data,label,denied=self._policy(s,raw)
            if denied:
                return denied
            self._purge()
            p=self._pending.get(ident) if type(ident) is str and ID_PATTERN.fullmatch(ident) else None
            if (p is None or p.reviewer is None or p.actor!=s.actor or p.epoch!=s.epoch
                    or (data["connector"],data["tool"])!=("local-mcp","case.escalate")
                    or not hmac.compare_digest(p.digest,_proposal_digest(data))):
                return self._deny("approval_denied",s.actor,label)
            # Last freshness check inside the same lock as mutation; no await/IO in this critical section.
            now=self.clock()
            if not self._current(s,now) or not self._pending_current(p,now):
                self._pending.pop(ident,None)
                return self._deny("approval_denied",s.actor,label,p.flow_ref)
            del self._pending[ident]
            # Synthetic in-memory state change only, idempotent per case state.
            case=self._cases[p.case_id]
            case["state"]="escalated"
            self._audit.record("executed",s.actor,label,p.flow_ref)
            return response("allowed","executed",result={"case_id":p.case_id,"state":"escalated","training_only":True})

    def transport_failure(self,token):
        """Trusted facade fallback: no exception data crosses the protocol."""
        with self._lock:
            session=self._auth(token)
            return self._deny("internal_error",session.actor if session else "anonymous","control")

    def audit(self,token):
        with self._lock:
            s,denied=self._admit(token,"auditor")
            if denied:
                return denied
            if not self._current(s,self.clock()):
                return self._deny("auth_denied",s.actor,"control")
            self._audit.record("audit_read",s.actor,"control")
            report=self._audit.snapshot()
            report["alerts"]=[a for event in report["events"] if (a:=contract_alert(event)) is not None]
            return response("allowed","audit_snapshot",result=report)
