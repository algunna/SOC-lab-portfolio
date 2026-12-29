"""Regressions for HERMES's five findings; no external systems or tokens."""
import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app import Audit, Runtime, create_app
from check_lock import compare, read_lock


def scope(path, method, headers):
    return {"type": "http", "asgi": {"version":"3.0", "spec_version":"2.3"},
            "http_version":"1.1", "method":method, "scheme":"http",
            "path":path, "raw_path":path.encode(), "query_string":b"",
            "root_path":"", "headers":headers, "client":("127.0.0.1",12345),
            "server":("127.0.0.1",8766)}


class InFlight(unittest.IsolatedAsyncioTestCase):
    async def check_stale(self, mode):
        now = [100.0]
        rt = Runtime(clock=lambda:now[0], ttl=10)
        self.addCleanup(rt.close)
        token = rt.issue()["analyst-a"]
        app = create_app(rt)
        body = b'{"text":"synthetic in-flight note"}'
        request = scope("/cases/1/notes","POST",[
            (b"authorization", ("Bearer "+token).encode()),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode())])
        received = False
        sent = []
        async def receive():
            nonlocal received
            if received:
                return {"type":"http.disconnect"}
            received = True
            if mode == "expiry":
                now[0] += 10
            else:
                rt.issue()
            return {"type":"http.request", "body":body, "more_body":False}
        async def send(message):
            sent.append(message)
        await app(request, receive, send)
        self.assertEqual(next(m["status"] for m in sent if m["type"]=="http.response.start"), 401)
        self.assertEqual(rt.db.execute("SELECT count(*) FROM notes").fetchone()[0], 0)
        self.assertIsNone(rt.authenticate(["Bearer "+token]))

    async def test_expired_while_receiving_body(self):
        await self.check_stale("expiry")

    async def test_rotated_while_receiving_body(self):
        await self.check_stale("rotation")

    async def test_rate_limit_flood_preserves_policy_denial_and_counts(self):
        rt = Runtime(clock=lambda:100.0, limit=30, window=60)
        self.addCleanup(rt.close)
        tokens = rt.issue()
        app = create_app(rt)
        with TestClient(app) as client:
            r = client.post("/cases/1/ai-review",
                headers={"Authorization":"Bearer "+tokens["analyst-a"]}, json={
                    "untrusted_text":"synthetic","mock_proposal":{"action":"denied_demo","case_id":1}})
            self.assertEqual(r.status_code,403)
        denial = rt.audit.snapshot()["events"][-1]["event_id"]
        statuses=[]
        async def receive():
            return {"type":"http.request","body":b"", "more_body":False}
        async def send(message):
            if message["type"]=="http.response.start":
                statuses.append(message["status"])
        for _ in range(2200):
            await app(scope("/health","GET",[]),receive,send)
        self.assertEqual(statuses.count(429),2170)
        with TestClient(app) as client:
            data=client.get("/admin/alerts",headers={"Authorization":"Bearer "+tokens["audit-admin"]}).json()
        self.assertEqual(data["dropped"],0)
        self.assertEqual(data["rate_limit_counts"]["anonymous"],{"total":2170,"suppressed":2169})
        self.assertTrue(any(e["event_id"]==denial for e in data["alerts"]))
        self.assertEqual(sum(e["rule_id"]=="api.training.rate_limited" for e in data["alerts"]),1)


class Controls(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.rt=Runtime(clock=lambda:self.now, limit=100, ttl=10)
        self.addCleanup(self.rt.close)
        self.tokens=self.rt.issue()
        self.client=TestClient(create_app(self.rt))
        self.addCleanup(self.client.close)
        self.h={"Authorization":"Bearer "+self.tokens["analyst-a"],"Content-Type":"application/json"}

    def test_expiry_between_insert_and_commit_rolls_back(self):
        def expire_on_insert(statement):
            if statement.startswith("INSERT INTO notes"):
                self.now += 10
        self.rt.db.set_trace_callback(expire_on_insert)
        self.assertEqual(self.client.post("/cases/1/notes",headers=self.h,json={"text":"fixture"}).status_code,401)
        self.assertEqual(self.rt.db.execute("SELECT count(*) FROM notes").fetchone()[0],0)

    def test_rotation_between_dependency_and_snapshot_denies_read(self):
        current = self.rt.current
        for path, actor in (("/cases", "analyst-a"), ("/cases/1", "analyst-a"),
                           ("/admin/audit", "audit-admin"), ("/admin/alerts", "audit-admin")):
            token = self.rt.issue()[actor]
            calls = 0
            def rotate_for_handler(ref):
                nonlocal calls
                calls += 1
                if calls == 2:
                    self.rt.issue()
                return current(ref)
            with patch.object(self.rt, "current", side_effect=rotate_for_handler):
                result = self.client.get(path, headers={"Authorization":"Bearer "+token})
            self.assertEqual(result.status_code,401)
            self.assertEqual(calls,2)

    def test_previous_commit_remains_after_rotation(self):
        self.assertEqual(self.client.post("/cases/1/notes",headers=self.h,json={"text":"fixture"}).status_code,201)
        self.rt.issue()
        self.assertEqual(self.client.get("/cases/1",headers=self.h).status_code,401)
        self.assertEqual(self.rt.db.execute("SELECT count(*) FROM notes").fetchone()[0],1)

    def test_validation_attribution_is_fixed_and_secret_safe(self):
        marker = "not-for-audit"
        for path, body, headers, actor, route, expected in [
            ("/cases/1/notes",b'{"text":',self.h,"analyst-a","case_note",422),
            ("/cases/1/notes",b'{"text":',{"Content-Type":"application/json"},"anonymous","case_note",422),
            ("/cases/1/notes",b'x'*4097,self.h,"analyst-a","case_note",413),
            ("/cases/"+marker,None,self.h,"analyst-a","case_read",422)]:
            r=self.client.post(path,headers=headers,content=body) if body is not None else self.client.get(path,headers=headers)
            self.assertEqual(r.status_code,expected)
            e=self.rt.audit.snapshot()["events"][-1]
            self.assertEqual((e["actor"],e["route"]),(actor,route))
            self.assertNotIn(marker,json.dumps(e))
            for token in self.tokens.values():
                self.assertNotIn(token,json.dumps(e))

    def test_duplicate_commands_and_notes_rejected_in_both_orders(self):
        prefixes=[
            b'"action":"summarize","action":"denied_demo","case_id":1',
            b'"action":"denied_demo","action":"summarize","case_id":1',
            b'"action":"summarize","case_id":1,"case_id":2',
            b'"action":"summarize","case_id":2,"case_id":1',
            b'"action":"summarize","case_id":1,"nested":{"foo":1,"foo":2}',
        ]
        for proposal in prefixes:
            r=self.client.post("/cases/1/ai-review",headers=self.h,
                content=b'{"untrusted_text":"fixture","mock_proposal":{'+proposal+b'}}')
            self.assertEqual(r.status_code,422)
            self.assertEqual(r.json(),{"detail":"Invalid request"})
        self.assertEqual(self.client.post("/cases/1/notes",headers=self.h,
            content=b'{"text":"one","text":"two"}').status_code,422)
        self.assertEqual(self.rt.db.execute("SELECT count(*) FROM notes").fetchone()[0],0)

    def test_deeply_nested_json_rejected_without_exception_or_echo(self):
        body=b'{"text":'+b'['*1100+b'0'+b']'*1100+b'}'
        response=self.client.post("/cases/1/notes",headers=self.h,content=body)
        self.assertEqual(response.status_code,422)
        self.assertEqual(response.headers["cache-control"],"no-store")

    def test_priority_retention_with_explicit_drop_count(self):
        audit=Audit(capacity=3)
        audit.record("ai_policy_denied","ai_review","analyst-a")
        first=audit.snapshot()["events"][0]["event_id"]
        for _ in range(10):
            audit.record("authorized","case_read","analyst-b")
        data=audit.snapshot()
        self.assertEqual(data["dropped"],8)
        self.assertEqual(len(data["events"]),3)
        self.assertIn(first,[e["event_id"] for e in data["events"]])
        # Full high-priority buffer rejects low events, still accounting for loss.
        audit.record("access_denied","case_read","analyst-a")
        audit.record("access_denied","case_note","analyst-b")
        before=audit.snapshot()
        audit.record("authorized","case_read","analyst-a")
        self.assertEqual(audit.snapshot()["events"],before["events"])
        self.assertEqual(audit.snapshot()["dropped"],before["dropped"]+1)

    def test_throttle_counts_and_stable_export_ids(self):
        audit=Audit()
        audit.throttle("anonymous","health",100,10)
        first=audit.snapshot()["events"][0]
        audit.throttle("anonymous","case_list",109,10)
        audit.throttle("anonymous","health",110,10)
        data=audit.snapshot()
        self.assertEqual(data["rate_limit_counts"]["anonymous"],{"total":3,"suppressed":1})
        self.assertEqual(data["events"][0],first)
        self.assertEqual(len(data["events"]),2)
        self.assertNotEqual(data["events"][1]["event_id"],first["event_id"])


class LockCoverage(unittest.TestCase):
    def test_missing_unexpected_and_changed_versions(self):
        self.assertEqual(compare({"idna":"3.22","certifi":"2026.11.20"},
            [("idna","3.21"),("typing_extensions","4.16.0"),("pip","1")]),
            {"missing":["certifi"],"unexpected":["typing-extensions"],"mismatch":["idna"]})

    def test_canonical_names_and_duplicate_rejection(self):
        self.assertEqual(compare({"typing-extensions":"4.16.0"},
            [("typing_extensions","4.16.0"),("pip","1")]),
            {"missing":[],"unexpected":[],"mismatch":[]})
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"lock.txt"
            p.write_text("typing_extensions==4.16.0\ntyping-extensions==4.16.0\n")
            with self.assertRaises(ValueError):
                read_lock(p)

    def test_three_missing_pins_are_now_listed(self):
        pins=read_lock(ROOT/"requirements-lock.txt")
        self.assertEqual(len(pins),21)
        for name in ("certifi","idna","typing-extensions"):
            self.assertIn(name,pins)
