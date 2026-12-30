import http.client
import json
import sys
import threading
import time
import unittest
from pathlib import Path

LIVE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LIVE))
from engine import Engine, Conflict, scenario
from server import LocalServer
from fusion import analyze, normalized

class Clock:
    def __init__(self): self.at = 0
    def __call__(self): return self.at

class EngineTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.e = Engine(self.clock)
        self.e.start("mixed", 1)

    def tick(self, at):
        self.clock.at = at
        self.e.tick()
        return self.e.snapshot()

    def case(self, key):
        return next(c for c in self.e.snapshot()["cases"] if c["key"] == key)

    def action(self, c, action, value, rationale="Synthetic evidence merits further review."):
        return self.e.action(self.e.snapshot()["id"],c["key"],c["version"],action,value,rationale)

    def test_no_early_event_or_label(self):
        self.assertEqual(self.tick(.79)["arrivals"],[])
        self.assertEqual(len(self.tick(.8)["arrivals"]),1)
        self.assertIsNone(self.e.snapshot(include_export=True)["score"])
        self.assertNotIn("labels",self.e.snapshot())

    def test_late_grant_withdraws_and_reopens(self):
        # First nine scheduled events end with the delayed grant. At 6.4 seconds
        # the second local sign-in is present but the grant has not arrived.
        self.tick(6.4)
        c=self.case("FUS-01:lab-02-login")
        self.action(c,"status","investigating")
        c=self.case(c["key"])
        self.action(c,"status","escalated")
        c=self.case(c["key"])
        self.assertEqual(c["status"],"escalated")
        self.tick(7.2)
        revised=self.case(c["key"])
        self.assertFalse(revised["active"])
        self.assertEqual(revised["status"],"needs_evidence")
        self.assertEqual(revised["history"][-1]["prior_status"],"escalated")
        with self.assertRaises(Conflict): self.action(c,"note","")
        with self.assertRaises(Conflict): self.action(revised,"status","escalated")

    def test_stale_current_version(self):
        self.tick(3.2)
        c=self.case("FUS-01:lab-01-login")
        self.action(c,"note","")
        with self.assertRaises(Conflict): self.action(c,"severity","low")

    def test_explicit_workflow_and_note(self):
        self.tick(3.2)
        c=self.case("FUS-01:lab-01-login")
        with self.assertRaises(Conflict): self.action(c,"status","escalated")
        self.action(c,"status","investigating")
        self.action(self.case(c["key"]),"severity","critical")
        self.action(self.case(c["key"]),"note","", "<script> Synthetic test text, not executable.")
        self.action(self.case(c["key"]),"status","escalated")
        updated=self.case(c["key"])
        self.assertEqual(updated["severity"],"critical")
        self.assertEqual(updated["status"],"escalated")
        self.assertEqual(len(updated["notes"]),1)
        self.assertEqual(updated["history"][-1]["finding_id"],updated["finding"]["id"])

    def test_stopped_no_final_score_and_reset_guard(self):
        s=self.tick(3.2)
        with self.assertRaises(Conflict): self.e.start("identity",1,s["id"])
        self.e.stop(s["id"])
        self.tick(100)
        self.assertEqual(len(self.e.snapshot()["arrivals"]),4)
        self.assertIsNone(self.e.snapshot()["score"])
        with self.assertRaises(Conflict): self.e.start("identity",1,None)
        self.e.start("identity",2,s["id"])
        self.assertEqual(self.e.snapshot()["arrivals"],[])
        with self.assertRaises(Conflict): self.e.stop(s["id"])

    def test_mixed_final_results_and_export(self):
        s=self.tick(100)
        self.assertEqual((s["status"],len(s["arrivals"]),s["active_count"],s["withdrawn_count"]),("complete",40,5,2))
        self.assertEqual(s["score"]["ever_emitted"],dict(tp=3,fp=4,tn=9,fn=2))
        self.assertEqual(s["score"]["final_active"],dict(tp=3,fp=2,tn=11,fn=2))
        self.assertEqual(s["score"]["evaluated"],18)
        self.assertEqual(len(self.e.snapshot(include_export=True)["normalized_current_alerts"]),5)
        offline=normalized(analyze(LIVE.parent / "fixtures/events.jsonl"))
        self.assertEqual(self.e.snapshot(include_export=True)["normalized_current_alerts"],offline)
        self.assertFalse(self.case("FUS-03:lab-09-alarm")["active"])

    def test_presets_and_label_counts(self):
        for name, total, checks in [("identity",24,6),("facilities",16,12)]:
            schedule,labels=scenario(name)
            self.assertEqual(len(schedule),total)
            self.assertEqual(len(labels),checks)

    def test_action_bounds(self):
        self.tick(3.2); c=self.case("FUS-01:lab-01-login")
        for rationale in ("short", "x"*501, "Bad\nnew line text"):
            with self.assertRaises(ValueError): self.action(c,"note","",rationale)
        with self.assertRaises(ValueError): self.action(c,"severity","unbounded")
        for i in range(20): self.action(self.case(c["key"]),"note","",f"Synthetic note number {i}.")
        with self.assertRaises(Conflict): self.action(self.case(c["key"]),"note","")

    def test_snapshot_isolation(self):
        s=self.tick(3.2)
        s["cases"][0]["finding"]["title"]="mutated"
        self.assertNotEqual(self.e.snapshot()["cases"][0]["finding"]["title"],"mutated")

    def test_boolean_speed_invalid(self):
        with self.assertRaises(ValueError): Engine().start("mixed",True)

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.s=LocalServer(0)
        self.thread=threading.Thread(target=self.s.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.finish)

    def finish(self):
        self.s.shutdown();self.thread.join();self.s.server_close()

    def req(self, method, path, payload=None, headers=None, raw=None):
        h = headers or {}
        if payload is not None: raw=json.dumps(payload).encode()
        con=http.client.HTTPConnection("127.0.0.1",self.s.server_port,timeout=5)
        try:
            con.request(method,path,body=raw,headers=h)
            r=con.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally: con.close()

    def auth(self):
        status,_,data=self.req("GET","/api/state")
        self.assertEqual(status,200)
        return {"Origin":self.s.origin,"X-GSOC-Token":json.loads(data)["csrf"],"Content-Type":"application/json"}

    def test_host_origin_token_malformed(self):
        h=self.auth(); data={"scenario":"mixed","speed":4,"previous":None}
        self.assertEqual(self.req("GET","/api/state",headers={"Host":"other.example"})[0],403)
        self.assertEqual(self.req("POST","/api/start",data,{"Content-Type":"application/json"})[0],403)
        self.assertEqual(self.req("POST","/api/start",data,{**h,"Origin":"http://other.example"})[0],403)
        self.assertEqual(self.req("POST","/api/start",data,{**h,"X-GSOC-Token":"wrong"})[0],403)
        self.assertEqual(self.req("POST","/api/start",headers=h,raw=b'{"scenario":"mixed","scenario":"identity","speed":1,"previous":null}')[0],400)
        self.assertEqual(self.req("POST","/api/start",headers=h,raw=b"x"*4097)[0],400)
        self.assertEqual(self.req("POST","/api/start",{**data,"unknown":"x"},h)[0],400)
        self.assertEqual(self.req("GET","/../../fusion.py")[0],404)

    def test_static_assets_and_security_headers(self):
        for path in ("/","/app.js","/style.css"):
            status,h,data=self.req("GET",path)
            self.assertEqual(status,200)
            self.assertIn("default-src 'none'",h["Content-Security-Policy"])
            self.assertEqual(h["Cache-Control"],"no-store")
            self.assertTrue(data)
        self.assertIn(b"GSOC Fusion",self.req("GET","/")[2])
        self.assertNotIn(b"innerHTML",self.req("GET","/app.js")[2])

    def test_real_clock_stream_and_review(self):
        h=self.auth()
        status,_,data=self.req("POST","/api/start",{"scenario":"identity","speed":4,"previous":None},h)
        self.assertEqual(status,200)
        started=json.loads(data)["state"]
        self.assertEqual(len(started["arrivals"]),0)
        deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            state=json.loads(self.req("GET","/api/state")[2])["state"]
            case=next((c for c in state["cases"] if c["key"]=="FUS-01:lab-01-login"),None)
            if case: break
            time.sleep(.08)
        self.assertIsNotNone(case)
        self.assertLess(len(state["arrivals"]),state["total"])
        self.assertIsNone(state["score"])
        review={"run_id":state["id"],"case_key":case["key"],"version":case["version"],"action":"status","value":"investigating","rationale":"Synthetic identity evidence needs examination."}
        self.assertEqual(self.req("POST","/api/review",review,h)[0],200)
        self.assertEqual(self.req("POST","/api/review",review,h)[0],409)
        review.update(version=case["version"]+1,value="escalated")
        self.assertEqual(self.req("POST","/api/review",review,h)[0],200)
        while time.monotonic()<deadline:
            state=json.loads(self.req("GET","/api/state")[2])["state"]
            if state["status"]=="complete": break
            time.sleep(.08)
        self.assertEqual(state["status"],"complete")
        self.assertEqual(state["escalated_count"],1)
        status,headers,data=self.req("GET","/api/export")
        self.assertEqual(status,200)
        self.assertIn("attachment",headers["Content-Disposition"])
        export=json.loads(data)
        self.assertEqual(export["score"]["evaluated"],6)
        self.assertEqual(export["mode"],"local_synthetic_training_not_official_cases")
        self.assertNotIn("csrf",export)

if __name__=="__main__": unittest.main()
