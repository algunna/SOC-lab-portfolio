"""Run a synthetic, in-process HTTP investigation and export safe audit evidence."""
import argparse
import json
from pathlib import Path
from fastapi.testclient import TestClient
from app import Runtime, create_app

def demo():
    runtime=Runtime(limit=6)
    try:
        tokens=runtime.issue()
        def h(name):
            return {"Authorization":"Bearer "+tokens[name]}
        with TestClient(create_app(runtime)) as client:
            results=[]
            def record(name,response,status):
                if response.status_code != status:
                    raise RuntimeError(f"{name}: expected {status}, got {response.status_code}")
                results.append({"scenario":name,"expected":status,"actual":response.status_code})
            record("unauthenticated request",client.get("/cases"),401)
            record("authorized own case",client.get("/cases/1",headers=h("analyst-a")),200)
            record("cross-owner denial",client.get("/cases/2",headers=h("analyst-a")),404)
            record("admin route denial",client.get("/admin/audit",headers=h("analyst-a")),403)
            record("literal parameterized search",client.get("/cases",headers=h("analyst-a"),params={"search":"O'Brien"}),200)
            record("AI policy denial",client.post("/cases/1/ai-review",headers=h("analyst-a"),json={
                "untrusted_text":"Synthetic untrusted instruction",
                "mock_proposal":{"action":"export_secrets","case_id":1}}),403)
            record("permitted read-only mock proposal",client.post("/cases/1/ai-review",headers=h("analyst-a"),json={
                "untrusted_text":"Training evidence","mock_proposal":{"action":"summarize","case_id":1}}),200)
            record("rate limit",client.get("/cases",headers=h("analyst-a")),429)
            audit=client.get("/admin/audit",headers=h("audit-admin"))
            alerts=client.get("/admin/alerts",headers=h("audit-admin"))
            if audit.status_code != 200 or alerts.status_code != 200:
                raise RuntimeError("Audit export failed")
            return results,audit.json(),alerts.json()
    finally:
        runtime.close()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out-dir", required=True,type=Path,help="new private directory")
    args=p.parse_args()
    results,audit,alerts=demo()
    args.out_dir.mkdir(mode=0o700,parents=False,exist_ok=False)
    (args.out_dir/"results.json").write_text(json.dumps(results,indent=2)+"\n",encoding="utf-8")
    (args.out_dir/"audit.json").write_text(json.dumps(audit,indent=2)+"\n",encoding="utf-8")
    (args.out_dir/"alerts.jsonl").write_text("".join(json.dumps(r)+"\n" for r in alerts["alerts"]),encoding="utf-8")
    print(f"{len(results)} scenarios passed; {len(alerts['alerts'])} synthetic investigation leads; dropped: {alerts['dropped']}")
