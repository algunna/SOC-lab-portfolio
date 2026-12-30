"""Run the consolidated synthetic SOC portfolio and verify one sealed four-lab handoff.

No real SIEM, network destinations other than loopback, model calls, workplace logs,
or deployment. API and AI gateway interpreters must be separate exact-lock venvs.
Training case approval is explicitly simulated in a disposable database.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = sys.executable
EXPECTED = {"api": 5, "gateway": 10, "enterprise": 11, "gsoc": 5}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(python, relative, *args, success=True, timeout=120):
    result = subprocess.run([str(python), str(ROOT / relative), *map(str, args)],
                            cwd=ROOT, text=True, capture_output=True, timeout=timeout)
    if success:
        require(result.returncode == 0, f"{relative} failed: {result.stderr[-1500:]}")
    else:
        require(result.returncode != 0, f"{relative} unexpectedly succeeded")
    return result.stdout


def suites(api_python, gateway_python):
    # Discover each suite separately; many subprojects have intentionally local
    # module names. Never put the incompatible API/MCP lock graphs in one venv.
    dirs = sorted(ROOT.glob("*/tests")) + [ROOT / "tests", ROOT / "gsoc-fusion-center/live/tests"]
    results = []
    for directory in dirs:
        if not directory.is_dir() or not list(directory.glob("test*.py")):
            continue
        name = directory.relative_to(ROOT).as_posix()
        exe = api_python if name.startswith("api-security-lab/") else gateway_python if name.startswith("ai-security-gateway/") else CORE
        result = subprocess.run([str(exe), "-m", "unittest", "discover", "-s", str(directory)],
                                cwd=ROOT, text=True, capture_output=True, timeout=180)
        match = re.search(r"Ran (\d+) tests?", result.stdout + result.stderr)
        require(result.returncode == 0 and match is not None,
                f"{name} failed: {(result.stdout + result.stderr)[-2500:]}")
        count = int(match.group(1))
        require(count > 0, f"{name} no tests discovered")
        totals = result.stdout + result.stderr
        limitations = re.findall(r"(?:skipped|expected failures)=(\d+)", totals)
        require(not any(int(n) for n in limitations), f"{name} did not execute all expected tests")
        results.append({"suite": name, "tests": count})
        print(f"PASS {name}: {count}", flush=True)
    require(any(x["suite"] == "api-security-lab/tests" for x in results), "missing API suite")
    require(any(x["suite"] == "ai-security-gateway/tests" for x in results), "missing gateway suite")
    require(any(x["suite"] == "gsoc-fusion-center/live/tests" for x in results), "missing live suite")
    return results


def js(path):
    return json.loads(path.read_text(encoding="utf-8"))


def hashes(directory):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in directory.iterdir() if p.is_file()}


def live_export(out):
    # Use the actual loopback server entrypoint, not an analytical reconstruction.
    proc = subprocess.Popen([CORE, str(ROOT/"gsoc-fusion-center/live/server.py"), "--port", "0"],
                            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stdout.readline()
        match = re.search(r"http://127\.0\.0\.1:(\d+)", line)
        require(match is not None, "local GSOC server did not start")
        origin = match.group(0)
        def get(path):
            with urllib.request.urlopen(origin + path, timeout=5) as response:
                return json.loads(response.read())
        token = get("/api/state")["csrf"]
        def post(path, payload):
            req = urllib.request.Request(origin + path, method="POST", data=json.dumps(payload).encode(),
                                         headers={"Content-Type":"application/json", "Origin":origin, "X-GSOC-Token":token})
            with urllib.request.urlopen(req, timeout=5) as response:
                return json.loads(response.read())["state"]
        state = post("/api/start", {"scenario":"mixed","speed":4,"previous":None})
        run_id = state["id"]
        deadline = time.monotonic() + 20
        reviewed = False
        while time.monotonic() < deadline:
            state = get("/api/state")["state"]
            if not reviewed:
                lead = next((c for c in state["cases"] if c["key"]=="FUS-01:lab-01-login"), None)
                if lead:
                    payload = {"run_id":run_id,"case_key":lead["key"],"version":lead["version"],
                               "action":"status","value":"investigating","rationale":"Synthetic evidence merits investigation."}
                    result=post("/api/review",payload)
                    current=next(c for c in result["cases"] if c["key"]==lead["key"])
                    require(current["status"]=="investigating", "simulated review not recorded")
                    reviewed=True
            if state["status"] == "complete":
                break
            require(state["status"]=="running", "GSOC shift stopped or failed")
            time.sleep(.1)
        require(reviewed and state["status"]=="complete" and len(state["arrivals"])==40
                and (state["active_count"],state["withdrawn_count"])==(5,2), "unexpected mixed GSOC shift")
        with urllib.request.urlopen(origin + "/api/export?run_id=" + run_id, timeout=5) as response:
            data = response.read()
        require(json.loads(data)["id"]==run_id, "export run mismatch")
        out.write_bytes(data)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def integrated_demo(out, api_python, gateway_python):
    run(api_python, "api-security-lab/demo.py", "--out-dir", out/"api")
    run(gateway_python, "ai-security-gateway/demo.py", "--out-dir", out/"gateway")
    run(CORE, "enterprise-security-lab/to_soc_alerts.py", "--out", out/"enterprise.jsonl")
    live_export(out/"gsoc-export.json")
    run(CORE, "gsoc-fusion-center/live/handoff.py", out/"gsoc-export.json", "--out-dir", out/"gsoc")
    inputs={"api":out/"api/alerts.jsonl", "gateway":out/"gateway/alerts.jsonl",
            "enterprise":out/"enterprise.jsonl", "gsoc":out/"gsoc/alerts.jsonl"}
    id_to_lab={}
    for lab, path in inputs.items():
        alerts=[json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        require(len(alerts)==EXPECTED[lab], f"unexpected {lab} alert count")
        for alert in alerts:
            identifier=alert["event_id"]
            require(identifier not in id_to_lab, "Cross-lab event ID collision")
            id_to_lab[identifier]=lab
    sealed=out/"combined-sealed"
    run(CORE,"soc-event-ingestion/src/batch_health.py",*inputs.values(),"--out-dir",sealed)
    health=js(sealed/"health.json")
    require(health["status"]=="passed" and health["counts"]["accepted"]==sum(EXPECTED.values())
            and health["counts"]["rejected"]==health["counts"]["duplicates"]==0, "combined ingestion failed")
    dashboard=out/"combined-dashboard.json"
    run(CORE,"soc-command-center/src/adapter.py","--batch-dir",sealed,"--out",dashboard)
    view=js(dashboard)
    require(len(view["alerts"])==len(id_to_lab) and not view["cases"],"unexpected dashboard or automatic case")
    candidate_labs={lab:0 for lab in inputs}
    covered=[]
    for candidate in view["candidates"]:
        labs={id_to_lab[alert] for alert in candidate["alert_ids"]}
        require(candidate["classification"]=="unverified" and len(labs)==1,"unverified/cross-lab grouping invariant")
        candidate_labs[labs.pop()]+=1
        covered.extend(candidate["alert_ids"])
    require(sorted(covered)==sorted(id_to_lab),"alert-to-candidate mapping not exact")
    # Explicit separate, simulated analyst approval on one GSOC candidate.
    candidate=next(c for c in view["candidates"] if c["highest_severity"]=="high"
                   and all(id_to_lab[a]=="gsoc" for a in c["alert_ids"]))
    before=hashes(sealed)
    database=out/"synthetic-case.sqlite"
    command=["--batch-dir",sealed,"--db",database,"--candidate-id",candidate["candidate_id"],
             "--analyst","synthetic-integration-reviewer"]
    run(CORE,"soc-case-promotion/src/promote.py",*command,success=False)
    require(not database.exists(),"no-approval attempt created a database")
    # Tamper with a copy only; sealed verification must stop before database creation.
    tampered=out/"tampered-copy"
    shutil.copytree(sealed,tampered)
    with (tampered/"correlation.json").open("ab") as stream:
        stream.write(b"\n")
    rejected_db=out/"refused.sqlite"
    run(CORE,"soc-case-promotion/src/promote.py","--batch-dir",tampered,"--db",rejected_db,
        "--candidate-id",candidate["candidate_id"],"--analyst","synthetic-integration-reviewer","--approve",success=False)
    require(not rejected_db.exists(),"tampered batch created a database")
    run(CORE,"soc-case-promotion/src/promote.py",*command,"--approve")
    run(CORE,"soc-case-promotion/src/promote.py",*command,"--approve",success=False)
    original_db=hashlib.sha256(database.read_bytes()).hexdigest()
    case_view=out/"combined-case-dashboard.json"
    run(CORE,"soc-command-center/src/adapter.py","--batch-dir",sealed,"--cases-db",database,"--out",case_view)
    require(hashlib.sha256(database.read_bytes()).hexdigest()==original_db and hashes(sealed)==before,
            "read-only view mutated evidence or case DB")
    cases=js(case_view)["cases"]
    require(len(cases)==1 and cases[0]["status"]=="open" and cases[0]["severity"]=="high",
            "unexpected synthetic case output")
    return {"alerts_by_lab":EXPECTED,"accepted":health["counts"]["accepted"],"rejected":0,"duplicates":0,
            "unverified_candidates":len(view["candidates"]),"candidates_by_lab":candidate_labs,
            "cross_lab_candidate_merges":0,"automatic_cases":0,"explicit_simulated_cases":1,
            "missing_approval_tampered_and_duplicate_promotions":"blocked","sealed_batch_unchanged":True,"case_dashboard_read_only":True}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-python",type=Path,required=True)
    parser.add_argument("--gateway-python",type=Path,required=True)
    parser.add_argument("--out-dir",type=Path,required=True)
    args=parser.parse_args()
    api=args.api_python.absolute();gateway=args.gateway_python.absolute()
    require(api!=gateway and api!=Path(CORE).absolute() and gateway!=Path(CORE).absolute(),"three distinct interpreters required")
    out=args.out_dir.absolute()
    out.mkdir(mode=0o700,exist_ok=False)
    print(run(api,"api-security-lab/check_lock.py").strip(),flush=True)
    print(run(gateway,"ai-security-gateway/check_lock.py").strip(),flush=True)
    results=suites(api,gateway)
    demo=integrated_demo(out,api,gateway)
    report={"mode":"synthetic_training_only","tests":sum(x["tests"] for x in results),"suites":len(results),
            "test_results":results,"combined_handoff":demo,"live_siem":False,"real_model":False}
    (out/"summary.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
