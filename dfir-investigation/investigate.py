"""Deterministic cross-source DFIR hypotheses; no claims of compromise or data transfer."""
import json
from pathlib import Path

from evidence import canonical,digest,sha,instant,scope,parse_sources,fixture_bytes,FIXTURE,DESTINATIONS,decode,read_file

RULES = {
    "DFIR-01": {"title":"Unfamiliar authentication with unexpected process",
                "severity":"high","hypothesis":"A successful unfamiliar authentication precedes an unexpected process within the same declared host, subject and session.",
                "alternatives":"Legitimate administration, approved work with missing change records, collector clock error, or incorrect session attribution.",
                "next_step":"Verify identity authorization, process ancestry, endpoint session records and approved change context before escalation."},
    "DFIR-02": {"title":"File observation followed by unreviewed outbound connection",
                "severity":"medium","hypothesis":"An unexpected process is associated with a captured file observation and a later connection to an unreviewed synthetic destination.",
                "alternatives":"Legitimate file creation and unrelated connection, missing context, clock error, or misleading process/session attribution.",
                "next_step":"Confirm file contents and process ancestry; request authorized network transaction metadata. A connection does not prove file transfer."},
}
def ref(row):
    return f"dfir:{row['source']}:{row['line']}:{row['line_sha256']}"

def elapsed(later, earlier):
    return (instant(later["utc"])-instant(earlier["utc"])).total_seconds()

def build(blobs, timeline=None, *, tuned=True, manifest=None):
    rows=parse_sources(blobs) if timeline is None else timeline
    findings, suppressions, coverage = [], [], []
    artifact_checks=[]
    for row in rows:
        r=row["record"]
        if r.get("kind")=="file_observed":
            captured=sha(blobs[r["artifact"]])
            artifact_checks.append({"record_id":r["id"],"artifact":r["artifact"],"observed_sha256":r["sha256"],
                                    "captured_sha256":captured,"matches":captured==r["sha256"],
                                    "evidence_ref":ref(row)})
            if captured!=r["sha256"]:
                coverage.append({"anchor":r["id"],"reason":"captured artifact hash does not match observed file hash"})
    def add(rule, process, evidence_rows, artifact=None, *, untuned=False):
        r=process["record"]
        ordered=sorted(evidence_rows,key=lambda e:(e["utc"],e["source"],e["line"]))
        checks=[{"reference":ref(e),"record_id":e["record"]["id"],"utc":e["utc"],"source":e["source"]} for e in ordered]
        if artifact is not None:
            checks.append({"reference":f"dfir:{artifact}:{sha(blobs[artifact])}","record_id":artifact,
                           "utc":None,"source":"captured-artifact"})
        content=dict(RULES[rule])
        if untuned:
            content["hypothesis"]+=" Baseline does not check scoped change records."
        identity="dfir-lead-"+digest([rule,r["id"],checks])[:32]
        findings.append({"id":identity,"rule":rule,"anchor":r["id"],"occurred_at":ordered[-1]["utc"],
                         "asset":r["asset"],"subject":r["subject"],"session":r["session"],"process":r["process"],"classification":"unverified",
                         **content,"evidence":checks})
    for p in rows:
        r=p["record"]
        if r.get("kind")!="process_start" or r["tool_profile"]!="unexpected":
            continue
        peers=[x for x in rows if scope(x["record"])==scope(r)]
        auth=[x for x in peers if x["source"]=="auth.jsonl" and x["record"]["outcome"]=="success" and 0<elapsed(p,x)<=300]
        # A later routine success means unfamiliar context cannot be uniquely associated.
        if not auth:
            coverage.append({"anchor":r["id"],"reason":"no earlier linked successful authentication in window; absence does not establish unauthorized use"})
        else:
            latest=max(x["utc"] for x in auth)
            latest_auth=[x for x in auth if x["utc"]==latest]
            if len(latest_auth)!=1:
                coverage.append({"anchor":r["id"],"reason":"ambiguous latest successful authentication timestamp"})
            elif latest_auth[0]["record"]["context"]=="unfamiliar":
                changes=[x for x in peers if x["source"]=="change.jsonl" and x["record"]["process"]==r["process"] and 0<elapsed(p,x)<=300]
                if tuned and changes:
                    suppressions.append({"rule":"DFIR-01","anchor":r["id"],"reason":"prior scoped synthetic change record",
                                         "references":[ref(latest_auth[0]),ref(p),*[ref(x) for x in changes]]})
                else:
                    add("DFIR-01",p,[latest_auth[0],p],untuned=not tuned)
        proc_peers=[x for x in peers if x["record"].get("process")==r["process"]]
        connections=[x for x in proc_peers if x["source"]=="network.jsonl"
                     and DESTINATIONS[x["record"]["destination"]]=="unreviewed" and 0<elapsed(x,p)<=300]
        matches=[]
        for network in connections:
            files=[x for x in proc_peers if x["record"].get("kind")=="file_observed"
                   and 0<elapsed(x,p)<elapsed(network,p) and sha(blobs[x["record"]["artifact"]])==x["record"]["sha256"]]
            if files:
                matches.append((network,files[-1]))
        if matches:
            network,file=matches[0]
            add("DFIR-02",p,[p,file,network],file["record"]["artifact"])
        elif connections:
            coverage.append({"anchor":r["id"],"reason":"unreviewed connection lacks earlier linked hash-matching file observation; no file transfer inference"})
    # Start from connections as well as from processes. Missing context is a
    # coverage gap, not a new detection or evidence of malicious activity.
    for connection in rows:
        r=connection["record"]
        if connection["source"]!="network.jsonl" or DESTINATIONS[r["destination"]]!="unreviewed":
            continue
        linked=any(p["record"].get("kind")=="process_start"
                   and scope(p["record"])==scope(r)
                   and p["record"]["process"]==r["process"]
                   and 0<elapsed(connection,p)<=300 for p in rows)
        if not linked:
            coverage.append({"anchor":r["id"],
                             "reason":"unreviewed connection lacks an earlier linked process in the five-minute window; unresolved telemetry gap, not an alert",
                             "reference":ref(connection),"asset":r["asset"],"subject":r["subject"],
                             "session":r["session"],"process":r["process"],"utc":connection["utc"]})
    findings.sort(key=lambda f:(f["occurred_at"],f["id"]))
    return {"version":"1.0","mode":"fixed_synthetic_dfir_training","tuned":tuned,
            "capture_manifest_sha256":digest(manifest) if manifest else None,
            "record_count":len(rows),"timeline":rows,"artifact_checks":artifact_checks,
            "findings":findings,"suppressions":suppressions,"coverage":coverage}

def normalized(report):
    return [{"schema_version":"1.0","event_id":f["id"],"occurred_at":f["occurred_at"],
             "source":{"system":"other","record_id":f["id"]},"rule_id":f["rule"],
             "severity":f["severity"],"title":"Synthetic DFIR lead: "+f["title"],
             "actor":f["subject"],"asset":f["asset"],
             "evidence":[{"reference":e["reference"],"description":f"Preserved synthetic {e['source']} record {e['record_id']}"} for e in f["evidence"]]}
            for f in report["findings"]]

def evaluate():
    blobs=fixture_bytes()
    labels=decode(read_file(FIXTURE/"labels.json"))
    truth={}
    for label in labels:
        k=(label["rule"],label["anchor"])
        if k in truth or type(label["positive"]) is not bool:
            raise ValueError("ambiguous label")
        truth[k]=label["positive"]
    expected={(rule,e["record"]["id"]) for e in parse_sources(blobs) if e["record"].get("kind")=="process_start" for rule in RULES}
    if expected!=set(truth):
        raise ValueError("label coverage differs from process anchors")
    results={}
    for name,tune in (("baseline",False),("tuned",True)):
        report=build(blobs,tuned=tune)
        predictions={(f["rule"],f["anchor"]) for f in report["findings"]}
        if not predictions<=expected:
            raise ValueError("unlabeled prediction")
        counts={"tp":0,"fp":0,"tn":0,"fn":0}
        errors=[]
        for k,p in truth.items():
            outcome="tp" if k in predictions and p else "fp" if k in predictions else "fn" if p else "tn"
            counts[outcome]+=1
            if outcome in ("fp","fn"):
                errors.append({"rule":k[0],"anchor":k[1],"outcome":outcome})
        results[name]={**counts,"errors":errors}
    return {"mode":"small_hand_authored_not_independent","evaluated":len(truth),**results}

if __name__=="__main__":
    print(json.dumps(evaluate(),indent=2))
