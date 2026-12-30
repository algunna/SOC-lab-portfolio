"""Offline, read-only forensic investigation report. No JS or remote assets."""
from html import escape

def h(value):
    return escape(str(value),quote=True)

def cell(v):
    return "<td>"+h(v)+"</td>"

def table(headers, rows, *, timeline=False):
    marker=' class="timeline"' if timeline else ""
    if timeline:
        rows=[[td.replace("<td>",'<td data-label="'+h(label)+'">',1) for label,td in zip(headers,row)] for row in rows]
    return '<div class="table-scroll"><table'+marker+'><thead><tr>'+''.join('<th scope="col">'+h(x)+'</th>' for x in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join(row)+'</tr>' for row in rows)+'</tbody></table></div>'

def details(label,value):
    return '<td><details><summary>'+h(label)+'</summary><code>'+h(value)+'</code></details></td>'

def render(report, snapshot, manifest):
    fs=report["findings"]
    finding_cards=[]
    for c in snapshot["candidates"]:
        leads=[f for f in fs if f["id"] in c["alert_ids"]]
        cards=[]
        for f in leads:
            refs=table(("Source","UTC","Evidence"),[[cell(e["source"]),cell(e["utc"] or "Captured bytes"),
                          details(e["record_id"],e["reference"])] for e in f["evidence"]])
            cards.append(f"""<section class="lead"><div class="line"><span class="severity {h(f['severity'])}">{h(f['severity'].upper())}</span><span class="sub">{h(f['rule'])}</span></div>
<h3>{h(f['title'])}</h3><p class="sub">Session {h(f['session'])} · Process {h(f['process'])}</p><p>{h(f['hypothesis'])}</p><div class="reason"><div><h4>Alternative explanations</h4><p>{h(f['alternatives'])}</p></div><div><h4>Recommended evidence checks</h4><p>{h(f['next_step'])}</p></div></div>{refs}</section>""")
        finding_cards.append(f"""<article><div class="line"><span class="tag">UNVERIFIED CANDIDATE</span><span class="sub">{h(c['candidate_id'])}</span></div>
<h2>{h(c['asset'])} · {h(c['actor'])}</h2><p class="sub">{h(c['event_count'])} linked leads · {h(c['first_seen'])} – {h(c['last_seen'])}</p>{''.join(cards)}</article>""")
    timeline=[]
    for e in report["timeline"]:
        r=e["record"]
        kind=r.get("kind",r.get("outcome","observation"))
        info=r.get("destination",r.get("tool_profile",r.get("context",r.get("artifact","Scoped change record"))))
        raw = (f'<td><details class="raw-evidence"><summary>{h(r["id"])} · raw evidence</summary>'
               f'<p class="sub">{h(e["source"])} · line {h(e["line"])}</p>'
               f'<pre>{h(e["raw_line"])}</pre>'
               f'<p>Original line SHA-256 <code>{h(e["line_sha256"])}</code></p>'
               f'<p>Source file SHA-256 <code>{h(e["source_sha256"])}</code></p></details></td>')
        timeline.append([f'<td>{h(e["utc"])}<p class="sub">Original: {h(r["timestamp"])}</p></td>',
                         cell(e["source"].removesuffix(".jsonl")),
                         cell(r["asset"]),cell(r["subject"]),cell(r["session"]),cell(r.get("process","—")),
                         cell(kind.replace("_"," ")),cell(info),raw])
    artifacts=table(("Artifact","Observed hash","Captured hash","Verification"),[
        [cell(a["artifact"]),details("Observed SHA-256",a["observed_sha256"]),details("Captured SHA-256",a["captured_sha256"]),cell("Matched captured bytes" if a["matches"] else "Mismatch")] for a in report["artifact_checks"]])
    files=table(("Source file","Bytes","SHA-256"),[[cell(name),cell(meta["length"]),details("View digest",meta["sha256"])] for name,meta in manifest["files"].items()])
    suppression="".join(f"<li><strong>{h(s['anchor'])}</strong> · {h(s['reason'])}</li>" for s in report["suppressions"])
    notes="".join(f"<li><strong>{h(n['anchor'])}</strong> · {h(n['reason'])}"
                  +(f"<p class='sub'>{h(n['asset'])} · {h(n['subject'])} · {h(n['session'])} · {h(n['process'])} · {h(n['utc'])}</p><details><summary>Coverage evidence reference</summary><code>{h(n['reference'])}</code></details>" if "reference" in n else "")
                  +"</li>" for n in report["coverage"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>DFIR investigation workspace</title><style>
:root{{color-scheme:dark;background:#0e1520;color:#e8eef6;font:15px/1.55 system-ui,sans-serif;--panel:#162332;--border:#344457;--muted:#a9b9ca;--accent:#77e2d0}}
*{{box-sizing:border-box}}body{{margin:0}}header{{background:#131f2c;border-bottom:1px solid var(--border);padding:22px clamp(16px,4vw,50px)}}main{{max-width:1320px;margin:auto;padding:24px clamp(12px,3vw,32px)}}h1,h2,h3,h4,p{{margin:0}}h1{{font-size:clamp(25px,4vw,36px);line-height:1.2}}h2{{font-size:21px}}h3{{font-size:17px}}h4{{font-size:13px;color:#a5c9de}}p{{margin:7px 0;overflow-wrap:anywhere}}.sub{{color:var(--muted);font-size:13px;overflow-wrap:anywhere}}.metrics{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:11px;margin-bottom:20px}}.metric,article,.panel{{background:var(--panel);border:1px solid var(--border);border-radius:9px;min-width:0;padding:17px}}.metric strong{{display:block;color:var(--accent);font-size:30px;font-variant-numeric:tabular-nums}}article,.panel{{margin:12px 0}}.line{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:7px}}.tag,.severity{{padding:3px 8px;border-radius:4px;background:#364b60;color:#dbe8f4;font-size:11px;font-weight:700;letter-spacing:.4px}}.high{{background:#693c45;color:#ffdbe0}}.medium{{background:#62502f;color:#ffe9ad}}.lead{{border-top:1px solid var(--border);margin-top:15px;padding-top:14px}}.reason{{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;margin:12px 0}}.reason>div{{border-left:3px solid #578f98;background:#1e2d3c;padding:10px}}.table-scroll{{max-width:100%;overflow:auto;margin-top:10px}}table{{width:100%;border-collapse:collapse;text-align:left;font-size:13px}}th,td{{padding:9px;border-bottom:1px solid var(--border);vertical-align:top}}th{{background:#223344;color:#c8dbe8}}code{{word-break:break-all;overflow-wrap:anywhere}}summary{{cursor:pointer;color:#a6e1da}}.timeline{{table-layout:fixed}}.timeline td,.timeline th{{overflow-wrap:anywhere}}.timeline th:first-child{{width:15%}}.timeline th:last-child{{width:25%}}.raw-evidence pre{{white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;background:#101c28;padding:8px;border-radius:4px;font-size:12px;margin:8px 0}}.two{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}}ul{{padding-left:21px;margin:9px 0}}li{{margin:8px 0;overflow-wrap:anywhere}}footer{{color:var(--muted);font-size:12px;padding:15px 4vw}}@media(max-width:700px){{.metrics{{grid-template-columns:repeat(2,minmax(0,1fr))}}.two{{grid-template-columns:1fr}}th,td{{padding:7px}}article,.panel{{padding:12px}}.timeline,.timeline tbody,.timeline tr,.timeline td{{display:block;width:100%}}.timeline thead{{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}}.timeline tr{{border:1px solid var(--border);border-radius:6px;padding:8px;margin:10px 0}}.timeline td{{border:0;display:grid;grid-template-columns:85px minmax(0,1fr);column-gap:8px;padding:4px}}.timeline td::before{{content:attr(data-label);color:var(--muted);font-size:11px;font-weight:600}}.timeline td>p{{grid-column:2}}.timeline td:last-child{{display:block}}.timeline td:last-child::before{{display:none}}}}
</style></head><body><header><div class="sub">SOC COMMAND CENTER / OFFLINE TRAINING</div><h1>Digital Forensics &amp; Incident Response</h1><p>Evidence reconstruction · unverified hypotheses · human-reviewed disposition</p></header>
<main><div class="metrics"><div class="metric"><span>Preserved records</span><strong>{h(report['record_count'])}</strong></div><div class="metric"><span>Investigation leads</span><strong>{h(len(fs))}</strong></div><div class="metric"><span>SOC candidates</span><strong>{h(len(snapshot['candidates']))}</strong></div><div class="metric"><span>Local training cases</span><strong>{h(len(snapshot['cases']))}</strong></div></div>
<section><h2>Investigation queue</h2><p class="sub">Evidence relationships are investigative hypotheses, not proof of compromise, identity or transfer.</p>{''.join(finding_cards)}</section>
<div class="two"><section class="panel"><h2>Detection tuning</h2><ul>{suppression or '<li>None.</li>'}</ul><p class="sub">A scoped change record is not proof of benign activity.</p></section><section class="panel"><h2>Coverage gaps</h2><ul>{notes or '<li>None recorded.</li>'}</ul></section></div>
<section class="panel"><h2>UTC reconstruction</h2><p class="sub">Compare normalized UTC with original timestamps and process scope. Expand each record to inspect the raw JSON line and both hashes.</p>{table(("UTC / original","Source","Asset","Subject","Session","Process","Observation","Context","Raw evidence"),timeline,timeline=True)}</section>
<section class="panel"><h2>Artifact verification</h2>{artifacts}<p class="sub">Matching hashes demonstrate captured byte agreement with the synthetic record, not authenticated collection.</p></section>
<section class="panel"><h2>Evidence inventory</h2><p class="sub">Capture {h(manifest['capture_id'])} · {h(manifest['captured_at'])}</p>{files}</section>
<section class="panel"><h2>Analyst disposition</h2><p>Review the selected candidate using the local review command. Escalation requires a separate explicit training approval. No automatic case, notification or containment is performed.</p></section>
</main><footer>Fixed synthetic fixture only · No real endpoint, disk image, memory dump or network connection · Hashes are not authenticated provenance</footer></body></html>"""
