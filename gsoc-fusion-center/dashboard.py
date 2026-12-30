"""Generate a self-contained, escaped, read-only training dashboard."""
from html import escape
from fusion import digest

def h(value):
    return escape(str(value), quote=True)

def render(report, snapshot):
    cards = []
    candidate_by_alert = {aid: c["candidate_id"] for c in snapshot["candidates"] for aid in c["alert_ids"]}
    def rows_for(entries):
        return "".join(
            f"<tr role='row'><td role='cell'><span class='mobile-label' aria-hidden='true'>UTC</span><span>{h(e['record']['ts'])}</span></td><td role='cell'><span class='mobile-label' aria-hidden='true'>Asset</span><span>{h(e['record']['asset'])}</span></td>"
            f"<td role='cell'><span class='mobile-label' aria-hidden='true'>Event</span><span>{h(e['record']['kind'])}</span></td><td role='cell'><span class='mobile-label' aria-hidden='true'>Subject</span><span>{h(e['record'].get('subject', '—'))}</span></td>"
            f"<td role='cell'><span class='mobile-label' aria-hidden='true'>Evidence</span><details><summary>{h(e['record']['id'])}</summary><code>{h(e['sha256'])}</code></details></td></tr>"
            for e in entries)
    table_header = "<thead role='rowgroup'><tr role='row'><th scope='col' role='columnheader'>UTC</th><th scope='col' role='columnheader'>Asset</th><th scope='col' role='columnheader'>Event</th><th scope='col' role='columnheader'>Subject</th><th scope='col' role='columnheader'>Evidence / SHA-256</th></tr></thead>"
    for finding in report["findings"]:
        rows = rows_for(finding["evidence"])
        candidate = candidate_by_alert.get(finding["id"], "Not mapped")
        cards.append(f"""<article><div class="top"><span class="pill {h(finding['severity'])}">{h(finding['severity'].upper())}</span>
<span class="meta">{h(finding['rule'])} · Zone {h(finding['zone'])}</span></div>
<h2>{h(finding['title'])}</h2><p>{h(finding['explanation'])}</p>
<p class="meta">Unverified lead · Subject: {h(finding['subject'] or 'Not attributed')} · Anchor: {h(finding['anchor'])}</p>
<div class="scroll" tabindex="0" role="region" aria-label="Evidence table"><table role="table">{table_header}
<tbody role="rowgroup">{rows}</tbody></table></div>
<div class="notes"><section><h3>Alternative explanations</h3><p>{h(finding['alternatives'])}</p></section>
<section><h3>Suggested analyst action</h3><p>{h(finding['suggested_next_step'])}</p></section></div>
<p class="meta">Finding ID <code>{h(finding['id'])}</code><br>SOC candidate <code>{h(candidate)}</code></p></article>""")
    suppressed = "".join(f"<li>{h(s['rule'])} · {h(s['anchor'])}: {h(s['reason'])} · {h(', '.join(s['evidence_ids']))}</li>"
                         for s in report["suppressions"])
    coverage = "".join(f"<li><strong>{h(n['rule'])} · {h(n['anchor'])}</strong>: {h(n['reason'])} · {h(', '.join(n['evidence_ids']))}</li>"
                       for n in report["coverage_notes"])
    archive_rows = rows_for(report["records"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>GSOC Fusion Center — offline training</title><style>
:root{{color-scheme:dark;font:15px/1.55 system-ui,sans-serif;background:#101722;color:#e6edf5;}}
*{{box-sizing:border-box}}body{{margin:0}}main{{max-width:1160px;margin:auto;padding:28px 24px 60px}}
header{{border-bottom:1px solid #354353;padding-bottom:24px}}h1{{font-size:clamp(26px,4vw,40px);line-height:1.15;margin:10px 0}}h2{{font-size:22px;margin:10px 0}}h3{{font-size:14px;margin:0;color:#9ec9dc}}p{{margin:8px 0}}
.meta{{color:#a9b8c8;font-size:13px;overflow-wrap:anywhere}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(140px,100%),1fr));gap:12px;margin:22px 0}}
.metric,article,.suppressed{{border:1px solid #354353;background:#172332;padding:18px;border-radius:10px}}.metric strong{{display:block;font-size:32px;color:#9de6d5}}
article{{margin:14px 0}}.top{{display:flex;align-items:center;gap:10px}}.pill{{border-radius:5px;padding:3px 9px;font-size:12px;font-weight:700}}.high{{background:#5c3039;color:#ffd3d5}}.medium{{background:#514226;color:#ffe5a9}}
.scroll{{max-width:100%;overflow-x:auto;margin:14px 0}}table{{width:100%;border-collapse:collapse;text-align:left;font-size:13px}}th,td{{padding:10px;border-bottom:1px solid #354353;vertical-align:top}}th{{color:#9ec9dc;background:#202f41}}code{{overflow-wrap:anywhere;word-break:break-all;font-family:ui-monospace,monospace}}summary{{cursor:pointer}}:focus-visible{{outline:2px solid #9de6d5;outline-offset:3px}}li{{overflow-wrap:anywhere;margin:.5em 0}}
.notes{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(240px,100%),1fr));gap:14px}}.notes section{{padding:12px;border-left:3px solid #477e92;background:#202f41}}.notes p{{font-size:14px}}.suppressed{{margin-top:24px}}footer{{margin-top:20px;color:#a9b8c8}}
.mobile-label{{display:none}}@media(max-width:600px){{
main{{padding:20px 16px 40px}}article,.suppressed{{padding:14px}}
table,tbody,tr{{display:block}}thead{{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}}
tr{{padding:8px 0;border-bottom:1px solid #354353}}td{{display:grid;grid-template-columns:76px minmax(0,1fr);gap:8px;padding:5px 0;border:0;overflow-wrap:anywhere}}
.mobile-label{{display:block;color:#9ec9dc;font-weight:600}}td details{{min-width:0}}
}}
</style></head><body><main><header><div class="meta">OFFLINE TRAINING · NO LIVE TELEMETRY</div>
<h1>Cyber-Physical GSOC Fusion Center</h1><p>Investigate synthetic physical access, camera metadata and digital authentication. Findings require analyst validation; no person or incident is confirmed.</p></header>
<div class="metrics"><div class="metric"><span>Unique records</span><strong>{h(report['record_count'])}</strong></div>
<div class="metric"><span>Fusion leads</span><strong>{h(len(report['findings']))}</strong></div>
<div class="metric"><span>SOC candidates</span><strong>{h(len(snapshot['candidates']))}</strong></div>
<div class="metric"><span>Official cases</span><strong>{h(len(snapshot['cases']))}</strong></div></div>
<section class="suppressed"><h2>Replay identity</h2><p class="meta">Copy this exact report SHA-256 for the CLI review:</p><code id="report-sha256">{h(digest(report))}</code></section>
<h2>Investigation queue</h2>{''.join(cards) if cards else '<p>No matching leads. This does not prove that the environment is safe.</p>'}
<section class="suppressed"><h2>Tuning decisions</h2><p>Suppressed leads are retained for review. Suppression is not proof of benign activity.</p><ul>{suppressed or '<li>None in this replay.</li>'}</ul></section>
<section class="suppressed"><h2>Coverage and uncertainty ({h(len(report["coverage_notes"]))})</h2><p>These notes are not additional SOC alerts or measured false negatives. Missing or ambiguous observations do not establish safety.</p><ul>{coverage or '<li>No specific coverage notes in this replay; telemetry may still be incomplete.</li>'}</ul></section>
<section class="suppressed"><details><summary>All accepted synthetic records and SHA-256 references ({h(report["record_count"])})</summary>
<div class="scroll" tabindex="0" role="region" aria-label="All accepted records"><table role="table">{table_header}<tbody role="rowgroup">{archive_rows}</tbody></table></div></details></section>
<footer>Input SHA-256 (canonical sorted unique records): <code>{h(report['input_digest'])}</code><p>Static snapshot only. Suggested actions use deterministic templates, not a real AI model. Use the local review command to record a training disposition.</p></footer>
</main></body></html>"""
