"""Generate a self-contained, escaped, read-only training dashboard."""
from html import escape

def h(value):
    return escape(str(value), quote=True)

def render(report, snapshot):
    cards = []
    for finding in report["findings"]:
        rows = "".join(
            f"<tr><td>{h(e['record']['ts'])}</td><td>{h(e['record']['source'])}</td>"
            f"<td>{h(e['record']['kind'])}</td><td>{h(e['record']['subject'] if 'subject' in e['record'] else '—')}</td>"
            f"<td><details><summary>{h(e['record']['id'])}</summary><code>{h(e['sha256'])}</code></details></td></tr>"
            for e in finding["evidence"])
        cards.append(f"""<article><div class="top"><span class="pill {h(finding['severity'])}">{h(finding['severity'].upper())}</span>
<span class="meta">{h(finding['rule'])} · Zone {h(finding['zone'])}</span></div>
<h2>{h(finding['title'])}</h2><p>{h(finding['explanation'])}</p>
<p class="meta">Unverified lead · Subject: {h(finding['subject'] or 'Not attributed')} · Anchor: {h(finding['anchor'])}</p>
<div class="scroll"><table><thead><tr><th>UTC</th><th>Source</th><th>Event</th><th>Subject</th><th>Evidence / SHA-256</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<div class="notes"><section><h3>Alternative explanations</h3><p>{h(finding['alternatives'])}</p></section>
<section><h3>Suggested analyst action</h3><p>{h(finding['suggested_next_step'])}</p></section></div>
<p class="meta">Finding ID <code>{h(finding['id'])}</code></p></article>""")
    suppressed = "".join(f"<li>{h(s['rule'])} · {h(s['anchor'])}: {h(s['reason'])} · {h(', '.join(s['evidence_ids']))}</li>"
                         for s in report["suppressions"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>GSOC Fusion Center — offline training</title><style>
:root{{color-scheme:dark;font:15px/1.55 system-ui,sans-serif;background:#101722;color:#e6edf5;}}
*{{box-sizing:border-box}}body{{margin:0}}main{{max-width:1160px;margin:auto;padding:28px 24px 60px}}
header{{border-bottom:1px solid #354353;padding-bottom:24px}}h1{{font-size:clamp(26px,4vw,40px);line-height:1.15;margin:10px 0}}h2{{font-size:22px;margin:10px 0}}h3{{font-size:14px;margin:0;color:#9ec9dc}}p{{margin:8px 0}}
.meta{{color:#a9b8c8;font-size:13px;overflow-wrap:anywhere}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:22px 0}}
.metric,article,.suppressed{{border:1px solid #354353;background:#172332;padding:18px;border-radius:10px}}.metric strong{{display:block;font-size:32px;color:#9de6d5}}
article{{margin:14px 0}}.top{{display:flex;align-items:center;gap:10px}}.pill{{border-radius:5px;padding:3px 9px;font-size:12px;font-weight:700}}.high{{background:#5c3039;color:#ffd3d5}}.medium{{background:#514226;color:#ffe5a9}}
.scroll{{overflow-x:auto;margin:14px 0}}table{{width:100%;border-collapse:collapse;text-align:left;font-size:13px}}th,td{{padding:10px;border-bottom:1px solid #354353;vertical-align:top}}th{{color:#9ec9dc;background:#202f41}}code{{overflow-wrap:anywhere;word-break:break-all;font-family:ui-monospace,monospace}}summary{{cursor:pointer}}
.notes{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}}.notes section{{padding:12px;border-left:3px solid #477e92;background:#202f41}}.notes p{{font-size:14px}}.suppressed{{margin-top:24px}}footer{{margin-top:20px;color:#a9b8c8}}
</style></head><body><main><header><div class="meta">OFFLINE TRAINING · NO LIVE TELEMETRY</div>
<h1>Cyber-Physical GSOC Fusion Center</h1><p>Investigate synthetic physical access, camera metadata and digital authentication. Findings require analyst validation; no person or incident is confirmed.</p></header>
<div class="metrics"><div class="metric"><span>Unique records</span><strong>{h(report['record_count'])}</strong></div>
<div class="metric"><span>Fusion leads</span><strong>{h(len(report['findings']))}</strong></div>
<div class="metric"><span>SOC candidates</span><strong>{h(len(snapshot['candidates']))}</strong></div>
<div class="metric"><span>Official cases</span><strong>{h(len(snapshot['cases']))}</strong></div></div>
<h2>Investigation queue</h2>{''.join(cards) if cards else '<p>No matching leads. This does not prove that the environment is safe.</p>'}
<section class="suppressed"><h2>Tuning decisions</h2><p>Suppressed leads are retained for review. Suppression is not proof of benign activity.</p><ul>{suppressed or '<li>None in this replay.</li>'}</ul></section>
<footer>Input SHA-256 (canonical sorted unique records): <code>{h(report['input_digest'])}</code><p>Static snapshot only. Suggested actions use deterministic templates, not a real AI model. Use the local review command to record a training disposition.</p></footer>
</main></body></html>"""
