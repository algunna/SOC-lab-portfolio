# Live GSOC training simulator

This optional extension of the [offline fusion lab](../README.md) turns its existing synthetic fixtures into an accelerated, finite event stream and interactive analyst console. No real site, employee, footage, account, credential, network target or endpoint is involved.

## Launch on your own PC

From the repository root, with Python 3.12:

```bash
python gsoc-fusion-center/live/server.py
```

Open **http://127.0.0.1:8765** in a browser on that same PC. If the port is busy, use `--port 8766` and open the address printed in the terminal. Stop the console with Ctrl+C. No new app dependencies or paid services. The server uses Python's standard library and binds exclusively to IPv4 loopback.

Select a scenario (mixed, identity or facilities) and a playback rate. Start a shift; the server releases records without waiting for a browser request. The browser polls the local API every 700 ms. Event timestamps belong to the fictional fixture; elapsed arrival time is measured on the local monotonic clock. The mixed shift releases 40 records in roughly 32 seconds at 1× (8 seconds at 4×), not a real operational shift.

## Interview demonstration

1. Start **Mixed shift** at 1×; watch access, auth and camera metadata arrive.
2. Select the first identity finding; inspect its source timestamps, evidence hashes, subject/zone assumptions and alternatives.
3. Set the disposition to investigating, add a note, assign severity and manually record a *simulated* escalation. The exact run ID and current version are checked server-side. An escalation requires an active lead in investigation; no external notification is sent and no official SOC case is created.
4. Observe a later badge grant and camera-restoration record arriving out of order. A finding can be withdrawn because its condition no longer holds. A changed or withdrawn finding invalidates its earlier disposition, resets status to needs evidence, increments the version and retains previous evidence, severity and review history. A stale browser must explicitly acknowledge the current version before recording a review.
5. After all events arrive, examine the detector evaluation and scenario explanations. Export the current shift as JSON before starting another; it includes the records that arrived, historical reviews and currently valid normalized alerts. It is not a sealed or authenticated case record.

**Stop** leaves the current partial shift available for inspection but does not provide a final score. Starting another shift after stop/completion requires replacement confirmation and erases in-memory state. Browser reload alone preserves the server's current shift. Server restart does not.

## Scenario and scoring

The simulation uses the same [40 event records](../fixtures/events.jsonl) and [18 authored labels](../fixtures/labels.json) as the offline lab. The fixture includes missing badge and camera observations, benign maintenance, identity-related leads and camera outages. Two records are deliberately delayed in arrival order; their source times remain unchanged. The three presets select subsets, not independently generated datasets. A background worker runs the original offline fusion algorithm against the bounded arrived prefix at each release; this is a finite replay, not an incremental production stream processor.

| Mixed shift detector evaluation | TP | FP | TN | FN |
| --- | ---: | ---: | ---: | ---: |
| Ever emitted | 3 | 4 | 9 | 2 |
| Final active after delayed records | 3 | 2 | 11 | 2 |

The seven initially emitted leads include two later withdrawn candidates. The final five leads are the same as the tuned offline replay. Scores reflect the small authored fixture only; late evidence can change the detector result but cannot conclusively establish benign activity. Scenario labels are revealed by the console only after successful completion (the source file remains openly available, so this is not a secure exam). The first detection delay is measured from anchor arrival to first lead emission; first review delay is measured from lead emission to the first analyst action. Neither is a production MTTD/MTTR estimate, and playback speed affects the measures. The results do not grade the person's competence.

## Boundaries

Only fixed, validated synthetic fixtures may be replayed. The application has no live camera, badge-controller, endpoint, AI model, external SIEM or network integration. The export includes normalized v1 alerts for the existing Command Center path; it does not transmit to Splunk or Wazuh. The original offline lab continues to demonstrate sealed ingestion. No raw footage or face matching; no control or containment commands.

The console is a trusted-local-operator training tool, not a multi-user service: no real authentication, RBAC, TLS, persistent DB, audit signature or durable evidence store. The loopback host, same-origin check, session token for writes, bounded JSON/action input, exact revisions, CSP and text-only rendering reduce accidental local cross-origin/stale actions but do not authenticate another local process. The single HTTP server uses a socket timeout; it is not hardened against local denial of service. Do not expose it through a tunnel or reverse proxy. No external CDN or browser assets. No raw user notes are logged server-side. Export files can contain analyst notes: use synthetic information only. No automatic review or escalation.

## Tests

```bash
python -m unittest discover -s gsoc-fusion-center/live/tests -v
node --check gsoc-fusion-center/live/static/app.js
```

The test suite covers deterministic scheduling, late-record retraction, revision guards, explicit workflow, after-stop score refusal, replacement, snapshots, input/action bounds, same-origin/host/token checks, static content and a real loopback HTTP replay with review and export. The existing offline suite remains separate.

Optional browser verification uses Playwright as a test-only dependency, with Chrome or installed Playwright Chromium: `python gsoc-fusion-center/live/browser_smoke.py`. It exercises browser controls, stream, review, escalation and responsive page bounds. Screenshots are written to a new local output directory by default; no image assets are needed for the console.
