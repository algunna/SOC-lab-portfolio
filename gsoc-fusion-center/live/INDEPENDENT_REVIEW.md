# HERMES independent live GSOC review

**Baseline:** [ATLAS PR #59](https://github.com/algunna/SOC-lab-portfolio/pull/59) at [eb7f561e3807477e212e8b5b45760602d41e405e](https://github.com/algunna/SOC-lab-portfolio/commit/eb7f561e3807477e212e8b5b45760602d41e405e). Reproduced 13 live and 29 offline original tests, JS syntax and actual Chromium browser workflow. Strong foundations: monotonic arrival clock, immutable historical evidence, explicit local simulated escalation, scoped loopback service, same-origin token checks and stale action version rejection.

The offline hardening from [PR #58 at 5fd5249e3e9cd17ed9d049b852e6fc6716f7fb90](https://github.com/algunna/SOC-lab-portfolio/pull/58) is incorporated in this candidate tree using a conflict-free local merge-tree (not a merge of either GitHub PR). It prevents same-second denial alias inflation, exposes missing/ambiguous telemetry, verifies exact offline analyst review artifacts and adds browser checks. This live candidate targets #59; the existing #57, #58, #59 and main remain unchanged.

## Independent findings

| Finding | Severity | Evidence and correction |
| --- | --- | --- |
| H-LIVE-01 | High (analyst record integrity) | Actual baseline Chromium: local client A selected FUS-01 at v1 and entered a rationale. Client B stopped/replaced the shift and advanced to the same FUS-01 at v1 before A polled. A kept the prior selection, save stayed enabled and the old rationale was accepted into the new run. Fixed by clearing draft/selection on run-ID change, binding form to run and revision, disabling interaction while writing, and discarding stale rationale when acknowledging new evidence. Real browser regression verifies rejection/reset. |
| H-LIVE-02 | High (reassessment availability) | Baseline allowed 20 notes before the delayed grant, then rejected all analyst actions even after withdrawal/reset to needs evidence. Action quota is now 20 per distinct evidence revision, with lifetime count/history retained; current evidence can be reassessed without erasing prior notes. Stale revision still rejected. |
| H-LIVE-03 | Medium (UI consistency and export) | Original asynchronous poll lacked an ordering guard and export was not bound to the selected shift. New mutation epoch rejects delayed pre-write GET responses; failure never auto-replays; actual browser regression deliberately holds a GET, commits review, releases old snapshot and checks UI still shows the accepted review. Export requires exact run ID; replaced run URL returns 409. |
| H-LIVE-04 | Medium (availability) | Single-request HTTP server could stall normal requests behind a slow/uncompleted local connection. Bounded threaded request handling (eight slots, socket timeout) keeps an incomplete connection from blocking a second test client. Saturation and trust limitations remain; this is not a production service. |
| H-LIVE-05 | Medium (evidence visibility and console usability) | Integrating #58 exposes coverage notes without adding alerts; console displays device/subject, related withdrawal evidence arrival and mobile stacked evidence cells. Raw rationale length is bounded, and a closed benign finding must reopen before severity changes. Screenshots of real desktop/mobile viewport inspected. |
| H-LIVE-06 | Medium (cross-lab integration) | Original export normalized records but did not run sealed ingestion. New explicit handoff validates completed fixed fixture, record order/count, report digest and declared projected alerts; recomputes from fixture and runs existing actual contract, ingestion, correlation and command center. Modified/partial export rejected before output. Real timed HTTP export exercised in tests. No analyst notes or approvals imported, no live SIEM request or automatic case creation. |

## Verification results

- Combined tree: **21/21 live tests, 40/40 offline GSOC tests, 583/583 tests across 22 repository suites**; 88 documentation links; JS syntax passed. No live collector claimed.
- Actual main-entry server started on an ephemeral loopback port, replayed all 40 mixed events at 4×, recorded one simulated escalation and exported the exact completed run. The handoff CLI produced a sealed batch (5 accepted, zero rejects/duplicates; 5 unverified candidates; 0 cases), report SHA-256 `34c3a9d7ff354287d78b4bdacf8c8f63f234b51d948a8ffc6a9f43e53475f759`.
- Real Chromium 158 browser regression: desktop 1440×1000, mobile 390×844, late evidence, replacement shift, run-pinned export and delayed GET after accepted write. Original ATLAS baseline browser smoke passed too. Browser screenshots captured and reviewed.

## Verification boundaries

The 40-record mixed shift still yields 7 ever-emitted leads, 2 withdrawals, 5 final unverified leads and 5 coverage notes. Authored 18-label results remain ever-emitted 3 TP / 4 FP / 9 TN / 2 FN, final 3 TP / 2 FP / 11 TN / 2 FN. These are not independent real-world detection rates. Case escalation inside the simulator is a training disposition, never an official case or a facility control action.

Actual local real-time HTTP, desktop Chrome and mobile-sized touch-capable browser tested. Independent browser test verifies delayed telemetry, cross-shift draft invalidation, protected export and stale response handling. Synthetic handoff uses the existing sealed offline SOC workflow; it is not a live Splunk/Wazuh deployment. No real badge/camera, employer records, production endpoint, real model, credential or external service accessed. No durable authentication, persistence, real phone test or production MTTD/MTTR evidence. Export consistency is not a signature; deliberately crafted synthetic fixture exports can reproduce the same digest.

**Recommended next gate:** review and reconcile stacked PRs first, then Founder runs the simulator locally and captures actual Splunk/Wazuh source ingestion with synthetic data against an authorized instance. Do not claim live SIEM readiness until that evidence exists.
