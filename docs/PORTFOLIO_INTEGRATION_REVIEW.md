# SOC portfolio integration — TITAN review handoff

**Scope:** consolidate existing feature and remediation work into one temporary review branch. No main merge, spending, real collector startup, deployment, live credentials, employer records, or external communications. Review is independent of the build author; passing tests alone do not approve merging.

## Exact source manifest

Main baseline: [facf4ac7120c25110e5f19b404f2180399612510](https://github.com/algunna/SOC-lab-portfolio/commit/facf4ac7120c25110e5f19b404f2180399612510).

| PR | Pinned head | Inclusion |
| --- | --- | --- |
| [#51](https://github.com/algunna/SOC-lab-portfolio/pull/51) | `2451f5d1edba549bdcd329e01cdf418a236d8277` | Ancestor of #52 |
| [#52](https://github.com/algunna/SOC-lab-portfolio/pull/52) | `8a64bb719360b6147150d9db46fac1ccefc49b10` | Hardened enterprise track, shared authentication window, Zeek-shaped synthetic projection |
| [#53](https://github.com/algunna/SOC-lab-portfolio/pull/53) | `8dce522b307b1c931fbd023720d28fa790c9a2e2` | Hardened API security, includes merged #54 |
| [#55](https://github.com/algunna/SOC-lab-portfolio/pull/55) | `2688994fbcb85b3c715a0dd899fd00a59bfc7cc4` | Hardened AI gateway, includes merged #56 |
| [#57](https://github.com/algunna/SOC-lab-portfolio/pull/57) | `4c3eb889d71a832cfa33e1534b09a1a2675cd0a6` | Ancestor of #59 and #60 |
| [#58](https://github.com/algunna/SOC-lab-portfolio/pull/58) | `5fd5249e3e9cd17ed9d049b852e6fc6716f7fb90` | Offline GSOC corrections incorporated in #60; core fusion/review/dashboard/test/workflow bytes identical |
| [#59](https://github.com/algunna/SOC-lab-portfolio/pull/59) | `eb7f561e3807477e212e8b5b45760602d41e405e` | Ancestor of #60 |
| [#60](https://github.com/algunna/SOC-lab-portfolio/pull/60) | `6fc3fc52c3602715e99d0fdddde42bdb4737902b` | Combined GSOC live/offline hardening and handoff |

Resolved one conflict in CHANGELOG.md by retaining both GSOC entries and the enterprise entry. The API and gateway README/CHANGELOG additions merged automatically; the root README now leads with three demos and preserves the other investigations. Code from the latest hardened lanes is preserved, rather than reapplying duplicate fixes. Test-only integration harness and one CI workflow added. No existing feature branches or PRs modified.

## What was excluded

- [#50](https://github.com/algunna/SOC-lab-portfolio/pull/50) stays separate. Post-reboot Windows connectivity evidence is pending; VPN filtering is a hypothesis, not established attribution. Employer privacy remains a requirement.
- [#9](https://github.com/algunna/SOC-lab-portfolio/pull/9) at `338f4f5a83f1dd576169093b3aef2381cac12b60` is a retirement candidate, not included or closed. Main already has the stricter scoped detector in [#49](https://github.com/algunna/SOC-lab-portfolio/pull/49) (merged commit `47ca15f`). Reproduced a synthetic 3 failures → success → 3 failures sequence: #9 falsely emits a high alert, main emits none. Two distinct five-failure bursts separated by success yield two total alerts in #9, three in main (both bursts + success-after-burst); the old global triggered set suppresses a second burst. Main's existing legacy CI exercises the improved detector and 25 tests, including inclusive window, event/account/source separation, resets, timestamp normalization and ambiguity. Recommend closing #9 as superseded only after Founder approval; no attempt to force its older implementation into main.

## Reproduce the combined evidence (Python 3.12)

Use three independent environments (API and gateway lock versions conflict). On Linux/macOS:

```bash
python -m venv .venv-core
python -m venv .venv-api
python -m venv .venv-gateway
.venv-core/bin/python -m pip install -r soc-event-contract/requirements.txt -r sigma-detection-lab/requirements.txt
.venv-api/bin/python -m pip install -r api-security-lab/requirements-lock.txt
.venv-gateway/bin/python -m pip install -r ai-security-gateway/requirements-lock.txt
.venv-core/bin/python scripts/verify_portfolio_integration.py --api-python .venv-api/bin/python --gateway-python .venv-gateway/bin/python --out-dir portfolio-verification
```

On Windows, replace each `bin/python` with `Scripts/python.exe`. Output directory must be new; keep the resulting synthetic files local. The exact lock coverage check prevents mixed API and gateway installations. The verifier runs each discovered Python suite independently, then runs the API/Gateway demo entrypoints, enterprise fixture projection, actual loopback accelerated GSOC mixed simulation and its completed-export handoff. It feeds all four normalized inputs to the existing batch health and sealed correlation pipeline. It requires exact alert-to-candidate conservation, no cross-lab candidate grouping, no rejects/duplicates and no automatic cases.

A disposable synthetic-only case rehearsal proves missing approval and a tampered copy are refused before DB creation, explicitly simulated approval creates one training case, repeat promotion is rejected, and a read-only case dashboard preserves the database and sealed batch. The simulated approval is not a claim of real analyst authorization, a real incident or a true positive.

## Local combined evidence

Fresh core, API and gateway environments: all three passed `pip check`; API lock matches 21 installed packages and AI gateway lock matches 29. **692 tests across 25 separate suites** passed on the combined candidate. Local detailed counts: GSOC 40 offline + 21 live, API 32, AI gateway 48, enterprise 29, existing shared/legacy suites 522.

| Source | Accepted alerts | Unverified candidates |
| --- | ---: | ---: |
| API application security | 5 | 2 |
| AI gateway | 10 | 2 |
| Enterprise track | 11 | 10 |
| GSOC mixed shift | 5 | 5 |
| **Combined** | **31** | **19** |

Zero rejections, duplicate events, cross-lab candidate merges or automatic cases. Missing approval, tampered batch and duplicate promotion rejected; one explicitly simulated training case opened. Sealed batch and DB unchanged by the read-only dashboard. These are observed results from synthetic fixtures, not accuracy, live SIEM, production deployment or real incident evidence. Actual Chromium 158 desktop/mobile GSOC offline and live smoke also passed on the combined tree, including late-evidence and stale-poll browser regressions. Dependency-advisory workflows remain separate acceptance evidence.

## Independent TITAN review request

Review the exact integration PR head, not the earlier individual green checks. Confirm:

1. All eight source heads and the final tree match the manifest; changes are only intended docs, test harness and preserved feature fixes. No duplicate GSOC implementation, omitted remediation, employer-specific change, or relaxed security control. Inspect the root README and changelog.
2. API and gateway run in separate locks; rerun exact lock coverage, strict advisory scans, actual API socket and MCP stdio integrated demo tests. Reject any claim that lexical instruction filtering proves real-model security.
3. Review GSOC run/version binding, stale polling/withdrawal, late telemetry, evidence coverage, strict replay/export, browser desktop/mobile, and sealed handoff. Check that no retired or uncertain evidence silently authorizes escalation.
4. Confirm enterprise synthetic observations are not production findings and the shared auth window does not regress existing Windows detection.
5. Verify four-lab batch boundaries and explicit manual approval; try a corrupted artifact and missing/duplicate approval. Confirm outputs are synthetic-only and no live Splunk/Wazuh access, real-model call, unauthenticated public service or automatic containment exists.

Return exact-head findings, severity, affected path/test, corrected confidence and GO/CONDITIONAL GO/NO-GO **for merging the candidate as an offline portfolio only**. Live SIEM, actual user reproduction, lower-risk credential practices, real model validation and real phone checks remain separate. Founder approval is required before merging main or closing original PRs.

### Previous independent evidence

- [GSOC offline review](../gsoc-fusion-center/INDEPENDENT_REVIEW.md)
- [GSOC live review](../gsoc-fusion-center/live/INDEPENDENT_REVIEW.md)
- [AI gateway independent review](../ai-security-gateway/INDEPENDENT_REVIEW.md)
- [API lab investigation](../api-security-lab/INVESTIGATION.md)
- [Enterprise evidence and limits](../enterprise-security-lab/EVIDENCE.md)
- [Native Splunk acceptance checklist](LIVE_SPLUNK_ACCEPTANCE.md)
