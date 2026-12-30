# Cyber-Physical GSOC Fusion Center

**Status:** Offline, synthetic training prototype. No employer, real people, footage, real access records, live services or security-control actions.

## Purpose

A portfolio investigation exercise combining physical security operations (badge access, camera and door metadata) with SOC monitoring (workstation authentication). Correlation is evidence for triage, not proof of identity, intent, or an incident. The project is intended to demonstrate the transition from GSOC operations to cybersecurity analysis.

## Architecture

```text
Synthetic access / camera / authentication JSONL
  -> strict source, event, inventory and timestamp validation
  -> deduplication + deterministic cross-source hypotheses
  -> evidence timeline, SHA-256 references, analyst guidance
  -> normalized SOC alert contract v1
  -> existing sealed ingestion and candidate correlation (read-only)
  -> Command Center JSON + local HTML investigation dashboard
  -> optional explicit local training disposition (separate record)
```

No network, real LLM, cloud credentials, camera connector, biometric analysis, physical control commands or automatic case promotion. The triage guidance is a **deterministic mock of assistant recommendations**, not measured AI performance. The existing SOC pipeline receives one derived alert per fusion finding (source `other`); the cross-source link is established in the fusion layer, not by modifying the Command Center grouping algorithm.

## Run from the repository root

Python 3.12. Only the existing SOC contract dependencies are needed; the fusion layer uses the Python standard library.

```bash
python -m pip install -r soc-event-contract/requirements.txt
python -m unittest discover -s gsoc-fusion-center/tests -v
python gsoc-fusion-center/evaluate.py
python gsoc-fusion-center/run.py replay --out-dir gsoc-training-output
```

Open `gsoc-training-output/dashboard.html` locally in a browser (no server). Inspect `fusion-report.json` for the full correlated evidence, `alerts.jsonl` for normalized alerts, `sealed-soc/health.json` and `command-center.json` for the existing integration. `summary.json` is the completion indicator; don't use incomplete output after an error. The replay refuses to overwrite an existing directory.

## Source contract

All events use fixed, synthetic vocabulary: `lab-...` record ID, UTC whole-second timestamp, source, kind and inventory asset. Only access grants/denials and auth records carry a predefined synthetic subject. Each asset maps to its fictional zone. Cameras and door sensors do not identify people. The source identities and inventory mappings are scenario assumptions, not authenticated real-world observations.

| Source | Events | Mapping |
| --- | --- | --- |
| access | badge_denied, badge_granted, door_alarm | reader-alpha/bravo/charlie |
| video | motion_observed, camera_offline, camera_online | camera-alpha/bravo/charlie |
| auth | local_success, remote_success | station-alpha/bravo/charlie |

Input is a bounded, local JSONL file (256 KiB, 512 rows, 1 KiB per row). Strict field validation rejects unknown keys, duplicate JSON keys, invalid IDs/timestamps, unregistered assets and conflicting repeated IDs. Identical record IDs and content deduplicate. Distinct IDs with identical denial reader/subject/second do not establish independent attempts; their multiplicity remains unknown, and the report retains the original records. Order is deterministic; records with tied timestamps do not establish a trustworthy sequence. The record hash is a content checksum, not an authenticated collector signature.

## Detection logic

| Rule | Evidence relationship | Provisional severity |
| --- | --- | --- |
| FUS-01 | At least three distinguishable access denial observations (same reader, subject and second counts once) within five minutes strictly before a successful local authentication, sharing synthetic subject and zone; tuned to suppress when a badge grant is observed strictly after the last denial and before sign-in | High |
| FUS-02 | Door alarm and nearest motion-observation metadata within two minutes either side, same zone; no person identified | Medium |
| FUS-03 | Latest unambiguous camera health record strictly before a door alarm is offline and within five minutes, same zone; restoration or tied conflicting health states prevent a finding | High |

Thresholds are lab design choices, not site security policy. No MITRE technique or malicious attribution is assigned based on temporal association alone. Remote auth excluded from FUS-01 because it cannot establish proximity. Suppressed findings leave a reason and evidence references in the report; actual compromise may still occur despite an observed grant.

## Reproducible investigation results

The included [events](fixtures/events.jsonl) contain 40 unique records; the separately stored [labels](fixtures/labels.json) describe 18 authored rule/anchor decisions. They are small, synthetic and **not independent** of the rule author. A positive label means the scenario merits investigation, not a proven attack.

| Evaluation | TP | FP | TN | FN |
| --- | ---: | ---: | ---: | ---: |
| Untuned baseline | 3 | 3 | 10 | 2 |
| Tuned replay | 3 | 2 | 11 | 2 |

The later-grant tuning removes one expected benign retry alert. Known remaining false positives: reader fault without recorded grant; authorized maintenance with motion. Known misses: incomplete badge telemetry; missing camera health telemetry. Do not extrapolate precision/recall to real sites or use these rules to deny access.

Expected tuned integration: **5** normalized leads, **5** unverified SOC candidates, **0** automatic cases. One suppression and five coverage/uncertainty notes are documented. These notes are not additional SOC alerts or measured false negatives. The complete record/hash index resolves both suppression and uncertainty references. The [investigation walkthrough](INVESTIGATION.md) explains how to review each evidence source and justify escalation.

## Analyst review (optional)

Choose a finding ID and copy the exact report SHA-256 from the dashboard. Use the same input file as replay (the default fixture is used below):

```bash
python gsoc-fusion-center/run.py review --replay-dir gsoc-training-output --report-sha256 REPORT_SHA256 --finding FINDING_ID --out gsoc-training-output/training-review.json
```

The console recomputes the report from the selected source, checks it against the pinned digest, validates the complete replay (including the existing sealed SOC batch, projection, dashboard and summary), maps the finding to its candidate, and requires typing the exact displayed review commitment. It checks again after confirmation and refuses review output inside the sealed directory. The new v1.1 record binds the disposition to the report, finding, candidate ID and candidate content digest; it also records the SOC snapshot digest. These are local consistency checks, not tamper-proof or an atomic lock against concurrent hostile writers. No real reviewer authentication, role enforcement, signature, or durable audit store is supplied. The local review record is not an official case or real approval to execute anything. A test exercises the console using scripted input; an actual human should perform their own review.

## Tests and limitations

See [tests](tests/test_fusion.py) and [GitHub Actions](../.github/workflows/gsoc-fusion-center.yml). The suite covers digest-pinned review, stale/tampered/incomplete replay, indistinguishable denial observations, coverage notes, boundaries, missing/wrong subject and zone, duplicate record identity, restored/conflicting camera health, false-positive tuning, malformed inputs, evidence digests, template escaping, new-only outputs, exact review confirmation and real offline SOC ingestion, including zero findings.

For actual-browser smoke testing, use an existing Chrome/Chromium and a temporary test environment with Playwright 1.62.0. From the repository root:

```bash
python gsoc-fusion-center/browser_smoke.py gsoc-training-output --chrome PATH_TO_CHROME --screenshots gsoc-browser-evidence
```

CI installs Playwright solely for this optional browser verification and uses the hosted runner's Chrome. The smoke test checks desktop and mobile viewport rendering, disclosure widgets, hashes, candidate IDs, internal evidence layout and absence of remote requests. It is not a physical-device or real-telemetry test. See [independent review](INDEPENDENT_REVIEW.md).

Only synthetic and sanitized data is supported. No raw CCTV, location intelligence, actual badge access, external service API or production endpoint telemetry; no authentication between local processes; hashes are not tamper-proof; input and output paths assume a trusted local operator and workspace. Clock accuracy, missing records, duplicate IDs assigned to the same physical event, and inaccurate inventory relationships can invalidate correlations. FUS-02 uses retrospective replay (later motion may be included), not a real-time stream. The local review does not modify the sealed SOC batch, and separate legacy case promotion is intentionally not invoked. Future work: independent labeled datasets, per-device clock quality, authenticated collectors, signed evidence, real model evaluation and sandboxed role-controlled review.

## Optional live simulator

[Start the interactive GSOC training console](live/README.md) for accelerated synthetic event arrivals, delayed telemetry, a revision-aware alert queue, human review and end-of-shift scoring. The completed simulator export can feed the same sealed offline SOC workflow through its explicit handoff command. No paid services or live security systems.
