# Digital Forensics and Incident Response — SOC Investigation Lab

**Status:** Offline synthetic training. This module demonstrates preservation, forensic timeline reconstruction, alert review and explicit case escalation through the existing SOC Command Center. Nothing collects from or controls a real device.

## Purpose

Reconstruct an identity/endpoint/network investigation from four fictional sources, preserve byte-level evidence references, test detection and suppression choices, and decide what additional evidence is needed before an incident can be confirmed. The lab is complementary to the GSOC Fusion Center; it uses the shared [SOC Event Contract](../soc-event-contract/README.md), [sealed ingestion](../soc-event-ingestion/README.md), [incident correlation](../soc-incident-correlation/README.md), [Command Center](../soc-command-center/README.md) and [manual case promotion](../soc-case-promotion/README.md) without modifying those components. No branch dependency on the GSOC drafts.

```text
Fixed synthetic auth, endpoint, network and change logs + text artifacts
    -> exact-byte capture and inventory (SHA-256)
    -> strict typed evidence and UTC timeline
    -> cross-source hypotheses, coverage gaps and suppression evidence
    -> normalized v1 alerts -> verified sealed SOC batch
    -> read-only forensic report and Command Center snapshot
    -> optional local human disposition -> separate explicit training case approval
```

## Start here

Python 3.12, existing SOC validator dependency; all DFIR implementation code uses the standard library. From the repository root:

```bash
python -m pip install -r soc-event-contract/requirements.txt
python dfir-investigation/run.py prepare --out-dir dfir-training-01
python dfir-investigation/run.py verify --run-dir dfir-training-01
python dfir-investigation/run.py evaluate
```

The output directory must be new. Open `dfir-training-01/investigation.html` in a local browser for the findings, UTC timeline, coverage, artifact verification and evidence inventory. For the existing read-only SOC dashboard:

```bash
python soc-command-center/src/dashboard.py --data dfir-training-01/command-center.json
```

Open the printed loopback URL on the same PC. The generated initial snapshot contains no local training cases. Stop the dashboard with Ctrl+C. Keep all artifacts local; never expose it through a tunnel.

## What is preserved

The case contains 18 fictional source records and two harmless text artifacts, not actual EVTX/Sysmon, PCAP, disk or memory captures. Only the repository fixture can be captured by the CLI. Each preserved source file is copied byte-for-byte and inventoried with length and SHA-256. A random capture ID and local UTC acquisition timestamp describe the copy operation, not a source event. The manifest is written last. Verification reads bounded regular files, checks exact filenames and byte hashes, compares to the fixed fixture, and reconstructs the complete timeline from those bytes; the report contains the preserved source filename, line number, SHA-256 of the original line bytes (including line ending), full file digest and original timestamp and raw UTF-8 line text, including its line ending. The expandable timeline shows both timestamps, subject, session, process ID, source line and hashes. Timestamp offsets normalize to UTC, and equal timestamps are not proof of causal order. Source files are never modified.

| Source | Content |
| --- | --- |
| [Authentication](fixtures/auth.jsonl) | Fictional sign-in result and context, scoped to host/user/session |
| [Endpoint](fixtures/endpoint.jsonl) | Synthetic process/profile and file observations with expected artifact SHA-256 |
| [Network](fixtures/network.jsonl) | Fictional connection metadata, a process reference and allowlisted .test names |
| [Change](fixtures/change.jsonl) | A deliberately scoped training approval and an unrelated control |
| [Artifact A](fixtures/artifact-a.txt), [Artifact B](fixtures/artifact-b.txt) | Harmless text marker files; no executable or malware |

All records use bounded, allowlisted synthetic fields. Unknown fields, invalid IDs, duplicate IDs or JSON keys, ambiguous process identity, invalid offsets and oversized or non-UTF-8 record data fail closed. Exact fixture bytes are forced by Git attributes to avoid Windows line-ending changes. Artifact equality demonstrates captured bytes matching a synthetic observation, not a real file acquisition or an authenticated chain of custody. The hashes do not prove where a record originated.

## Detection logic and tuning

| Rule | Required evidence | Review priority |
| --- | --- | --- |
| DFIR-01 | An unexpected process follows one uniquely latest successful unfamiliar sign-in in the same declared host, subject and session within five minutes. A preceding scoped approved-change record for the exact process in the same window suppresses the tuned lead. | High |
| DFIR-02 | An unexpected process is followed by a file observation whose captured artifact hash matches and then an unreviewed connection, all in the same host/subject/session/process and within five minutes, with strictly ordered timestamps. | Medium |

The rules represent local lab design choices, not universal site policy. Missing or ambiguous authentication, a hash mismatch, an unreviewed connection without a preceding hash-matching file observation, or an unreviewed connection without an exact-scope earlier process within five minutes are surfaced as coverage notes; they are not added as automatic alerts. Neither a process label nor a .test destination demonstrates malware, compromise, exfiltration, or real network traffic. A change record can be inaccurate or misused; suppression does not prove legitimacy. No MITRE technique is assigned without sufficient evidence.

The separately stored [labels](fixtures/labels.json) are an authored exercise, **not independent validation**. Positive means the scenario author stipulates that a relationship merits investigation, not confirmed malicious activity.

| Evaluation | TP | FP | TN | FN |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 2 | 2 | 3 | 1 |
| Scoped-change tuned | 2 | 1 | 4 | 1 |

The tuned run yields 3 normalized alerts, 2 unverified candidate groups, 1 suppression and 3 coverage notes. One benign maintenance false positive is removed; an author-labeled benign activity without matching change documentation still alerts. A simulated identity concern lacking linked authentication telemetry is missed. A standalone orphaned connection is a coverage-only control outside the eight process-anchored labeled checks; it adds no lead or candidate. Do not extrapolate the eight labeled checks to operational detection rates.

## Optional review and escalation

Read the findings and choose an exact candidate ID printed by preparation. The [analyst walkthrough](INVESTIGATION.md) offers suggested evidence checks and interview questions.

```bash
python dfir-investigation/run.py review --run-dir dfir-training-01 --candidate-id CANDIDATE_FROM_OUTPUT
```

The console independently verifies preserved bytes, regenerated report, normalized alerts, sealed SOC reports, HTML and initial dashboard. Enter one disposition, rationale, alternative explanations and recommended next evidence/response step (synthetic facts only). Type the exact displayed `REVIEW <digest>` confirmation. The review file is created once, separately from the sealed evidence and SOC batch. It binds the candidate, capture ID and report digest to the operator's disposition. It does not create a case. Review for only one candidate per training run; use a separate new run for another exercise.

An escalated review can optionally be promoted using a second, separately initiated action:

```bash
python dfir-investigation/run.py approve --run-dir dfir-training-01 --review-digest DIGEST_FROM_REVIEW --approve-training-case
```

Promotion independently verifies the run and review, checks that the review authorizes escalation, and delegates to the existing case promoter using the verified candidate objects. It writes one synthetic open case in a new SQLite database, retains the evidence references and binds the review digest in the case history. The resulting case remains unverified. No external escalation, automation, incident confirmation or containment occurs. The initial report and sealed batch remain unchanged. A version 2.0 receipt binds the capture, manifest, report, candidate and review digests to the exact byte lengths and SHA-256 hashes of the completed SQLite database, case export, review copy and approved dashboard. The matching root `approval-completion.json` is written last; an interrupted or partial approval is refused. Verification reads the hashed SQLite bytes in a query-only in-memory connection, checks the exact expected schema, single open case, severity, candidate/alert mappings, ordered evidence and full review notes, then reconstructs the expected case export and dashboard. It rejects semantic tampering even when the receipt and completion marker are recalculated. The run refuses repeat promotion into the same output directory.

Before displaying the approved snapshot, run verification again:

```bash
python dfir-investigation/run.py verify --run-dir dfir-training-01
```

Verification now checks any stored review and, if approval artifacts or marker exist, the entire completed approval. The initial snapshot remains at zero cases; the verification output includes a separate `approved_case` receipt when present. The revised fixture/report and receipt are not backward-compatible with old run directories. Preserve old runs untouched; create a new directory for this version. Approved artifacts are immutable training snapshots; later case edits will fail verification rather than being silently accepted.

Open the read-only approved snapshot:

```bash
python soc-command-center/src/dashboard.py --data dfir-training-01/approved-case/command-center.json
```

## Tests and evidence

```bash
python -m unittest discover -s dfir-investigation/tests -v
```

The [suite](tests/test_dfir.py) exercises orphaned connection coverage without automatic alerting, exact raw-line expansion, post-approval semantic verification (including recalculated hashes, altered mappings, missing artifacts and coherent forged case exports), strict parsing, UTC normalization, byte/line preservation, artifact matching, exact scoped joins, time boundaries, semantic report verification, tampering, stale cross-run review, explicit approval and real sealed SOC and SQLite integration. [CI workflow](../.github/workflows/dfir-investigation.yml) runs the suite, the evaluation, a real prepare/verify smoke test and a separate Chromium desktop/mobile report check. The browser check is test-only (Playwright with Chrome or installed Chromium). No automatic review from live data.

## Security and remaining limitations

This is a trusted-local-operator prototype. No real collection or forensic disk/memory analysis, live SIEM, real LLM or credentials, remote lookups, production system access, authenticated reviewer, signatures, secure timestamp authority, durable global duplicate registry, encrypted evidence store or production chain of custody. The hash and fixed-fixture comparison detect consistency changes, not a capable attacker modifying both the source repository and output. Parent directories and other local processes must be trusted; filesystem races are not fully eliminated. Copying a whole completed workspace can reproduce its training evidence. The completion marker detects deletion of either approval surface if the other survives, but deleting both the entire approval directory and marker can conceal that approval ever occurred. A review digest and receipt are unkeyed consistency checks, not authentication, signatures or independent custody; someone who can rewrite all coherent local records can fabricate an internally consistent review and approval. An external trusted append-only record or signed receipt would be required to establish authenticity and detect full rollback. Keep output private and use no real names, employee records, workplace logs or sensitive rationale. No actual incident response decisions are automated.

Next: authorized acquisition formats, independently labeled telemetry, secure evidence storage and authenticated custody, then explicit integration with a real authorized SIEM and separately reviewed AI triage. A useful reference for studying response practices is [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final); this lab is not a compliance assessment.
