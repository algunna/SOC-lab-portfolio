# Enterprise security lab — five-project practical track

**Status:** Offline training implementation; real-system execution and personal analyst validation pending.

## Purpose and scope

Build demonstrable competencies aligned with Security+, Network+, CySA+, PenTest+ and AWS security study without claiming certifications or professional penetration testing experience. This lab complements the existing [SOC portfolio](../README.md); it does not replace the more advanced [Sigma](../sigma-detection-lab), [Splunk](../splunk-soc-hunting), [CloudTrail](../aws-cloudtrail-threat-hunting) or [SOC command center](../soc-command-center) labs.

| Project | Working offline deliverable | Hands-on exercise |
| --- | --- | --- |
| [01 Linux security hardening](runbooks/01-linux.md) | Effective SSH, firewall and patch posture checks | Harden disposable Linux VM and retest |
| [02 Network asset inventory](runbooks/02-network.md) | Compare allowed vs observed hosts and ports | Map an owned isolated lab network |
| [03 Detection engineering](runbooks/03-detection.md) | Account/host/source-scoped five-minute auth correlation | Generate and triage authorized Windows log events |
| [04 Penetration testing reporting](runbooks/04-assessment.md) | Evidence-based Markdown assessment report | Assess an authorized practice target and independently retest |
| [05 AWS security posture](runbooks/05-aws.md) | Root MFA, logging, public-access block and encryption controls | Review a dedicated training account, subject to cost approval |

## Architecture and inputs

`fixtures/scenario.json` is a single explicitly synthetic JSON scenario. It uses RFC 5737 documentation IPs, fictional assets and fictional accounts. `lab.py` has five independent analyzers and a common CLI. It performs no scanning, login attempts, cloud calls, automated changes, external AI queries or SIEM connections.

- Linux: effective sshd option strings, firewall and security-update booleans.
- Network: expected host addresses/allowed TCP ports vs observed host addresses/open TCP ports; no live scan parser yet.
- Windows: event ID, unique fixture ID, timezone-aware timestamp, host, account and source IP.
- Assessment: scoped asset and evidence observations with severity, impact, remediation and retest plan.
- AWS: account alias, root MFA and logging booleans, four account public-access block flags and per-bucket default encryption configuration.

## Logic, outputs and limitations

- Linux: check direct root SSH, password auth, firewall active and automatic updates. A pass is evidence for that specific setting, not a complete hardening benchmark; key-only auth must be validated before change.
- Network: unexpected hosts/services are review leads; expected hosts absent from observations are **unknown**, not confirmed offline. Allowed-but-closed ports are not treated as a vulnerability.
- Detection: five 4625 failed logons in an inclusive five-minute window scoped to normalized host/account/source; subsequent 4624 in the window yields a second review finding and clears the window. Sorting by absolute event time preserves supplied fixture order for ties; real log order and absent fields need separate handling. Both this and the Windows threat hunter use the shared five-minute window in scripts/auth_window.py. T1110 is a hypothesis. Mistyped passwords, service misconfiguration, shared sources and routine authentication failures may be benign; successful logon is not proof of compromise.
- Assessment: aggregates fixture-supplied severity counts and emits scope, methodology, evidence, impact, remediation and retest plan. No CVSS calculation, scanner, exploit, or independent verification.
- AWS: checks root MFA, logging status, all four account public-access flags, and bucket encryption configuration; these are partial controls only. Does not prove logging coverage, no public access, KMS correctness or existing-object protection.

Output JSON includes five separate result sections and explicit limitations. Control results are `pass`, `review`, or `unknown`; they are not production compliance assertions. Evidence is synthetic, not independently observed or authenticated. Missing fields fail the run; do not infer a pass from missing telemetry.

## Run and test

From the repository root, using Python 3.10+ (core runner needs only the standard library; the integration tests use the existing SOC event contract dependency):

```bash
python enterprise-security-lab/lab.py
python enterprise-security-lab/lab.py --output training-report.json
python enterprise-security-lab/lab.py --format assessment-md --output training-assessment.md
python -m pip install -r soc-event-contract/requirements.txt
python -m unittest discover -s enterprise-security-lab/tests -v
```

Use fresh output filenames; the runner refuses to overwrite existing files. Use the example fixture without cloud credentials or networking. Local automated fixtures cover all five tracks, hardened Linux/AWS controls, malformed types, duplicate evidence, missing host, out-of-window and cross-identity authentication failures, report format, and rejection of unmarked data. See [tests](tests/test_lab.py), [CI workflow](../.github/workflows/enterprise-security-lab.yml) and [sample report](examples/assessment-report.md). Automated tests establish only offline behavior, not live accuracy or a completed hands-on project.

## Evidence and privacy

Run the applicable runbook in a personal, isolated authorized environment, manually verify each result and record actual sanitized before/after evidence. Never use hospital systems, work credentials, patient data, third-party targets or real account IDs. The bundled runner accepts explicitly synthetic data only; do not re-label real telemetry as synthetic. Maintain real evidence privately and publish only sanitized, approved material. No AWS resources are provisioned by this repository; obtain owner approval for any costs.

## Integrated synthetic investigation rehearsal

The separate `network_telemetry.py` reads the two bundled synthetic Zeek-shaped JSONL fixtures and summarizes connection services, DNS response codes and UID/endpoint joins. Missing or mismatched connections are counted separately, never asserted to be malicious. See [network runbook](runbooks/02-network.md) for a future Wireshark/Zeek PCAP investigation.

From the repository root, using new private output paths:

```bash
python -m pip install -r soc-event-contract/requirements.txt
python enterprise-security-lab/network_telemetry.py --out /tmp/enterprise-network.json
python enterprise-security-lab/to_soc_alerts.py --out /tmp/enterprise-alerts.jsonl
python soc-event-ingestion/src/batch_health.py /tmp/enterprise-alerts.jsonl --out-dir /tmp/enterprise-batch
python soc-command-center/src/adapter.py --batch-dir /tmp/enterprise-batch --out /tmp/enterprise-dashboard.json
python soc-command-center/src/dashboard.py --data /tmp/enterprise-dashboard.json
```

On Windows use equivalent fresh local paths with an existing parent. The bridge accepts the committed training fixture only through its CLI, uses the explicitly synthetic posture snapshot time and authentication event time, creates 11 contract-valid alerts and 10 unverified candidates, and creates no cases. Nine informational posture/assessment observations are kept isolated rather than falsely correlating unrelated controls. Two synthetic Windows authentication alerts share one candidate. Source `other` deliberately avoids labeling AWS posture as a CloudTrail event. Snapshot hashes are change indicators, not authenticated evidence. No raw capture or live SIEM was used. The network telemetry summary is separate evidence context; it is not another incident verdict. This reuses sealed batch verification and the existing read-only dashboard instead of creating a new pipeline.

## Next steps

Finish the manual evidence checkpoints, independently validate results, and record outcomes honestly. Extend schemas and real-data adapters only after review; the synthetic projection now connects to the existing [SOC event pipeline](../soc-demo) and complete the already pending [live Splunk acceptance](../docs/LIVE_SPLUNK_ACCEPTANCE.md). A real lab demonstration must be performed by the portfolio owner before marking any manual checkpoint complete.
