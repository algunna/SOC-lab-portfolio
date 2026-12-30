# Alen Guner | SOC Lab Portfolio

Hands-on cybersecurity labs focused on SOC monitoring, detection, investigation and incident reporting. These are training projects and simulations, not production deployments.

## Start here — three interview demonstrations

| Demonstration | What to inspect |
| --- | --- |
| [Cyber-Physical GSOC Fusion Center](./gsoc-fusion-center/live/README.md) | Real-time synthetic physical/digital evidence, investigation console, late-event reassessment and sealed SOC handoff |
| [API & Application Security](./api-security-lab) | Expiring credentials, scoped access, injection safeguards, rate limits, actual local HTTP tests and safe SOC telemetry |
| [AI Security Gateway](./ai-security-gateway) | Real local MCP transport, mock tool policies, human approval, replay prevention, and sanitized synthetic alert export |

[Combined portfolio verification](./docs/PORTFOLIO_INTEGRATION_REVIEW.md) describes the exact PR baselines, the four-lab sealed investigation rehearsal, reproducible tests and remaining reviewer/owner gates. These are local synthetic training demonstrations, not claims of production SOC experience, live SIEM integration or real-model defenses.

## Enterprise Security Lab — Five-Project Practical Track

- [Linux hardening, network inventory, detection engineering, assessment reporting and AWS posture](./enterprise-security-lab) — reproducible synthetic lab implementation, tests and hands-on verification runbooks; live execution pending.

## Additional investigations and detection labs

| Project | Focus |
| --- | --- |
| [AI SOC Copilot](./ai-soc-copilot) | SSH log analysis, brute force detection, MITRE ATT&CK T1110, incident reports |
| [Windows Sysmon Detection](./windows-sysmon-ai-detection) | Endpoint telemetry and suspicious PowerShell investigation |
| [CloudTrail SOC Pipeline](./cloudtrail-soc-pipeline) | Cloud security events, IAM risks, incident correlation |
| [Threat Intelligence Enrichment](./threat-intel-enrichment-lab) | IOC triage and analyst reporting |
| [Phishing Email Analyzer](./phishing-email-analyzer) | Phishing indicator analysis |
| [Brute Force Detection](./brute-force-detection) | Investigation write-up of a brute-force scenario (no code) |
| [Excessive Failed Authentication](./excessive-failed-auth) | Repeated failed logins and success-after-failure alerts |
| [IP Obfuscation Detection](./ip-obfuscation-detection) | External source IP review in CloudTrail activity (early-stage) |
| [Windows Threat Hunting](./windows-threat-hunting-lab) | Windows event correlation and threat hunting |
| [AWS CloudTrail Threat Hunting](./aws-cloudtrail-threat-hunting) | Cloud identity monitoring and event correlation |
| [Sigma Detection Engineering](./sigma-detection-lab) | Portable detection rules and synthetic test fixtures |
| [Splunk SOC Hunting](./splunk-soc-hunting) | SPL searches and practical investigation playbooks |
| [SOC Incident Case Management](./soc-incident-case-lab) | Offline investigation cases, audit history and analyst notes |

[AI Log Summarizer](./ai-log-summarizer) is an earlier prototype that sends redacted logs to an external AI API; it is kept for reference and is not part of the offline labs above.

## Shared SOC Infrastructure

- [SOC Event Contract v1](./soc-event-contract) — versioned normalized alert schema, synthetic examples and validation
- [SOC Event Ingestion MVP](./soc-event-ingestion) — offline validation, deduplication, quarantined rejection reports and sealed batch processing

## Engineering Documentation

- [Documentation hub](./docs/README.md) — architecture, testing practices and standards
- [Project template](./docs/PROJECT_TEMPLATE.md) — consistent setup and investigation walkthroughs
- [Testing evidence guide](./docs/TESTING_AND_EVIDENCE.md) — what the automated checks verify
- [Changelog](./CHANGELOG.md) — merged project improvements

New labs follow a common documentation checklist. All detections and MITRE ATT&CK mappings are training-oriented investigation hypotheses and require analyst validation.

## Skills

Python, Linux, Windows Sysmon, AWS CloudTrail, MITRE ATT&CK, incident documentation, investigation workflows, Git/GitHub, Splunk, and Wazuh.

## Professional Background

I work in healthcare security, supporting building security operations and incident documentation. Previously, I worked as a Security Supervisor with Elite Investigations, helping coordinate security staff, CCTV monitoring, access control, alarm triage, and first-responder communication. I am pursuing opportunities in SOC and GSOC analysis.

## Portfolio Guide

Open a project folder to review the available source code, sample logs, reports, and setup notes. Each lab is a learning exercise; outputs and dependencies vary by project.

## Contact

[LinkedIn](https://www.linkedin.com/in/alen-guner) | [GitHub](https://github.com/algunna)

## SOC Incident Correlation (experimental)

- [Offline incident candidate grouping](./soc-incident-correlation)
- [Titan review and integration handoff](./docs/TITAN_SOC_HANDOFF.md)

## SOC Pipeline 4.0 — Analyst case promotion

- [Manual candidate-to-case promotion](./soc-case-promotion) — explicit analyst approval, SQLite duplicate guard and audit notes

## SOC Command Center (read-only prototype)

- [Local synthetic SOC dashboard](./soc-command-center) — read-only alert, incident candidate and case views

## Splunk SIEM Connectivity Preparation

- [Opt-in, read-only Splunk probe](./splunk-readonly-connector) — fixed sourcetype event-count query, HTTPS verification, mock tests; live connection requires an authorized local setup

## Synthetic end-to-end SOC walkthrough

- [Reproducible offline investigation demo](./soc-demo/README.md) — mock Splunk alerts through validation, correlation, read-only dashboard and *explicitly approved* synthetic case
- [Return to live Splunk when at home](./docs/SPLUNK_HOME_CHECKPOINT.md) — PC installation and authorized connectivity still pending

## Cyber-Physical GSOC Fusion Center (offline training)

- [Fusion center investigation lab](./gsoc-fusion-center) — synthetic badge, door, camera metadata and authentication correlation; desktop/mobile browser-tested local dashboard, labeled tuning exercise, visible coverage limitations and digest-pinned analyst review. Integrates with the existing SOC pipeline without live access or automatic case promotion. See [independent verification](./gsoc-fusion-center/INDEPENDENT_REVIEW.md) and the [live simulator](./gsoc-fusion-center/live/README.md).
