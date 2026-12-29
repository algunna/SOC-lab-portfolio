# 04 — Vulnerability assessment and reporting (PenTest+ practice)

**Owner verification: pending.** Use a disposable intentionally vulnerable practice app on an isolated virtual network, with written self-owned scope and defined boundaries. No public, hospital or third-party targets.

1. Define scope, permitted testing, exclusions, dates and stop conditions. Establish clean snapshot/recovery.
2. Review lab asset inventory, security configuration and approved service/HTTP observations. Record evidence objectively; do not assume exploitation from a scanner or exposed interface.
3. Create a finding for each independently supported observation: identifier, severity rationale, asset, evidence, likely impact, remediation, and validation plan. Label uncertain items as unverified.
4. Produce a professional report with executive summary, methodology, scope, prioritized findings, limitations and retest status.
5. Remediate only the owned practice environment with the agreed scope and perform a separate retest. Record actual status and residual risk.

**Deliverable:** complete sanitized assessment report and annex of genuine authorized evidence, including both findings and limitations. The offline report is an illustrative report over invented evidence, not a completed penetration test.

Example command:
```bash
python enterprise-security-lab/lab.py --format assessment-md --output training-assessment.md
```
