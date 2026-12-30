# 03 — Authentication detection engineering (CySA+ practice)

**Owner verification: pending.** Use an owned Windows VM and designated nonprivileged test account. Do not attack services or collect workplace logs.

1. Confirm Windows audit logging for logon success/failure and collect only sanitized records from the personal lab.
2. Generate a small controlled sequence of failed and successful sign-ins for a dedicated test identity; include unrelated benign events, avoiding account lockout.
3. Identify event 4625 (failed logon) and 4624 (successful logon), timestamp, host, identity and source. A logon success alone does not establish attacker access.
4. Compare observed events against the suite's documented five-failure/5-minute rule. Test other accounts, old failures and a reset after success.
5. Use existing [Sigma](../../sigma-detection-lab) and [Splunk hunting](../../splunk-soc-hunting) work as references to develop and validate a SIEM query with the actual logged field mappings. Collect the query and matching/nonmatching evidence. If Splunk is unavailable, retain the pending status.
6. Write a triage note covering evidence, false-positive explanations, severity rationale, scope, and next analyst action. ATT&CK T1110 is a hypothesis, not attribution.

**Deliverable:** sanitized log excerpt, tested detection rule/query, positive/negative cases, analyst incident report, and actual execution evidence. The bundled rule uses simplified fixture fields; live conversion is not implemented.
