# Analyst walkthrough — synthetic GSOC shift

## Scope

Review the fictional zone alpha identity and local station activity on 2026-10-01 UTC. Do not infer who was physically present or that a compromise occurred. All fixture times and assets are invented.

### Lead A: Badge denials and local authentication

| UTC | Observation |
| --- | --- |
| 12:00 | Denied badge record lab-01-denied-1, person-a |
| 12:01 | Denied badge record lab-01-denied-2, person-a |
| 12:02 | Denied badge record lab-01-denied-3, person-a |
| 12:04 | Local success lab-01-login, person-a, station-alpha |

**Initial severity:** High for review priority, unverified. Both streams share a synthetic identity and zone, but this does not prove the same person performed the actions. Missing records, shared credentials, incorrect inventory, and reader faults remain plausible. Inspect the evidence hashes and input digest in the report.

**Analyst decision:** recommend escalation for coordinated cyber and physical review *if* access authorization or endpoint session remains unresolved. Check approved work, reader condition, badge assignment, authentication method and session history. Ask authorized personnel to verify any footage; do not treat motion metadata as identification. Preserve relevant records and document alternative explanations rather than taking autonomous action.

### Lead B: Door alarm with camera observation

The lab-07-alarm and lab-07-motion records share a zone and a two-minute window. That is a temporal relationship, not proof that movement caused the alarm. Check authorized maintenance and sensor condition; request authorized footage review. The report deliberately has no subject attribution.

### Lead C: Door alarm with recent camera outage

The lab-08-offline and lab-08-alarm records suggest a visibility gap. Confirm whether the camera outage was genuine or planned, verify operational status and ask authorized physical personnel to check. An explicit restoration before a later alarm (day 09) prevents the alert; conflicting same-time health data (day 10) cannot establish state.

### Tuning and coverage

The day 02 legitimate retry sequence matches the baseline and is suppressed by the tuned rule because a grant follows the last denial and precedes login. A grant is not proof of legitimacy. Compare day 06 (reader issue) and day 10 (authorized maintenance) to see residual false positives. Days 05 and 11 illustrate missing telemetry leading to missed opportunities. The labels are authored ground truth for training only; a real analyst would verify independently.

### Review and handoff

Use the HTML dashboard to inspect the lead, copy its finding ID and the exact report SHA-256, and note its linked unverified SOC candidate. Use the coverage and complete record archive to investigate suppressed or ambiguous data; an absent alert is not a benign disposition. Exercise the console review command in the README using your actual analyst decision, rationale and the displayed digest. Keep raw records and the sealed report unchanged; place the new review file outside the sealed batch. A stale or incomplete replay must be regenerated and reviewed anew. Explain the difference between a candidate, a documented disposition, and a confirmed incident. No automated containment, notification, real case creation, or physical enforcement is performed.

**Interview prompts:** Why is a remote login excluded? Why is a later grant a risky suppression? How would you distinguish clock skew from causality? What evidence would you request before escalation? How would you authenticate production event collectors and preserve evidence integrity?
