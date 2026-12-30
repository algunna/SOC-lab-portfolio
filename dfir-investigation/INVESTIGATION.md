# Interview walkthrough — Synthetic endpoint investigation

## Scope and initial hypothesis

The training case involves a fictional workstation `lab-host-a`, synthetic subject `lab-user-a` and declared session `lab-session-a`. A successful unfamiliar authentication precedes an unexpected process label; a matching file observation and an unreviewed network connection follow. The initial hypothesis is that these related records merit investigation. They do not establish the same real person, unauthorized execution, a compromise or transfer of data.

### Evidence timeline (UTC)

| UTC on 2026-10-20 | Observed fixture record |
| --- | --- |
| 14:00 | `dfir-a-auth` — successful authentication tagged unfamiliar |
| 14:02 | `dfir-a-process` — unexpected process observation, normalized from 09:02 at UTC−05:00 |
| 14:03 | `dfir-a-file` — file observation, captured marker SHA-256 matches observed hash |
| 14:04 | `dfir-a-network` — connection metadata to a fictional unreviewed .test destination |

Inspect raw file inventory, each record's source-line reference, original offset and artifact verification. Preserve original bytes and record the capture ID; note that hash agreement is not collector authenticity. Event chronology does not establish causation.

## Analyze alternative explanations

- Approved administration or maintenance: verify scoped change authorization and work records.
- Shared/misattributed account or session: confirm identity, device and session lineage with authorized sources.
- File and connection association: a shared process identifier and timestamps do not prove that bytes of a file were sent. Request authorized process ancestry and transaction metadata rather than claiming exfiltration.
- Clock and coverage uncertainty: validate clock quality, collector health and missing logs before determining the scope.
- The separate maintenance control illustrates one legitimate explanation; a later suppression is not a conclusion of safety.

## Prioritize and recommend response

Start with High review priority for the two related leads on host A, with classification unverified. Confirm identity authorization, process context, artifact capture methodology and destination purpose. Preserve relevant evidence. If questions remain unresolved, recommend coordinated escalation to the authorized response team for review; avoid autonomous containment.

The host D lead is a deliberately unresolved false-positive example: known legitimate activity according to the exercise label, without exact recorded change context. Host C is a missing-telemetry example: identity concern stipulated by the exercise, no linked authentication record and no linked file observation. The standalone `dfir-orphan-network` has no earlier matching process in its declared scope. It remains a separately traceable coverage gap, not an alert. None of these absences mean the host is safe or compromised. The four scenario explanations are authored labels for training, not operational truth.

## Manual disposition

1. Run preparation and verification; open the forensic report and the initial Command Center.
2. Locate the candidate for host A by its exact candidate ID and verify its two lead IDs.
3. Choose a disposition in the review console based on the evidence. Explain an alternative and what you would verify next. Confirm the report-bound review digest explicitly. No case exists yet.
4. Only if you chose escalation and intend to create a training case, perform the separate approval command with the exact review digest.
5. Run the verification command again after approval. Inspect the verified approved snapshot and `approved-case/case.json`. Explain why an open case remains unverified. Retain the capture, report, sealed batch, review, receipt and completion marker separately. Do not treat this as a real incident or response authorization.

## Interview questions

- How did you reconstruct UTC ordering without changing the original source bytes?
- What exactly do the file and line hashes establish, and what do they not establish?
- Why does matching host, subject, session and process scope matter?
- Why is an approved change a limited tuning decision rather than proof of legitimacy?
- What additional telemetry could distinguish a benign process from unauthorized activity?
- How would you secure real collection, chain of custody and analyst authentication?
