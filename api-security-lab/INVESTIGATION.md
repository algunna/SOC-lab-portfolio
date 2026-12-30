# Synthetic incident investigation: API control outcomes

## Scope

Use only the generated synthetic lab dataset. The API is intentionally isolated from outside systems. No user identity, query text, authorization header, real API secret or raw AI input is preserved in the audit export. The demo is repeatable but the event IDs/timestamps differ each run.

## Reproduce and inspect

1. Run the test suite and demo as described in the [README](README.md).
2. Inspect `results.json`: verify eight expected and actual HTTP statuses agree.
3. Inspect `audit.json`: check whether the bounded buffer has dropped any records; if so, explicitly mark the evidence incomplete. Inspect per-actor rate_limit_counts: total counts all throttled requests; suppressed counts repeats intentionally aggregated rather than exported as separate immutable alerts. Do not infer attack magnitude from alert count alone.
4. Inspect `alerts.jsonl` and run existing SOC ingestion. Confirm counts and keep the alert IDs as evidence references.
5. Correlate by actor, time and fixed rule. Authentication failures, object authorization denials, admin privilege denials, AI policy denial and rate limiting are related training leads, not proof of compromise.
6. Record alternative explanations (expired credential, incorrect case reference, mistaken role, a safe policy evaluation or excessive legitimate requests). Privileged escalation or account blocking is not automatically performed.

## Proposed Splunk hunt (not yet live-tested)

If approved local Splunk ingestion is available, use a dedicated synthetic training index and map the normalized fields. Example SPL to be verified against actual field extraction:

```
index=api_training asset="synthetic-api-lab"
| stats count values(rule_id) as rules values(event_id) as evidence by actor
```

Keep actual results separate from the in-process demo. Do not enable live forwarding or ingest real environment logs until authorization, scope, source mapping, credential handling and TLS are verified. Wazuh adapter and actual SIEM integration remain pending.

## Analyst report template

- Incident ID / UTC observation window:
- Training scope and source:
- Relevant audit and alert IDs:
- Observed control outcomes:
- Known benign alternatives and missing evidence:
- Severity rationale:
- Proposed response / escalation with analyst approval:
- Verification and limitations:
- Owner evidence checkpoint: pending until the owner can independently reproduce and explain the scenario.
