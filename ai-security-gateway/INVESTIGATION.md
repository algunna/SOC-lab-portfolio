# AI gateway — synthetic investigation runbook

## Reproduce and preserve evidence

1. Use the private synthetic demo and a new output directory; verify 16/16 expected decisions and ten leads. Inspect the aggregate throttle counters and both dropped-event counters. A snapshot with dropped priority or normal events represents incomplete observed evidence.
2. Inspect the generated JSONL. The normalized alert asset is `synthetic-ai-gateway`; source is `other`, and rule IDs use `ai.gateway.training.*`. Actor names are fixed fictional principals, not actual people. No prompts, credentials, private model outputs, raw tool arguments, or approval tokens enter the audit. Server-created non-authorizing flow references tie a held request to its decision and execution; use sequence for ordering inside one runtime. Repeated throttles are aggregated per actor/window; compare total/suppressed counts and dropped counts with immutable event IDs.
3. Run offline ingestion, sealed batch health and the existing Command Center adapter. Verify accepted/rejected/duplicates, unverified candidate count, and zero automatically created cases. Correlation is same source/asset/actor within a time window, not causal proof.
4. Review the reported scope denial, unknown tool, lexical risk, possible sensitive input, and approval misuse. Inspect the local test scenario results in separate protected files; these support a controlled demonstration, not a validated event source.
5. Perform a manual verification with the operator console. Reject once and confirm no change, then start a fresh instance and approve the exact displayed digest. The only change is a synthetic case state; no real action is taken.
6. Document alternatives (misconfigured client, ambiguous text, expired approval, incorrect case, benign security discussion). Report the false-positive and false-negative lexical evaluation. Do not assume that a denied request confirms compromise.

## Proposed live SIEM hunt (pending)

After the portfolio's existing live SIEM acceptance gates and explicit authorization, nominate a dedicated synthetic index and verify field extraction. Example SPL to test only in the owned training environment:

```
index=ai_gateway_training asset="synthetic-ai-gateway"
| stats count values(rule_id) as rules values(event_id) as evidence by actor
```

There is no live Splunk/Wazuh exporter, real LLM, remote MCP target, automated blocking of real users, or actual production escalation.

## Analyst case template

- Investigation reference and UTC window:
- Synthetic source, review scope and evidence IDs:
- Observed denied, held and permitted actions:
- Approval evidence and whether execution occurred:
- Counts, loss indicators and alternative explanations:
- Severity rationale and proposed analyst action:
- Evaluation caveats and independent validation:
- Owner demonstration status: pending until personally reproduced.
