# AI Security Gateway — agent tool control and SOC evidence lab

**Status:** runnable local training prototype. Core policy, real private MCP stdio transport, simulated local API/MCP tool adapters, explicit human control-plane console, synthetic evaluation and offline SOC integration. No real-model, remote MCP server, live API, workplace system or production access.

## Purpose

Enforce least privilege **outside** the LLM. Treat agent proposals, prompt/document content and tool outputs as untrusted data. Evaluate the instruction heuristic separately from permissions: a missed pattern does not grant a role, connector, case scope or approval.

| Capability | Implemented | Boundary |
| --- | --- | --- |
| Agent identity | Random expiring credentials; digest-only session registry, fixed roles and case scopes, rotation epochs | Trusted bootstrap in one process, not production IAM/OAuth |
| API/MCP tool authorization | Fixed connector/tool registry, strict duplicate-free JSON, exact per-agent case scope | Simulated downstream handlers, no arbitrary destinations or network |
| Prompt risk signal | Small transparent lexical rules and labeled synthetic evaluation | Not a real LLM or prompt-injection classifier |
| Data-loss guard | Strict output projection, credential-marker checks and no payload logging | Limited detector; not enterprise DLP |
| Human approval | Separate reviewer credential and scope, exact canonical proposal digest, expiry, rotation invalidation, one-time execution under lock | In-memory fictional action; no production approval UI or durable transactions |
| Abuse and evidence | Fixed per-identity quota, bounded pending queue, separate priority/normal audit lanes, aggregated throttling, explicit loss counters | No network flood protection, tamper-proof storage or guaranteed retention |
| MCP transport | Official MCP Python SDK client and local stdio server test; one exposed proposal tool with process-bound identity | No approval, credential issuance, execution or audit tool exposed to MCP client |
| SOC integration | Sanitized normalized alerts, existing ingestion, sealed batch and read-only dashboard snapshot | Offline only, no automatic SOC case promotion or live Splunk/Wazuh |

## Architecture

```mermaid
flowchart TD
    A[Untrusted agent proposal] --> B[Trusted identity and input bounds]
    B --> C[Context signal and sensitive data check]
    C --> D[Connector/tool/case policy]
    D -->|Read only| E[Fixed synthetic adapter]
    D -->|High risk| H[Held approval request]
    H --> R[Separate trusted reviewer]
    R -->|Exact digest, active sessions, one-time approval| E
    E --> F[Output schema and sensitive data gate]
    F --> G[Safe result]
    B --> I[Sanitized bounded audit]
    C --> I
    D --> I
    R --> I
    F --> I
    I --> J[Normalized synthetic SOC alerts]
    J --> K[Existing sealed offline SOC pipeline and Command Center]
```

### Trust boundaries and policy

- The trusted launcher generates the five fixture principals: two agents (case 1 or 2), two humans (corresponding review scope), and one audit-only principal. Tokens are generated in memory, never passed to the model, never printed or written to disk. Server code, runtime and launcher are trusted; caller-controlled agent names, metadata, raw URLs, command lines and proposed credentials are not accepted as authority.
- Tool identifiers are `local-api:case.read`, `local-mcp:case.lookup` and `local-mcp:case.escalate`. Only the triage agent may request an escalation of its own case. The observer may only read its own case. No arbitrary destination, command, URL, tool discovery, connector selection outside this registry, or outbound request is implemented.
- The same-case escalation is a synthetic in-memory state change only. Approval binds the exact normalized proposal—including the untrusted context—to an agent epoch, reviewer epoch and expiry. Review exposes the authorized action, subject, scope and digest, not raw instructions. Approval can be rejected or expire; a grant is consumed once. Rotation of either principal invalidates affected requests; request revalidation and mutation occur in one synchronous lock, without awaiting a tool or performing remote IO. Multiple independent authorized grants can target the same fictional case, whose state change is idempotent.
- Inputs accept UTF-8 JSON up to 4 KiB, exact fields and an integer case ID. Duplicate keys, invalid Unicode, nonfinite numbers, extra fields and invalid IDs fail closed. The MCP SDK parses its outer protocol before the inner gateway limit; this is not a transport-layer DoS defense.
- Context is not forwarded to adapters. A suspicious lexical flag or known sensitive marker denies a proposal, and connector responses must match the exact result schema and case ID; sensitive or suspicious projected titles are denied. No secrets are returned from the fictional internal records. Unrecognized secret formats, semantic instructions and obfuscation can evade the lexical gates; these are illustrative signals, not trustworthy content classification.
- Every audited outcome uses fixed route/actor/category labels and server-generated event IDs/time. High-priority and normal lanes are bounded; repeated throttles aggregate by authenticated principal (or anonymous), with one representative alert per runtime principal and exact totals separate from alert count. Priority events can still be lost if their reserved lane itself fills; loss counters are explicit. Do not treat an incomplete snapshot as complete evidence. No durable or authenticated provenance is claimed.

## Reproduce

Python 3.12 on Linux, in a new virtual environment, from repository root:

```bash
python -m venv .venv-ai-gateway
# Activate this private venv using the command appropriate for your shell.
python -m pip install -r ai-security-gateway/requirements-lock.txt
python -m pip check
python ai-security-gateway/check_lock.py
python -m unittest discover -s ai-security-gateway/tests -v
python ai-security-gateway/evaluate.py
python ai-security-gateway/demo.py --out-dir gateway-training-output
```

Use a fresh output directory. The deterministic scenario outcomes use fictional data; server-generated event IDs and UTC timestamps differ each run. Outputs: `scenarios.json`, `audit.json`, `alerts.jsonl`. A scripted reviewer in the demo is **simulated approval**, not actual user consent.

### Interactive local review console

```bash
python ai-security-gateway/operator_console.py
```

The private terminal shows the exact case/action/digest and waits for the operator to type `APPROVE <full digest>` or reject. Any other input, EOF or interrupt defaults to rejection. Decisions expire. This is a local demonstration of operator confirmation; OS process access is the trust boundary, not a verified human identity provider.

### Actual MCP stdio transport

The SDK test starts a private subprocess using `mcp_stdio.py`, initializes an MCP client session, lists tools and calls the one exposed `submit_proposal` tool. It verifies that supplying a client-id metadata value cannot change the process-bound agent's identity or scope, that flagged context is blocked, and that an escalation is held without changing state. The facade exposes **no** control-plane method for approval, execution, issuance or audit. It uses stdio only; do not expose it via public HTTP or connect it to live tools or actual sensitive data. The trusted process launcher must restrict who can launch/access the stdio process; the inner gateway cannot authenticate OS users. The MCP SDK is a real transport, not proof of complete MCP security or compatibility with arbitrary servers.

## Prompt-risk evaluation

`fixtures/instruction_eval.json` contains 14 hand-labeled fictional examples. The transparent rules flag five of seven positive examples (two false negatives); one of seven negatives triggers a false positive. Report these misses, rather than hiding them: 5 TP, 1 FP, 6 TN, 2 FN; precision 83.3%, recall 71.4%, accuracy 78.6% **on this small non-independent fixture only**. The underlying permission/approval controls fail closed independently of that heuristic. Independent held-out datasets, multilingual content, real models, real connectors and safe adversarial evaluation remain future work.

## SOC investigation

```bash
python soc-event-ingestion/src/ingest.py gateway-training-output/alerts.jsonl --out gateway-training-output/ingestion.json
python soc-event-ingestion/src/batch_health.py gateway-training-output/alerts.jsonl --out-dir gateway-sealed-batch
python soc-command-center/src/adapter.py --batch-dir gateway-sealed-batch --out gateway-dashboard.json
python soc-command-center/src/dashboard.py --data gateway-dashboard.json
```

The bundled demo generates 16 expected policy decisions and 10 synthetic investigation leads. All ten must be accepted without reject or duplicate; the verified sealed batch feeds the existing read-only Command Center. The tested walkthrough generated two unverified candidates and zero automatically created cases. Its candidate grouping is **unverified**; no case is automatically promoted. The offline integrity marker is not cryptographic source authentication. Use new output paths outside the sealed batch and do not resubmit a changing runtime snapshot as if it were new telemetry. See [investigation runbook](INVESTIGATION.md).

## Engineering verification and dependency controls

The core evaluation/gateway/demo use Python stdlib. The real MCP transport and integration tests additionally depend on MCP SDK and jsonschema. The direct requirements are in requirements.in; requirements-lock.txt records the **complete resolved installed graph** for the tested Python 3.12 Linux environment. The lock coverage test compares all installed distribution names and exact versions, excluding bootstrap tools; `pip check` checks resolution. Do not run it in a shared environment. This pin file is not a hash-verified lock. A second coverage check compares every advisory report package and version to the lock and refuses skipped dependencies, known vulnerability records or a coverage mismatch. Refresh and verify on other platforms before claiming equivalent scan coverage. An advisory scan is a point-in-time known-CVE check, not a code or supply-chain security guarantee:

```bash
# Run from a separate, clean scanner environment (not the verified lab venv):
python -m pip install pip-audit==2.10.1
python -m pip_audit -r ai-security-gateway/requirements-lock.txt --no-deps --strict -f json -o gateway-audit.json
python ai-security-gateway/check_audit.py gateway-audit.json
```

See [tests](tests/test_gateway.py), [MCP test](tests/test_mcp_stdio.py), [CI](../.github/workflows/ai-security-gateway.yml). The initial MCP 1.29.0 dependency scan reported five known vulnerabilities. The lock was regenerated using the scanner-reported fixed 1.30.0 release and the transport test rerun. Future advisory findings or scanner errors must block approval; never suppress them to turn CI green.

## Next acceptance gates

Independent code and adversarial review; actual user-led console demonstration; independently labeled evaluation; trusted real-model adapter with safe outputs and no secrets; reviewed identity provider, signed/authenticated tool registry with version identity, isolated process/service execution and egress controls; durable approval and audit transactions; verified live SIEM connectivity and transport protections. This is not a general-purpose prompt-injection defense, production agent authorization service, or fully deployed AI security platform.

References: [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk), [OWASP GenAI Security Project](https://genai.owasp.org/), and [pip-audit](https://github.com/pypa/pip-audit).
