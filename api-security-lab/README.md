# API & Application Security Lab

**Status:** runnable, isolated synthetic training API. No public deployment, live SIEM connection, real customer data or actual AI model. Independent security review and real-world deployment are out of scope.

## Purpose

Demonstrate how an application security control becomes actionable SOC evidence: authorize a request, protect the database, reject abusive or unsafe actions, and generate sanitized normalized alerts for the existing offline pipeline.

| Control | Implementation / evidence |
| --- | --- |
| Authentication | 256-bit randomly generated, expiring bearer tokens, server stores only digests, out-of-band issuance and rotation; invalid, duplicate and expired credentials denied; session freshness checked at protected operations and before write commit |
| Object and function authorization | Separate analyst ownership and audit-admin role; SQL owner predicate for object reads and note writes; forbidden/unknown objects both return 404 |
| Injection prevention | SQLite bind parameters for all variable values, literal substring search, strict request bodies, duplicate JSON key rejection and generic validation errors |
| Secrets handling | No default credential or public token, no token in public config or audit responses, runtime-only credentials, public config allowlist |
| Rate/size limiting | Fixed per-principal or anonymous sliding-window quotas, not attacker-controlled forwarding headers; capped request bodies, note count and priority-aware audit retention; repeated throttles aggregated |
| AI security | Mock model proposal with strict action and same-case policy; read-only output, no model API, secrets, tools or side effects; human review required |
| Dependency scanning | Installed graph must exactly match 21 pins; separate `pip-audit` CI job checks those pins |
| SOC integration | Structured sanitized control events, contract-compatible synthetic alerts, offline ingestion test and loopback HTTP demo |

## Architecture

```mermaid
flowchart TD
    Client[Local test client] --> Boundary[Request boundary / rate limits / body cap]
    Boundary --> Auth[Bearer identity and role]
    Auth --> Scope[Per-case object authorization]
    Scope --> SQL[Parameterized SQLite queries]
    Scope --> AI[Mock AI policy gate]
    Boundary --> Audit[Bounded sanitized audit events]
    Auth --> Audit
    Scope --> Audit
    AI --> Audit
    Audit --> Export[Admin-only normalized alert export]
    Export --> Ingest[Existing offline SOC ingestion]
```

Synthetic identities: `analyst-a`, `analyst-b`, and `audit-admin`. Each analyst owns precisely one fictional case; the audit administrator reads audit events but cannot browse analyst cases. Tokens are generated in memory per run and expire after 30 minutes. The server is not a credential service and is intentionally not a production identity provider.

## Run locally

Use Python 3.12 in a new virtual environment. From the repository root:

```bash
python -m pip install -r api-security-lab/requirements-lock.txt
python -m pip check
python api-security-lab/check_lock.py
python -m unittest discover -s api-security-lab/tests -v
python api-security-lab/demo.py --out-dir api-training-output
```

The output directory must not exist. Files include `results.json` (expected versus actual HTTP statuses), `audit.json` (bounded synthetic event buffer, dropped count and per-actor throttle totals) and `alerts.jsonl` (normalized schema v1 alerts). Generated timestamps and IDs vary. This in-process HTTP demo is not evidence of live SIEM activity.

Optional real HTTP on your own PC:

```bash
python api-security-lab/serve.py
```

It binds 127.0.0.1 only on port 8766 (override with `--port`), disables access logging and ignores proxy headers. The three ephemeral synthetic tokens are printed once in the private terminal; never commit or share them, do not put them into a frontend bundle, avoid shell history and do not expose the server through a public proxy. Stop the server when finished. The real loopback HTTP test runs on an ephemeral port without printing any tokens.

## API surface

| Route | Method | Authorization |
| --- | --- | --- |
| /health and /public-config | GET | Public, anonymous quota |
| /cases | GET | Analyst, scoped list; optional literal search |
| /cases/{case_id} | GET | Owning analyst |
| /cases/{case_id}/notes | POST | Owning analyst; JSON text |
| /cases/{case_id}/ai-review | POST | Owning analyst; mock policy simulation |
| /admin/audit | GET | Audit administrator |
| /admin/alerts | GET | Audit administrator |

No real frontend, login endpoint, outbound request, third-party AI service, API gateway, external database, account actions or operating-system tools. Audit output contains only server-generated event IDs/timestamps and fixed actor/route/outcome labels, plus aggregate throttle counters. Known admitted identities and fixed route labels are retained for rejected input; raw paths and payloads are never logged. User notes remain in the in-memory fictional database only and are returned solely to their owner. Never process real or sensitive data.

## Investigation and SOC ingestion

```bash
python soc-event-ingestion/src/ingest.py api-training-output/alerts.jsonl --out api-training-output/ingestion.json
```

Expected demo: eight scenarios, five synthetic alerts, all five accepted, zero rejects or duplicates. The alert bridge uses the existing [event contract](../soc-event-contract) with source `other`, synthetic asset label, fixed rule/severity, and evidence referencing the local event ID. Events are not authenticated, and a rejection is a control outcome, not proof of an attack. Multiple failed requests may reflect legitimate mistakes.

The remaining [SOC demo](../soc-demo) and [Command Center](../soc-command-center) workflows can be explored with approved sanitized training artifacts; this lab does not change the shared ingestion, correlation, case management or dashboard code. Live Splunk/Wazuh forwarding is deferred until their existing acceptance checkpoint is satisfied. See [investigation runbook](INVESTIGATION.md).

## Dependencies and verification

The direct requirements are pinned, and requirements-lock.txt lists the 21 resolved Python 3.12 application/test packages. The CI regression job installs in a fresh environment, runs pip check and verifies exact normalized installed names/versions (excluding pip, setuptools and wheel); the audit job runs only after that passes. The lock is version-pinned, not hash-verified supply-chain attestation. Native Windows verification remains separate. Review and refresh the lock when updating dependencies. TestClient may emit an httpx-adapter deprecation warning. Run the scanner command in a separate temporary virtual environment so the scanner's dependencies do not contaminate the verified application environment.

```bash
python -m pip install pip-audit==2.10.1
python -m pip_audit -r api-security-lab/requirements-lock.txt --no-deps --strict
```

This checks known advisory records in the resolved Python dependency graph; it is not a supply-chain integrity guarantee or source-code audit. A vulnerability or scanner failure requires review; do not suppress findings to obtain a green check.

See [tests](tests/test_api.py), [loopback HTTP test](tests/test_socket.py) and [CI workflow](../.github/workflows/api-security-lab.yml) for scope. Tests cover positive, negative, malformed, cross-identity, quota, expiry/rotation, AI policy, no-leak, and integration checks. [Independent regressions](tests/test_independent_regressions.py) exercise stale in-flight requests, expiry during INSERT before commit, audit flooding and priority, safe attribution, duplicate JSON, and lock coverage.

## Threat model and boundaries

- Attackers in the exercises are limited to a local synthetic client; no external testing, unsafe scanning, or actual third-party targets.
- TLS, production login/MFA, durable sessions, revocation API, multi-worker limits, distributed DoS controls, CSRF/browser sessions, deployment secret manager, full input/output policy, and real model evaluation are **not implemented**. No CORS grant is configured. Production must use reviewed identity, TLS, operational logging, dependency locks and independent testing.
- Rate limiting applies at the ASGI request boundary, including malformed payloads, but does not stop network-level resource exhaustion, slow request attacks, or connection floods. Body buffering caps accepted bytes, not the upstream HTTP server's allocations. In-memory quotas and audit state reset on restart. The shared anonymous quota can deny legitimate users; the bounded audit buffer preferentially retains access/AI denials, reports dropped events, and emits at most one rate-limit alert per verified identity (or anonymous) per configured window, with total/suppressed counters retained separately. Export event IDs and records are immutable; counters are snapshot metadata, not additional SOC alerts. The buffer still has no integrity or durability guarantees; priority events themselves can eventually be evicted.
- Authorization freshness: a request's originally validated credential digest and epoch are checked again under the runtime lock at each protected operation. Notes check again immediately before commit under the same lock as rotation; a stale note is rolled back. Reads are authorized at snapshot creation, not guaranteed revocable after the snapshot is returned to the ASGI response pipeline. Prior completed commits remain historical.
- The AI mock accepts a caller-supplied simulated proposal purely for testability. Untrusted content has no authority; the allowlist permits only a same-case static summary. This is a policy enforcement demonstration, not a claim of robust prompt-injection detection or tested real-model behavior.
- A hidden admin page is not an access control; authorization is checked at the server. Server-side admin credentials are only a first step; use dedicated secret storage, least privilege, and rotation for real deployments.

## References

- [OWASP API Security Top 10](https://owasp.org/API-Security/)
- [OWASP SQL injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [pip-audit documentation](https://github.com/pypa/pip-audit)
