# 01 — Linux hardening (Security+ practice)

**Owner verification: pending.** Use a disposable Ubuntu/Debian or other supported Linux VM you own; take a snapshot and ensure console recovery. No production servers.

1. Document VM version, role, authorized management path and allowed inbound services.
2. Record effective SSH settings (if an SSH server is installed), firewall rules/status, and the OS security-update policy. Redact account details.
3. Establish and test an alternate administrator with key-based SSH and working console access. Review direct root login and password authentication settings. Confirm effective configuration (including overrides) and validate configuration before reload.
4. Restrict inbound traffic to required services and trusted lab segments; verify that needed access remains available. Configure appropriate security updates and maintenance policy.
5. Re-collect the same evidence and verify authorized sign-in, denied disallowed access, active firewall and update policy. Restore snapshot if needed.

**Deliverable:** before/after control table with effective values, sanitized terminal evidence, approved exception rationale, rollback plan and test results. Missing evidence is unknown. Never call a host secure from four controls alone.

Offline exercise: change the three failing controls to passing values in a copy of the synthetic scenario, rerun the suite, and compare Linux results. This is a model of the controls, not a measurement of your VM.
