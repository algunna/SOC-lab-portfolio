# Simulated security assessment report

**Evidence:** synthetic training observations; no live assessment conducted.

## Executive summary

Asset: lab-web-app. Observations: 2.
The listed items are review leads; severity is provided by the training fixture and not a validated CVSS score.

## Scope and methods

synthetic authorized-assessment exercise; no exploitation performed
Method: review of provided evidence records only. No attack, scan, or remediation was performed.

## Severity summary

| Severity | Count |
| --- | ---: |
| Critical | 0 |
| High | 0 |
| Medium | 1 |
| Low | 1 |
| Informational | 0 |

## Findings

### OBS-01: Administrative interface reachable from test segment

**Severity:** medium
**Status:** observed

**Evidence:** Synthetic service inventory record: TCP 8080 reachable.

**Impact:** Additional administrative exposure; authentication not evaluated.

**Remediation:** Restrict administrative access to the designated management segment.

**Retest plan:** Repeat the approved reachability check from both segments.

### OBS-02: Missing security header in fixture response

**Severity:** low
**Status:** observed

**Evidence:** Synthetic response metadata omits the expected header.

**Impact:** Potential defense-in-depth gap, not proof of exploitation.

**Remediation:** Evaluate and apply an appropriate response-header policy.

**Retest plan:** Capture and inspect sanitized response headers.

## Limitations and follow-up

No conclusions about exploitability or absence of vulnerabilities. Obtain written scope, authorized test results and independent retests before publishing a real assessment.
