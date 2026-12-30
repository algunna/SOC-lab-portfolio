# 05 — AWS account security posture

**Owner verification: pending.** No AWS account is connected or provisioned. Use a personally authorized dedicated training account only if approved; review potential charges first. Start offline if no account is available.

1. Establish scope, approved user/role, cost limits, and evidence collection plan. Use a least-privileged role rather than routine root operation. Do not share access keys, passwords or MFA codes.
2. Review root account MFA status, and logging/trail coverage, delivery and retention; record sanitized evidence.
3. Review account and bucket public access policies, including the four S3 account-level block controls. Confirm business requirements rather than turning off legitimate public use indiscriminately.
4. Review default encryption configuration, existing object policy and any KMS key permissions relevant to the approved lab.
5. Record remediation recommendations and verify only changes independently authorized in the training account. Confirm monitoring and review cost/cleanup after the exercise.
6. Connect the exercise conceptually to [CloudTrail hunting](../../aws-cloudtrail-threat-hunting) and document what evidence a SOC analyst would require to investigate IAM/logging changes.

**Deliverable:** before/after control matrix, sanitized screenshots or exports, policy decisions, cost/cleanup verification, and cloud incident triage notes. No claim of complete AWS compliance or actual remediation from fixture checks.
