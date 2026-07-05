# Security notes: restricted CodeBuild CI role

This doc records the escalation vectors researched against
`restricted_codebuild_role.tf` and which have been remediated. The goal is to
prevent a compromised build from elevating its own (or any related) IAM
permissions.

## Remediated in this revision

These are the highest-impact fixes applied to `restricted_codebuild_role.tf`.

### 1. Boundary `iam:*` deny broke the scoped `iam:PassRole` allow

**Vector.** The original boundary had `Action = ["iam:*"] Effect = Deny` on
`"*"`. Because Deny beats Allow, the inline `iam:PassRole` grant on the
deployment role ARN could never actually take effect — the role literally
could not function. Worse, anyone tempted to "fix" this by widening the
inline allow to `iam:*` would have created a full-role escalation path.

**Fix.** Replaced with two statements:
- `DenyIamExceptScopedPassRole` — `NotAction = ["iam:PassRole"]` so PassRole
  is the *only* IAM action the boundary permits (subject to the inline
  allow). Every other IAM action stays denied.
- `DenyPassRoleExceptDeploymentRole` — `Action = "iam:PassRole"` with
  `NotResource = <deployment role ARN>`, so PassRole works *only* for the
  one deployment role and not for arbitrary roles passed to
  Lambda/EC2/CodeBuild (a classic escalation).

### 2. Boundary denied `sts:AssumeRole` globally — CI couldn't assume the deployment role

**Vector.** The boundary listed `sts:AssumeRole` under a blanket Deny on
`"*"`. This blocked the documented "CI assumes deployment role" workflow,
again making the role non-functional. Carving that out naively (allowing
`sts:AssumeRole` on `"*"`) would let the CI role chain into any other role
in the account — including any admin role it could later create or pass.

**Fix.** Two new boundary statements:
- `DenyAssumeRoleExceptDeployment` — `Action = "sts:AssumeRole"` with
  `NotResource = <deployment role ARN>`. AssumeRole only works against the
  single deployment role.
- `DenyStsTokenMinting` — also deny `sts:GetFederationToken` /
  `sts:GetSessionToken` globally, defence-in-depth against long-lived-style
  token minting if inline allows are ever loosened.

### 3. Self-protection deny missed tag-based escalation (ABAC bypass)

**Vector.** The original `DenyModifyOwnRole` blocked policy edits on the CI
role but missed `iam:TagRole` / `iam:UntagRole`. If any other policy in the
organisation trusts a tag such as `admin=true` (a common ABAC pattern),
the CI role could tag itself into that privileged group — the boundary's
IAM deny would have blocked this *only by accident*, and as soon as finding
#1 carved out an `iam:PassRole` exception, the door reopened. It also did
not cover the *deployment* role, whose boundary could be stripped to turn
it into an admin role.

**Fix.** Renamed to `DenyModifyOwnAndDeploymentRole` and:
- Added `iam:TagRole`, `iam:UntagRole`, `iam:TagPolicy` (kills the ABAC
  bypass).
- Added `iam:CreateServiceLinkedRole` (some SLRs carry AWS-managed admin
  policies — lateral pivot).
- Added `iam:CreateAccessKey` / `UpdateAccessKey` / `DeleteAccessKey` /
  `CreateLoginProfile` / `UpdateLoginProfile` (defence-in-depth so a future
  boundary exception can't quietly reopen credential issuance).
- Widened `Resource` to list **both** the CI role ARN and the deployment
  role ARN — protects the deployment role's boundary too.

The boundary's `DenyCreateIamPrincipals` also now explicitly denies
`iam:CreateRole` / `iam:CreatePolicy` / `iam:CreateServiceLinkedRole` so a
future boundary carve-out can't quietly reopen principal minting.

## Known remaining vectors (lower priority / out of scope)

These are documented for awareness; they are not resolved by the
permission-boundary control alone and would need account-level guards.

Priority: P1 = address before production, P2 = harden in next iteration,
P3 = monitor / revisit when feature comes into scope.

| # | Service | Vector | Status | Recommended remediation | Pri |
|---|---------|--------|--------|-------------------------|-----|
| L1 | S3 | `s3:PutObject` on `"*"` lets the build exfil trace data, artefacts or its own fetched credentials to external buckets / log buckets. | Open | Scope S3 allow to known artifact bucket ARNs. Add Deny on `s3:x-amz-acl in (bucket-owner-full-control, ...)` and `s3:x-amz-grant-*` to block cross-account ACL grantees. | P1 |
| L2 | S3 | `s3:GetObject` on `"*"` lets the build read the Terraform state file (secrets, role ARNs, KMS key IDs). | Open | Scope to artifact bucket + a deny on objects tagged `sensitive=true`. Use a dedicated state-bucket KMS key with a key policy that excludes the CI role. | P1 |
| L3 | Logs | `logs:PutResourcePolicy` / `logs:DeleteResourcePolicy` could grant log write access to an external account for exfil. | Not granted by inline allow | Add explicit Deny in boundary for `logs:PutResourcePolicy`, `logs:DeleteResourcePolicy`, `logs:PutDestination`, `logs:PutDestinationPolicy`. | P2 |
| L4 | CodeBuild | Project role-swapping: `codebuild:UpdateProject` could repoint a build at a *different* (admin) service role. The boundary `AllowScopedByDefault` ships `codebuild:*`. | Not granted by inline allow | Add boundary Deny on `codebuild:CreateProject`/`UpdateProject`/`DeleteProject` *unless* `aws:ResourceTag/managed-by = ci-restricted`. Same pattern for `codebuild:CreateWebhook` (could fetch build specs from attacker repo). | P2 |
| L5 | Events | `events:PutRule`/`PutTargets` could create a rule with a cross-account target sending every event to an attacker bus. | Not granted | Boundary explicit Deny for `events:PutRule`, `events:PutTargets`, `events:DeleteRule`, `events:RemoveTargets` unless resource is the CI stack's own bus ARN. | P3 |
| L6 | SSM | `ssm:PutParameter` (SecureString) + KMS grant could stash secrets for retrieval by another principal. | Not granted | Keep `ssm:*` out of boundary Allow; explicitly Deny `ssm:PutParameter` in boundary. | P3 |
| L7 | IAM | OIDC provider tampering (`iam:CreateOpenIDConnectProvider` / `AddClientIDToOpenIDConnectProvider`) — relavant later if GitHub Actions OIDC is adopted. | Not granted | Pre-emptive explicit Deny in boundary now so future carve-outs don't reopen it. Same for `iam:CreateSAMLProvider` / `UpdateSAMLProvider`. | P3 |
| L8 | STS | Deployment role (`aws_iam_role.deployment`) trust has no `ExternalId` / `SourceIp` / VPC / MFA condition. Anyone able to assume the CI role (e.g. via a stolen session) can pivot. | Open | Add `aws:SourceVpc` or `aws:SourceIp` and `aws:PrincipalTag` requirement to the assume-role policy. Consider `aws:MultiFactorAuthPresent = true` for any human-held intermediate. | P1 |
| L9 | KMS | `kms:CreateGrant` on a key policy with broad `Encrypt`/`Decrypt` lets the build delegate decrypt capability to another principal for later exfil. | Not granted | Boundary explicit Deny `kms:CreateGrant` / `kms:PutKeyPolicy` / `kms:RetireGrant` unless resource is the artifact-bucket key ARN. | P2 |
| L10 | Secrets Manager | `secretsmanager:PutResourcePolicy` / `CreateSecret` could create a secret with a cross-account resource policy (exfil / persistence). | Not granted | Boundary explicit Deny `secretsmanager:CreateSecret`, `secretsmanager:PutResourcePolicy`, `secretsmanager:DeleteResourcePolicy`. | P2 |
| L11 | CloudTrail | `cloudtrail:DeleteTrail` / `UpdateTrail` / `StopLogging` disables audit trail (covers tracks). | Not granted | Boundary explicit Deny `cloudtrail:DeleteTrail`, `cloudtrail:UpdateTrail`, `cloudtrail:StopLogging`, `cloudtrail:PutEventSelectors` (covering selectors could be used to exclude IAM events). | P1 |
| L12 | Config / GuardDuty | `config:DeleteConfigurationRecorder`, `guardduty:DeleteDetector`, `guardduty:UpdateDetector` disable detective controls. | Not granted | Boundary explicit Deny for the disable / delete actions of Config, GuardDuty, Security Hub, Detective. | P2 |
| L13 | CloudWatch | `cloudwatch:PutMetricAlarm` + `cloudwatch:DisableAlarmActions` could silence alarms raised by a detection control. | Not granted | Boundary explicit Deny for `cloudwatch:DisableAlarmActions` and `cloudwatch:DeleteAlarms` on production alarm ARNs. | P3 |
| L14 | VPC | `ec2:ModifyVpcEndpoint` / `ec2:DeleteVpcEndpoints` could be used to redirect traffic through a controlled endpoint (esp. S3/Gateway endpoints with a malicious policy). | Not granted by inline allow (but boundary Allow is `"*"`) | Boundary Deny `ec2:ModifyVpcEndpoint`/`DeleteVpcEndpoints` unless tagged. | P3 |
| L15 | EC2 | `ec2:RunInstances` (boundary allows via `*` resource) could launch an instance with an attacker-controlled AMI / user-data that exfils through the IMDS hop. | Not granted by inline allow today | Boundary Deny `ec2:RunInstances` unless `ec2:Attribute` / `ec2:MetadataOptions.HttpTokens = required` (IMDSv2 enforced). | P2 |
| L16 | Route53 | `route53:ChangeResourceRecordSets` could hijack a domain to MITM package restores / `pip install` / `npm install`. | Not granted | Boundary explicit Deny `route53:ChangeResourceRecordSets`, `route53:ChangeTagsForResource` on the production zone ARNs. | P1 |
| L17 | Organizations | `organizations:LeaveOrganization` / `organizations:RemoveAccount` would kick the account out of SCP guardrails. | Not granted | Boundary explicit Deny all `organizations:*`. | P1 |
| L18 | STS / account | `sts:AssumeRoleWithSAML` / `sts:AssumeRoleWithWebIdentity` — if any IdP exists, the build could mint a session for a role that trusts it. The boundary's `DenyAssumeRoleExceptDeployment` only covers `sts:AssumeRole`. | Open | Add `sts:AssumeRoleWithSAML`, `sts:AssumeRoleWithWebIdentity` to the boundary Deny. | P2 |
| L19 | IAM | Confused-deputy: another AWS account could call into the CI role via `lambda:InvokeFunction` or a service invocation if a resource-based policy somewhere trusts `Principal: "*"`. | Open | Add `aws:PrincipalAccount` / `aws:SourceAccount` conditions to the deployment-role trust policy; ensure no resource-based policy in account trusts `Principal: "*"` without a condition. (Account-level guard, not a boundary fix.) | P2 |
| L20 | EC2 IMDSv1 on the runner host itself | The Buildkite Elastic CI Stack README explicitly warns: builds running on the runner inherit the runner instance role via IMDS. If the runner role was created admin, every build is admin. | Out of scope for the CI role boundary | Pin the Elastic CI Stack's agent role via the boundary, and force IMDSv2 (`HttpTokens = required`, `HttpPutResponseHopLimit = 1`) on the stack's Launch Template. | P1 |

## Why these three were the highest-impact

Findings #1 and #2 were not just "missing controls" — they made the role
**non-functional**, meaning anyone using this example as a template would
hit it immediately and (worse) might "fix" the breakage by widening the
inline allow to `iam:*` / `sts:AssumeRole` on `"*"`. The fixes preserve
least-privilege while making the role actually work, and they install the
implicit-but-accidental protection as **explicit** Deny statements so a
future exception carve-out cannot silently drop it.

Finding #3 (tag-based escalation) was the most subtle: it is invisible to a
reader who isn't thinking about ABAC, and it would have shipped an
accidental protection that disappears the moment you correctly carve out a
scoped PassRole exception (fix #1). Listing it explicitly removes that
future regression risk.