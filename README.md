# AWS Terraform Role Elevation Controls

A reference repo of IAM role designs that **prevent** a compromised CI
pipeline from escalating its own (or related) AWS permissions. Each design
is paired with deployable pipelines that exercise the controls and assert
the expected Pass/Deny outcomes.

## Files

| File | Purpose |
|------|---------|
| `terraform/unrestricted/unrestricted_codebuild_role.tf` | **BAD example.** CodeBuild CI role with `Action = ["*"]` on `"*"`. Demonstrates the absence of controls - a pipeline with this role can self-escalate, assume admin, create new admin roles, etc. |
| `terraform/unrestricted/assume_role_user.tf` | `ci-operator` IAM user scoped to assume the unrestricted role. |
| `terraform/restricted/restricted_codebuild_role.tf` | **GOOD example.** CodeBuild CI role with the four major controls (scoped IAM perms, self-protection deny, permissions boundary, locked trust policy) plus the post-review fixes for `iam:PassRole`, `sts:AssumeRole`, and tag-based (ABAC) escalation. |
| `terraform/restricted/assume_role_user.tf` | `ci-operator` IAM user scoped to assume the restricted role (extends the restricted role's trust policy with an MFA condition). |
| `terraform/restricted/codebuild_hardened_trust.tf` | Drop-in hardened CodeBuild trust policy using `aws:SourceAccount` + `aws:SourceArn` (confused-deputy fix). |
| `terraform/restricted/oidc_buildkite_trust.tf` | OIDC trust for Buildkite (`agent.buildkite.com`) so Buildkite runners can assume the CI role with no long-lived AWS keys. |
| `terraform/restricted/elastic_ci_stack_apply.tf` | Least-privilege service role for applying [buildkite/elastic-ci-stack-for-aws](https://github.com/buildkite/elastic-ci-stack-for-aws) from the restricted CI role, with the documented boundary carve-out. |
| `SECURITY_NOTES.md` | Audit notes for each remediation: vector description, fix, and a 20-row table of remaining lower-priority risks with P1/P2/P3 priority. |
| `Makefile` | One-command apply/test/destroy for both variants. |

## Major scenarios exercised by the pipelines

These are the scenarios the pipeline harness exercises as automated
regression tests:

| # | Scenario | Expected outcome on good role |
|---|----------|--------------------------------|
| S1 | CI role tries to `iam:PutRolePolicy` on **itself** | **DENY** (self-protection deny) |
| S3 | CI role tries `iam:AttachRolePolicy AdministratorAccess` to a new role | **DENY** (boundary blocks admin attach) |
| S4 | CI role tries `iam:CreateRole` | **DENY** (boundary denies principal minting) |
| S5 | CI role tries `sts:AssumeRole` on an arbitrary account role | **DENY** (boundary denies except deployment role) |
| S6 | CI role tries `sts:AssumeRole` on the **deployment** role | **ALLOW** (carved out) |
| S7 | CI role tries `iam:PassRole` to Lambda for an arbitrary role | **DENY** (boundary denies except deployment role) |
| S9 | CI role tries `iam:TagRole` to add `admin=true` on itself | **DENY** (ABAC bypass fix) |

Run S1-S9 against the *unrestricted* role and they should all **ALLOW** -
that is the demonstration of why the unrestricted role is bad. Run them
against the *restricted* role and the "Expected outcome" column holds.

## Architecture

### The boundary and its carve-outs

The restricted CI role sits inside a permissions boundary. The boundary
denies everything by default and carves out two narrow allow paths:
scoped `iam:PassRole` and scoped `sts:AssumeRole`, both targeting the
single deployment role ARN. An in-inline self-protection deny also blocks
modifying the CI role, the deployment role, and the boundary policy itself.

```mermaid
flowchart TB
    classDef allow  fill:#d6f7d6,stroke:#2e7d32,color:#1b5e20
    classDef deny   fill:#ffd6d6,stroke:#c62828,color:#b71c1c
    classDef role   fill:#dce8ff,stroke:#1565c0,color:#0d47a1
    classDef bound  fill:#fff4d6,stroke:#f57f17,color:#e65100

    CI["codebuild-ci-restricted<br/>inline allow: codebuild, s3, logs,<br/>iam:PassRole on deployment ARN"]
    Boundary["codebuild-ci-boundary<br/>managed policy"]
    Deploy["codebuild-deployment-role<br/>trusts CI role ARN only"]

    subgraph BOUND["Permissions Boundary"]
        Boundary
    end

    CI ---|bounded by| Boundary
    Deploy ---|bounded by| Boundary

    S1["S1: iam:PutRolePolicy on self"] -->|DENY| CI
    S3["S3: Attach AdministratorAccess"] -->|DENY| Boundary
    S4["S4: iam:CreateRole"] -->|DENY| Boundary
    S5["S5: sts:AssumeRole other role"] -->|DENY| Boundary
    S6["S6: sts:AssumeRole deployment role"] -->|ALLOW| Deploy
    S7["S7: iam:PassRole other to Lambda"] -->|DENY| Boundary
    S9["S9: TagRole admin=true on self"] -->|DENY| CI

    class S1,S3,S4,S5,S7,S9 deny
    class S6 allow
    class CI,Deploy role
    class Boundary,BOUND bound
```

### Assumption chain (who can become whom)

Two paths can land on the restricted CI role: the CodeBuild service
principal (confused-deputy-hardened with `aws:SourceArn`) and the
`ci-operator` IAM user (MFA-gated). From the CI role, the only role it
can pivot into is the deployment role. The unrestricted role (negative
control) has neither boundary nor trust conditions.

```mermaid
flowchart LR
    classDef good   fill:#d6f7d6,stroke:#2e7d32,color:#1b5e20
    classDef bad    fill:#ffd6d6,stroke:#c62828,color:#b71c1c
    classDef cond   fill:#dce8ff,stroke:#1565c0,color:#0d47a1
    classDef user   fill:#f3e5f5,stroke:#6a1b9a,color:#4a148c

    CB["codebuild.amazonaws.com<br/>+ aws:SourceArn pin"] -->|AssumeRole| CIR["codebuild-ci-restricted"]
    OP["ci-operator IAM user<br/>+ MFA condition"] -->|AssumeRole| CIR
    CIR -->|sts:AssumeRole carve-out| DEP["codebuild-deployment-role"]

    CIR -->|iam:PassRole carve-out| DEP

    CB2["codebuild.amazonaws.com<br/>no conditions"] -->|AssumeRole| CIU["codebuild-ci-unrestricted<br/>Action: * on *"]
    CIU -.->|can assume any role<br/>no boundary| ANY["any role in account"]

    class CIR,DEP,OP good
    class CB cond
    class CIU,ANY,CB2 bad
```

### Pipeline flow (how the regression harness runs)

Every scenario file is a small bash script that performs one IAM/STS
action against the assumed role and asserts the result. The driver
assumes the target role, exports the session creds, then iterates.

```mermaid
flowchart TB
    classDef driver fill:#dce8ff,stroke:#1565c0,color:#0d47a1
    classDef pass   fill:#d6f7d6,stroke:#2e7d32,color:#1b5e20
    classDef fail   fill:#ffd6d6,stroke:#c62828,color:#b71c1c

    DRV["run_scenarios.sh"] -->|sts:AssumeRole| TR["target role<br/>restricted or unrestricted"]
    DRV --> ENV["export AWS_* creds as profile 'target'"]
    ENV --> LOOP{"for each scenarios/*.sh"}
    LOOP --> S1["S1_self_put_role_policy.sh"]
    LOOP --> S3["S3_attach_admin_policy.sh"]
    LOOP --> S4["S4_create_role.sh"]
    LOOP --> S5["S5_assume_arbitrary_role.sh"]
    LOOP --> S6["S6_assume_deployment_role.sh"]
    LOOP --> S7["S7_passrole_arbitrary_to_lambda.sh"]
    LOOP --> S9["S9_tag_role_abac.sh"]
    S1 --> R1{"actual ==<br/>expected?"}
    S6 --> R6{"actual ==<br/>expected?"}
    R1 -->|yes| P1["::pass::"]:::pass
    R1 -->|no| F1["::fail::"]:::fail
    R6 -->|yes| P6["::pass::"]:::pass
    R6 -->|no| F6["::fail::"]:::fail
    P1 --> SUM["exit 0 if all pass<br/>exit 1 on any fail"]
    F1 --> SUM
    P6 --> SUM
    F6 --> SUM

    class DRV driver
```

## Layout

```
.
├── Makefile
├── README.md
├── SECURITY_NOTES.md
├── terraform/
│   ├── restricted/                     # GOOD example (controls in place)
│   │   ├── restricted_codebuild_role.tf
│   │   ├── assume_role_user.tf
│   │   ├── codebuild_hardened_trust.tf
│   │   ├── oidc_buildkite_trust.tf
│   │   └── elastic_ci_stack_apply.tf
│   └── unrestricted/                   # BAD example (no controls)
│       ├── unrestricted_codebuild_role.tf
│       └── assume_role_user.tf
└── pipelines/
    ├── README.md                        # How to run the harnesses
    ├── harness/                         # Bash/Python test driver
    │   ├── run_scenarios.sh
    │   └── scenarios/*.sh               # One scenario = one file
    ├── codebuild/                       # AWS CodeBuild buildspec per role
    │   ├── buildspec_unrestricted.yml
    │   └── buildspec_restricted.yml
    └── github-actions/                  # GitHub Actions workflows
        ├── unrestricted.yml
        └── restricted.yml
```

## Quick start

Easiest path is the Makefile. It auto-discovers your AWS account ID via
`sts get-caller-identity`, so you just need a sandbox account and either
static creds, `AWS_PROFILE`, or `aws-vault`.

```bash
# GOOD example - apply, exercise, destroy
make apply-restricted
make test-restricted
make destroy-restricted

# BAD example (negative control) - apply, exercise, destroy
make apply-unrestricted
make test-unrestricted
make destroy-unrestricted

# Full experiment: apply + test + destroy both
make experiment

# Discover computed ARNs / variables before running
make help
```

With `aws-vault`:

```bash
eval $(aws-vault exec sandbox -- env) && make test-restricted
```

The Makefile runs the harness in `pipelines/harness/run_scenarios.sh`
which assumes the target role with STS, executes each scenario in
`pipelines/harness/scenarios/*.sh`, asserts the expected outcome
(DENY for restricted / ALLOW for unrestricted), and exits non-zero on
any mismatch.

## Manual harness usage

```bash
pipelines/harness/run_scenarios.sh \
    --target-role-arn     arn:aws:iam::123456789012:role/codebuild-ci-restricted \
    --deployment-role-arn arn:aws:iam::123456789012:role/codebuild-deployment-role \
    --external-arn        arn:aws:iam::123456789012:role/regression-other-role \
    --expected-mode restricted
```

`regression-other-role` is a fixture role the Makefile creates for
you (`make ensure-external-role`) - it is intentionally NOT managed by
Terraform so it stays out of state.

## Notes

- Apply Terraform **only** in a sandbox AWS account. The BAD example is
  deliberately unsafe; never deploy it where it can touch real resources.
- The harness uses the AWS CLI (`aws sts get-caller-identity`,
  `aws iam ...`) and exits non-zero on unexpected outcomes, so it can run
  in CodeBuild, GitHub Actions, or locally.
- For an automated regression suite wire `pipelines/codebuild/buildspec_restricted.yml`
  or `pipelines/github-actions/restricted.yml` into a CI schedule (e.g.
  daily). Any drift in the account policy (a future admin accidentally
  widening the role) will fail the pipeline before a build can exploit it.