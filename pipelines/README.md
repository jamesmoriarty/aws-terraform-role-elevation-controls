# Pipelines

Deployable pipelines that exercise the IAM controls in this repo and
fail loudly if a control stops working (or, in the BAD example case,
succeeds - demonstrating the escalation path).

The pipelines all run the same bash harness
([`harness/run_scenarios.sh`](harness/run_scenarios.sh)) and simply
differ in **which CI role** the harness run assumes:

- `codebuild/buildspec_unrestricted.yml` and
  `github-actions/unrestricted.yml` use `codebuild-ci-unrestricted` -
  every scenario is expected to **ALLOW**. A DENY is a test failure.
- `codebuild/buildspec_restricted.yml` and
  `github-actions/restricted.yml` use `codebuild-ci-restricted` -
  the expected outcomes in the README table are the ones asserted.

## Prerequsites

1. AWS account, sandbox recommended.
2. `terraform apply` from the repo root (with the role file you want to
   exercise selected - rename or drop `unrestricted_codebuild_role.tf` to
   avoid a duplicate-role collision when running the restricted variants).
3. For CodeBuild: an existing project named `iam-controls-regression`
   with the relevant CI role attached, GitHub/CodeStar source connected.
4. For GitHub Actions: OIDC configured with `sts:AssumeRoleWithWebIdentity`
   on `codebuild-ci-restricted` and `codebuild-ci-unrestricted` limited to
   the `repo:<org>/<repo>:ref:refs/heads/main` subject.

See [the main README](../README.md) for the list of scenarios the
harness exercises (S1-S11).