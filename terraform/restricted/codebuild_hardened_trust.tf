# Harden the CodeBuild CI role trust policy.
#
# Why this is different from the OIDC Buildkite example:
#   CodeBuild is an AWS service - it doesn't need OIDC; it assumes the
#   role directly via the `codebuild.amazonaws.com` service principal.
#   The risk is different: a naively-written trust policy like
#   `Principal: {Service: codebuild.amazonaws.com}` lets ANY CodeBuild
#   project in ANY account assume your role. The well-known confused-
#   deputy fix is to add `aws:SourceAccount` and `aws:SourceArn`
#   conditions to the trust policy.
#
# This file shows the hardened trust policy AS A DROP-IN replacement for
# the `assume_role_policy` block on `aws_iam_role.codebuild_restricted`
# in restricted_codebuild_role.tf. To use it, copy the `assume_role_policy`
# block below into that resource (replacing the existing trust), then
# `terraform apply`. The boundary, inline allow, and self-protection
# deny from the existing file remain unchanged - only the trust changes.
#
# Reference:
#   https://docs.aws.amazon.com/codebuild/latest/userguide/auth-and-access-control-iam-identity-based-access-control.html
#   (see "Allow a user to add a permission policy for a fleet service role")

# Variable used to pin the trust policy to one specific CodeBuild project.
# Replace the default with your own project ARN before applying.
variable "codebuild_project_arn" {
  type        = string
  description = "ARN of the CodeBuild project permitted to assume this role."
  default     = "arn:aws:codebuild:us-east-1:123456789012:project/iam-controls-regression"
}

variable "aws_account_id" {
  type    = string
  default = "123456789012"
}

# -------------------------------------------------------------------
# Hardened trust policy (drop-in replacement, scope-by-scope notes):
# -------------------------------------------------------------------
#   1. `aws:SourceAccount`            - account-level guard: stops builds
#      in account B from assuming this role even if the project ARN is
#      somehow guessed.
#   2. `aws:SourceArn`                - resource-level guard: only the ONE
#      CodeBuild project can assume the role. If you have multiple
#      projects that need this role, list them here - don't wildcard.
#   3. `aws:SourceVpc` / `aws:SourceVpce` (commented) - if your CodeBuild
#      runs in a VPC, additionally restrict to calls from that VPC / VPC
#      endpoint. Without this, an attacker who has CodeBuild permissions in
#      your account but no project access could still attempt to spoof
#      SourceArn (unlikely, but defence in depth).
#   4. `aws:UserAgent`                - optional hint: CodeBuild's UA
#      contains `aws-internal/3`. Not security-relevant on its own (UA can
#      be spoofed) but useful for CloudTrail post-incident filtering.
#
# In JSON policy this looks like (keep this string aligned with the
# `assume_role_policy` attribute in restricted_codebuild_role.tf):

locals {
  codebuild_hardened_trust = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "TrustCodeBuildScopedToProject"
        Effect = "Allow"
        Principal = {
          Service = "codebuild.amazonaws.com"
        }
        Action = "sts:AssumeRole"

        Condition = {
          # Both must match - account AND Arn.
          StringEquals = {
            "aws:SourceAccount" = var.aws_account_id
          }
          ArnEquals = {
            "aws:SourceArn" = var.codebuild_project_arn
          }
        }
      },
      # If you run CodeBuild inside a VPC, also add VPC conditions to
      # stop a cross-region spoofed SourceArn attempt. Uncomment after
      # wiring your VPC ID / endpoint ARN:
      # {
      #   Sid    = "RestrictToKnownVpc"
      #   Effect = "Deny"
      #   Principal = { Service = "codebuild.amazonaws.com" }
      #   Action    = "sts:AssumeRole"
      #   NotCondition = {
      #     StringEquals = {
      #       "aws:SourceVpc" = "vpc-0123456789abcdef0"
      #     }
      #   }
      # },
    ]
  })
}

# -------------------------------------------------------------------
# Drop-in resource showing the trust policy applied.
# -------------------------------------------------------------------
# In restricted_codebuild_role.tf, replace the `assume_role_policy` block
# on `aws_iam_role.codebuild_restricted` with `assume_role_policy =
# local.codebuild_hardened_trust`. Shown here as a standalone role to
# keep this file self-contained - in real use, edit the existing resource
# to avoid duplicate-name collisions.

resource "aws_iam_role" "codebuild_restricted_hardened" {
  name = "codebuild-ci-restricted-hardened"

  assume_role_policy    = local.codebuild_hardened_trust
  permissions_boundary  = aws_iam_policy.codebuild_boundary.arn
}

# -------------------------------------------------------------------
# Companion: extra sesion-tag condition on the trust policy.
# -------------------------------------------------------------------
# CodeBuild automatically tags the session with `CodeBuildProjectArn` and
# `BuildId`. If your CodeBuild project is configured to pass custom
# session tags (e.g. via the project's `environmentVariables` or a
# resource policy), you can additionally demand:
#
#   Condition = {
#     StringEquals = {
#       "aws:PrincipalTag/CodeBuildProjectArn" = var.codebuild_project_arn
#     }
#   }
#
# This is a third layer of verification at the trust layer that the
# specific project did the assume. Tag-based conditions on the trust
# policy require the principal to be set up to pass tags via
# `sts:AssumeRole`'s `Tags` parameter (CodeBuild does this by default).
#
# Why this matters for security:
#   - Attackers with `codebuild:CreateProject` could set up a project
#     whose ARN matches `aws:SourceArn` (impossible - ARNs are unique),
#     so the earlier `ArnEquals` would catch that. The tag condition is
#     belt-and-braces.
#   - The Deployment role's trust policy in restricted_codebuild_role.tf
#     also references `aws_iam_role.codebuild_restricted.arn`. That role
#     ARN is now scoped via the hardened trust; only the actual
#     CodeBuild project can succeed at the assume-role chain. Without
#     the hardened trust, any role in the account that could assume
#     `codebuild_restricted` could pivot through to `deployment`.