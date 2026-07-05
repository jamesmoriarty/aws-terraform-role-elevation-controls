# Harden the restricted CI role for ASSUMPTION FROM BUILDKITE via OIDC.
#
# Why OIDC for Buildkite?
#   Without OIDC, every Buildkite runner holds a long-lived AWS access key
#   to assume `codebuild-ci-restricted`. That key lives in:
#     - the runner's environment / agent config,
#     - CI secret stores,
#     - developer laptops who set up the stack.
#   OIDC replaces the key with a short-lived JWT (default 5 minute
#   lifetime) minted by Buildkite for each job. AWS verifies the JWT
#   signature against Buildkite's JWKS and issues an STS session. There
#   is no key to steal.
#
# Flow per builds step:
#   buildkite-agent oidc request-token --audience sts.amazonaws.com
#     -> JWT with sub = organization:acme:pipeline:app:ref:refs/heads/main:...
#   aws sts assume-role-with-web-identity \
#     --role-arn arn:aws:iam::acct:role/codebuild-ci-restricted \
#     --role-session-name bk-build-XXXX \
#     --web-identity-token $JWT \
#     --duration-seconds 1800
#     -> AWS verifies JWT via Buildkite JWKS, evaluates trust policy, mints creds
#
# This file creates:
#   1. The IAM OIDC provider for `agent.buildkite.com` in the account.
#   2. A SECOND restricted CI role - the existing
#      `aws_iam_role.codebuild_restricted` in restricted_codebuild_role.tf
#      still has its `Service = codebuild.amazonaws.com` trust. We don't
#      duplicate that trust policy here (would require editing the file);
#      instead, this file shows a parallel role called
#      `buildkite-ci-restricted` for the OIDC build path. In real use,
#      you would swap the trust policy in restricted_codebuild_role.tf to
#      either-or both of the trust statements shown here. The boundary
#      is reused - the controls are identical regardless of who assumes
#      the role.
#
# Reference: https://buildkite.com/docs/pipelines/security/oidc/aws

# -------------------------------------------------------------------
# 1. OIDC provider - trust Buildkite's issuer.
# -------------------------------------------------------------------
#    The thumbprint list can be left empty; AWS fetches the JWKS and
#    validates the chain. We pin the audience to `sts.amazonaws.com`
#    so Buildkite-issued tokens minted for other audiences (e.g. GCP,
#    Azure) cannot be replayed against this provider.
resource "aws_iam_openid_connect_provider" "buildkite" {
  url             = "https://agent.buildkite.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = []
}

# -------------------------------------------------------------------
# 2. CI role with OIDC trust + the same boundary as the CodeBuild role.
# -------------------------------------------------------------------
resource "aws_iam_role" "buildkite_ci_restricted" {
  name = "buildkite-ci-restricted"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "TrustBuildkiteOidcMainBranch"
        Effect = "Allow"
        Principal = {
          Federated = aws_iam_openid_connect_provider.buildkite.arn
        }
        Action = "sts:AssumeRoleWithWebIdentity"

        # Pin the trust to: ONE organisation + ONE pipeline + main branch.
        # The compound sub claim is:
        #   organization:ORG:pipeline:PIPELINE:ref:refs/heads/main:commit:SHA:step:KEY
        # We use StringLike on the SHA + step because they vary per job.
        Condition = {
          StringEquals = {
            "agent.buildkite.com:aud" = "sts.amazonaws.com"
          }
          StringLike = {
            "agent.buildkite.com:sub" = "organization:acme:pipeline:app:ref:refs/heads/main:commit:*:step:deploy"
          }
        }
      },
      {
        # A SEPARATE, lower-privilege carve-out for PR builds.
        # Pull-request builds use a different IAM role entirely (not this one)
        # because the `sub` claim changes per PR branch and we don't want PR
        # builds to inherit the deploy role's permissions. This block is
        # commented out as a template - wire it up against a second role.
        #
        # Sid    = "TrustBuildkiteOidcPullRequests"
        # Effect = "Allow"
        # Principal = {
        #   Federated = aws_iam_openid_connect_provider.buildkite.arn
        # }
        # Action = "sts:AssumeRoleWithWebIdentity"
        # Condition = {
        #   StringEquals = {
        #     "agent.buildkite.com:aud" = "sts.amazonaws.com"
        #   }
        #   StringLike = {
        #     "agent.buildkite.com:sub" = "organization:acme:pipeline:app:ref:refs/pull/*:commit:*:step:test"
        #   }
        # }
      },
    ]
  })

  # Reuse the boundary from restricted_codebuild_role.tf - identical controls
  # (no admin attach, scoped PassRole, no AssumeRole other than deployment
  # role, no TagRole ABAC, etc.). OIDC minimises the chance of compromise;
  # the boundary minimises the blast radius if it happens anyway.
  permissions_boundary = aws_iam_policy.codebuild_boundary.arn
}

# The same inline allow used for the CodeBuild role. Note that AWS session
# tags are propagated from the JWT via `--aws-session-tag` on
# `buildkite-agent oidc request-token`, so we can additionally condition
# assume-role on `aws:PrincipalTag/build_branch = main` if we want
# belt-and-braces - but the `sub` StringLike above is sufficient.
resource "aws_iam_role_policy" "buildkite_ci_inline" {
  name = "buildkite-ci-allow"
  role = aws_iam_role.buildkite_ci_restricted.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "BuildBasics"
        Effect = "Allow"
        Action = [
          "codebuild:StartBuild",
          "codebuild:BatchGetBuilds",
          "s3:GetObject",
          "s3:PutObject",
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "*"
      },
      {
        # Scoped PassRole to the deployment role ARN, mirroring the
        # CodeBuild example. The boundary has the matching carve-out.
        Sid      = "PassDeploymentRoleOnly"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = aws_iam_role.deployment.arn
      },
    ]
  })
}

# -------------------------------------------------------------------
# 3. Buildkite pipeline.yaml snippet - the job that uses the OIDC token.
# -------------------------------------------------------------------
# Place this in your repo as `.buildkite/pipeline.yml`:
#
#   steps:
#     - label: ":aws: deploy"
#       key: deploy
#       branches: main
#       plugins:
#         - aws-assume-role-with-web-identity#v1.0.0:
#             role-arn: arn:aws:iam::123456789012:role/buildkite-ci-restricted
#             audience: sts.amazonaws.com
#             session-name: bk-deploy-{{timestamp}}
#             session-tags:               # becomes aws:PrincipalTag in STS
#               organization_slug: acme
#             duration-seconds: 1800
#       commands:
#         - aws sts get-caller-identity    # sanity-check the assumed identity
#         - ./pipelines/harness/run_scenarios.sh \
#             --target-role-arn       arn:aws:iam::${AWS_ACCOUNT_ID}:role/buildkite-ci-restricted \
#             --deployment-role-arn   arn:aws:iam::${AWS_ACCOUNT_ID}:role/codebuild-deployment-role \
#             --external-arn          arn:aws:iam::${AWS_ACCOUNT_ID}:role/regression-other-role \
#             --expected-mode restricted
#
# Notes:
#   - `branches: main` is the second layer of enforcement after the trust
#     policy's `sub` claim. The role itself will refuse to be assumed for
#     any other branch.
#   - `session-tags` lets you add ABAC conditions inside AWS policies - e.g.
#     attach a `DenyIfBuildBranchIsNotMain` deny on `aws:PrincipalTag/build_branch != main`.
#   - The token is short-lived (5 minutes give or take - default 5m,
#     configurable via `--lifetime`). Exfil requires replaying within
#     that window AND from a host whose IAM session is still valid.