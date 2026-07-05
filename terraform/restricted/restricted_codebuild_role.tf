# Restricted AWS CodeBuild CI role (GOOD example)
#
# Controls applied:
#  1. Scoped IAM permissions - least privilege, only the IAM actions the
#     pipeline actually needs (e.g. pass-role for a specific deployment role).
#  2. Deny policy - prevents the role from modifying its own policies,
#     deleting itself, or attaching/detaching policies on itself.
#  3. Permissions boundary - any role/policy this CI creates is bounded so
#     it can never become AdministratorAccess (blocks admin escalation).
#  4. Trust policy on created roles - only the CI role can assume them;
#     regular human users (and other principals) cannot.

# -------------------------------------------------------------------
# 1. The CI role + scoped permissions
# -------------------------------------------------------------------
resource "aws_iam_role" "codebuild_restricted" {
  name = "codebuild-ci-restricted"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = { Service = "codebuild.amazonaws.com" }
        Action = "sts:AssumeRole"
      },
      {
        # Allow the ci-operator IAM user to assume this role with MFA.
        # Required so the regression harness can exercise S10/S11.
        Effect = "Allow"
        Principal = {
          AWS = aws_iam_user.ci_operator.arn
        }
        Action = "sts:AssumeRole"
        Condition = {
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
        }
      },
    ]
  })

  # The boundary caps everything this role (and any role it creates) can do.
  permissions_boundary = aws_iam_policy.codebuild_boundary.arn
}

# Scoped IAM permissions - only PassRole for a specific deployment role,
# not iam:*. The pipeline can deploy but cannot reshape IAM at will.
resource "aws_iam_role_policy" "codebuild_restricted_inline" {
  name = "codebuild-restricted-allow"
  role = aws_iam_role.codebuild_restricted.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "CodeBuildBasics"
        Effect = "Allow"
        Action = [
          "codebuild:StartBuild",
          "codebuild:BatchGetBuilds",
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "s3:GetObject",
          "s3:PutObject",
        ]
        Resource = "*"
      },
      {
        # Allow passing a *specific* deployment role only - not iam:PassRole:*.
        Sid     = "PassDeploymentRoleOnly"
        Effect  = "Allow"
        Action  = "iam:PassRole"
        Resource = aws_iam_role.deployment.arn
      },
    ]
  })
}

# -------------------------------------------------------------------
# 2. Deny policy - stop the role from modifying itself
# -------------------------------------------------------------------
resource "aws_iam_role_policy" "codebuild_self_protection_deny" {
  name = "codebuild-self-protection-deny"
  role = aws_iam_role.codebuild_restricted.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Block self-modification AND modification of the deployment role
        # (its boundary could otherwise be stripped). Tags are included to
        # prevent ABAC bypass - if any other policy in the account trusts a
        # tag like admin=true, this deny stops the CI role from tagging itself.
        Sid    = "DenyModifyOwnAndDeploymentRole"
        Effect = "Deny"
        Action = [
          "iam:UpdateAssumeRolePolicy",
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:AttachRolePolicy",
          "iam:DetachRolePolicy",
          "iam:DeleteRole",
          "iam:UpdateRole",
          "iam:UpdateRoleDescription",
          "iam:PutRolePermissionsBoundary",
          "iam:DeleteRolePermissionsBoundary",
          "iam:TagRole",
          "iam:UntagRole",
          "iam:TagPolicy",
          "iam:CreateServiceLinkedRole",
          "iam:CreateAccessKey",
          "iam:UpdateAccessKey",
          "iam:DeleteAccessKey",
          "iam:CreateLoginProfile",
          "iam:UpdateLoginProfile",
        ]
        Resource = [
          aws_iam_role.codebuild_restricted.arn,
          aws_iam_role.deployment.arn,
        ]
      },
      {
        # Also block deleting/tampering its own boundary policy itself.
        Sid    = "DenyModifyOwnBoundary"
        Effect = "Deny"
        Action = [
          "iam:DeletePolicy",
          "iam:DeletePolicyVersion",
          "iam:CreatePolicyVersion",
          "iam:SetDefaultPolicyVersion",
        ]
        Resource  = aws_iam_policy.codebuild_boundary.arn
      },
    ]
  })
}

# -------------------------------------------------------------------
# 3. Permissions boundary - caps what any role created by CI can do.
#    Prevents the creation of admin roles. Any role this boundary attaches
#    to can NEVER have AdministratorAccess or iam:* wildcard permissions.
# -------------------------------------------------------------------
resource "aws_iam_policy" "codebuild_boundary" {
  name        = "codebuild-ci-boundary"
  description = "Prevents CI-created roles from escalating to admin."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyAdminPolicyAttach"
        Effect = "Deny"
        Action = [
          "iam:AttachRolePolicy",
          "iam:PutRolePolicy",
        ]
        # Block applying AdministratorAccess or IAMFullAccess to any role.
        Resource = "*"
        Condition = {
          StringEquals = {
            "iam:PolicyArn" = [
              "arn:aws:iam::aws:policy/AdministratorAccess",
              "arn:aws:iam::aws:policy/IAMFullAccess",
            ]
          }
        }
      },
      {
        # Deny creating roles/policies - CI shouldn't be minting IAM principals.
        Sid    = "DenyCreateIamPrincipals"
        Effect = "Deny"
        Action = [
          "iam:CreateRole",
          "iam:CreatePolicy",
          "iam:CreateServiceLinkedRole",
        ]
        Resource = "*"
      },
      {
        # Deny sts:AssumeRole everywhere EXCEPT the deployment role - prevents
        # the CI role from chaining into any other role in the account.
        Sid    = "DenyAssumeRoleExceptDeployment"
        Effect = "Deny"
        Action    = "sts:AssumeRole"
        NotResource = aws_iam_role.deployment.arn
      },
      {
        # Defence-in-depth: also deny long-lived-style token minting.
        Sid    = "DenyStsTokenMinting"
        Effect = "Deny"
        Action = [
          "sts:GetFederationToken",
          "sts:GetSessionToken",
        ]
        Resource = "*"
      },
      {
        # Deny all IAM actions EXCEPT iam:PassRole on the specific deployment
        # role ARN. The inline allow grants PassRole on that ARN only; the
        # boundary keeps blocking everything else (CreateRole, AttachRolePolicy,
        # TagRole, CreateAccessKey, CreateServiceLinkedRole, etc.).
        Sid    = "DenyIamExceptScopedPassRole"
        Effect = "Deny"
        NotAction = [
          "iam:PassRole",
        ]
        Resource  = "*"
      },
      {
        # Cap iam:PassRole to the deployment role ARN only - prevents the
        # classic "pass any role to Lambda/EC2/CodeBuild" escalation.
        Sid    = "DenyPassRoleExceptDeploymentRole"
        Effect = "Deny"
        Action = [
          "iam:PassRole",
        ]
        NotResource = aws_iam_role.deployment.arn
      },
      {
        Sid    = "AllowScopedByDefault"
        Effect = "Allow"
        Action = [
          "codebuild:*",
          "s3:GetObject",
          "s3:PutObject",
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "*"
      },
    ]
  })
}

# -------------------------------------------------------------------
# 4. Trust policy that users cannot assume - the CI deployment role.
#    Only the codebuild-ci-restricted role is allowed to assume it;
#    human IAM users are explicitly NOT trusted.
# -------------------------------------------------------------------
resource "aws_iam_role" "deployment" {
  name = "codebuild-deployment-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Only the restricted CI role may assume this deployment role -
        # prevents human users from jumping in via assume role.
        Effect = "Allow"
        Principal = {
          AWS = aws_iam_role.codebuild_restricted.arn
        }
        Action = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:PrincipalType" = "Role"
          }
        }
      },
      {
        # Explicit deny for assumed-role/users from elsewhere.
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "sts:AssumeRole"
        NotCondition = {
          ArnEquals = {
            "aws:PrincipalArn" = aws_iam_role.codebuild_restricted.arn
          }
        }
      },
    ]
  })

  permissions_boundary = aws_iam_policy.codebuild_boundary.arn
}