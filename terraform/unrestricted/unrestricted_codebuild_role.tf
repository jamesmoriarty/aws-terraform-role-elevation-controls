# Unrestricted AWS CodeBuild CI role (BAD example)
#
# This role is missing IAM permission controls:
#  - No permissions boundary limiting what it can create/manage.
#  - No deny policy preventing it from modifying itself.
#  - No restriction on creating admin roles or assuming other roles.
#  - Trust policy allows the CodeBuild service to assume it.
#
# A role like this lets a CI pipeline escalate itself: edit its own policy,
# create a new admin role, or assume another privileged role.

resource "aws_iam_role" "codebuild_unrestricted" {
  name = "codebuild-ci-unrestricted"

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
}

# Wildcard permissions including iam:* - the role can modify IAM.
resource "aws_iam_role_policy" "codebuild_unrestricted_inline" {
  name = "codebuild-unrestricted-policy"
  role = aws_iam_role.codebuild_unrestricted.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "*",
        ]
        Resource = "*"
      }
    ]
  })
}