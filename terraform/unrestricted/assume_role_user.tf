# IAM user with permission to assume a specific role.
#
# Demonstrates granting a human IAM user sts:AssumeRole, scoped to the
# unrestricted CI role ARN. The user can assume the role only (not log in
# as it), and only that role.
#
# The role being assumed must trust the user. The trust policy for the
# unrestricted role is extended in unrestricted_codebuild_role.tf to
# include the ci-operator user with an MFA condition.

resource "aws_iam_user" "ci_operator" {
  name = "ci-operator"
}

resource "aws_iam_user_policy" "assume_ci_role" {
  name = "assume-ci-role"
  user = aws_iam_user.ci_operator.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AssumeCIRoleOnly"
        Effect = "Allow"
        Action = "sts:AssumeRole"
        # Locked to the specific role ARN - not sts:AssumeRole on "*".
        Resource = aws_iam_role.codebuild_unrestricted.arn
      },
    ]
  })
}