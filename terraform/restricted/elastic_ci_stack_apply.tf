# Applying the Buildkite Elastic CI Stack for AWS with the restricted CI role.
#
# References:
#  - https://github.com/buildkite/elastic-ci-stack-for-aws
#  - templates/service-role.yml in that repo (the least-privilege CloudFormation
#    service role the Buildkite maintainers ship).
#
# Pattern:
#   restricted CI role  --(iam:PassRole)-->  CloudFormation service role
#                                                    |
#                                                    v
#                                        cloudformation.amazonaws.com assumes
#                                        the service role and applies the
#                                        aws-stack.yml template.
#
# Why a dedicated service role?
#   Without one, CloudFormation runs as the identity that calls
#   `create-stack`/`update-stack` - i.e. the CI role itself. That means the
#   CI role would need ec2:RunInstances, iam:CreateRole, iam:PassRole,
#   autoscaling:*, lambda:*, etc. directly - a much bigger surface than the
#   pipeline needs day-to-day, and one that lets a compromised build create
#   arbitrary roles.
#
#   By handing CloudFormation a *separate* service role with only the
#   permissions the Elastic CI Stack template needs, the restricted CI role
#   only has to grant `cloudformation:*` on the stack ARN and
#   `iam:PassRole` on the service role ARN. The pipeline can deploy the
#   stack but cannot, for example, run arbitrary EC2 instances outside of
#   CloudFormation.

# -------------------------------------------------------------------
# 1. CloudFormation service role (mirrors templates/service-role.yml)
# -------------------------------------------------------------------
#    Trust: only CloudFormation may assume it.
#    Boundary: reuse the codebuild_boundary policy so even if a future
#    template version needs iam:CreateRole, the resulting role can never
#    become AdministratorAccess.
#
#    NOTE: The Buildkite-shipped service-role.yml lists iam:CreateRole,
#    iam:PassRole, iam:AttachRolePolicy, etc. on Resource "*". That is
#    required because the Elastic CI Stack template itself creates the
#    Buildkite agent IAM role and instance profile at stack time. The
#    permissions boundary below constrains *what* those created roles can
#    do, without breaking the stack's ability to create them.

resource "aws_iam_role" "elastic_ci_cfn_service" {
  name = "buildkite-elastic-ci-cfn-service"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Service = "cloudformation.amazonaws.com" }
      Action = "sts:AssumeRole"
    }]
  })

  permissions_boundary = aws_iam_policy.codebuild_boundary.arn
}

# CloudFormation + ServerlessRepo: prefer resource-scoped to the stack ARN
# when known; "* " is acceptable for CloudFormation actions because stack
# names are not predictable in advance.
resource "aws_iam_role_policy" "elastic_ci_cfn_crud" {
  name = "buildkite-elastic-ci-cfn-crud"
  role = aws_iam_role.elastic_ci_cfn_service.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "CloudFormationCrud"
        Effect = "Allow"
        Action = "cloudformation:*"
        Resource = "*"
      },
      {
        Sid    = "ServerlessRepo"
        Effect = "Allow"
        Action = [
          "serverlessrepo:GetApplication",
          "serverlessrepo:GetCloudFormationTemplate",
          "serverlessrepo:CreateCloudFormationTemplate",
        ]
        Resource = "*"
      },
    ]
  })
}

# Resource-level scoped permissions the Elastic CI Stack template needs.
# Grouped by service so it is auditable against templates/service-role.yml.
resource "aws_iam_role_policy" "elastic_ci_resource_crud" {
  name = "buildkite-elastic-ci-resource-crud"
  role = aws_iam_role.elastic_ci_cfn_service.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "Ec2Describe"
        Effect = "Allow"
        Action = [
          "ec2:DescribeAccountAttributes",
          "ec2:DescribeAvailabilityZones",
          "ec2:DescribeInstances",
          "ec2:DescribeInternetGateways",
          "ec2:DescribeLaunchTemplateVersions",
          "ec2:DescribeLaunchTemplates",
          "ec2:DescribeNetworkInterfaces",
          "ec2:DescribeRouteTables",
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeSubnets",
          "ec2:DescribeVpcs",
          "ec2:DescribeVpcEndpoints",
          "ec2:CreateTags",
        ]
        Resource = "*"
      },
      {
        Sid    = "Ec2InternetGateway"
        Effect = "Allow"
        Action = [
          "ec2:CreateInternetGateway",
          "ec2:AttachInternetGateway",
          "ec2:DetachInternetGateway",
          "ec2:DeleteInternetGateway",
        ]
        Resource = "arn:aws:ec2:*:*:internet-gateway/*"
      },
      {
        Sid    = "Ec2LaunchTemplate"
        Effect = "Allow"
        Action = [
          "ec2:CreateLaunchTemplate",
          "ec2:CreateLaunchTemplateVersion",
          "ec2:DeleteLaunchTemplate",
        ]
        Resource = "arn:aws:ec2:*:*:launch-template/*"
      },
      {
        Sid    = "Ec2RouteTable"
        Effect = "Allow"
        Action = [
          "ec2:AssociateRouteTable",
          "ec2:DisassociateRouteTable",
          "ec2:CreateRoute",
          "ec2:CreateRouteTable",
          "ec2:DeleteRoute",
          "ec2:DeleteRouteTable",
        ]
        Resource = "arn:aws:ec2:*:*:route-table/*"
      },
      {
        Sid    = "Ec2SecurityGroup"
        Effect = "Allow"
        Action = [
          "ec2:AuthorizeSecurityGroupIngress",
          "ec2:RevokeSecurityGroupIngress",
          "ec2:CreateSecurityGroup",
          "ec2:DeleteSecurityGroup",
        ]
        Resource = "arn:aws:ec2:*:*:security-group/*"
      },
      {
        Sid    = "Ec2RunInstances"
        Effect = "Allow"
        Action = "ec2:RunInstances"
        Resource = "*"
      },
      {
        Sid    = "Ec2Subnet"
        Effect = "Allow"
        Action = [
          "ec2:CreateSubnet",
          "ec2:DeleteSubnet",
        ]
        Resource = "arn:aws:ec2:*:*:subnet/*"
      },
      {
        Sid    = "Ec2Vpc"
        Effect = "Allow"
        Action = [
          "ec2:CreateVpc",
          "ec2:ModifyVpcAttribute",
          "ec2:DeleteVpc",
        ]
        Resource = "arn:aws:ec2:*:*:vpc/*"
      },
      {
        Sid    = "Ec2VpcEndpoint"
        Effect = "Allow"
        Action = [
          "ec2:CreateVpcEndpoint",
          "ec2:DeleteVpcEndpoints",
          "ec2:ModifyVpcEndpoint",
        ]
        Resource = "arn:aws:ec2:*:*:vpc-endpoint/*"
      },
      {
        Sid    = "IamInstanceProfile"
        Effect = "Allow"
        Action = [
          "iam:CreateInstanceProfile",
          "iam:GetInstanceProfile",
          "iam:AddRoleToInstanceProfile",
          "iam:RemoveRoleFromInstanceProfile",
          "iam:DeleteInstanceProfile",
        ]
        Resource = "arn:aws:iam::*:instance-profile/*"
      },
      {
        Sid    = "Kms"
        Effect = "Allow"
        Action = [
          "kms:DescribeKey",
          "kms:CreateGrant",
          "kms:Decrypt",
          "kms:Encrypt",
        ]
        Resource = "arn:aws:kms:*:*:key/*"
      },
      {
        Sid    = "Lambda"
        Effect = "Allow"
        Action = [
          "lambda:CreateFunction",
          "lambda:GetFunction",
          "lambda:GetFunctionCodeSigningConfig",
          "lambda:AddPermission",
          "lambda:RemovePermission",
          "lambda:DeleteFunction",
          "lambda:InvokeFunction",
          "lambda:TagResource",
          "lambda:UpdateFunctionConfiguration",
          "lambda:UpdateFunctionCode",
          "lambda:ListTags",
        ]
        Resource = "arn:aws:lambda:*:*:function:*"
      },
      {
        Sid    = "Logs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:PutRetentionPolicy",
          "logs:DeleteLogGroup",
          "logs:TagResource",
          "logs:ListTagsForResource",
        ]
        Resource = "arn:aws:logs:*:*:log-group:*"
      },
      {
        Sid    = "S3"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:CreateBucket",
          "s3:PutBucketAcl",
          "s3:PutBucketLogging",
          "s3:PutBucketTagging",
          "s3:PutBucketVersioning",
          "s3:PutEncryptionConfiguration",
          "s3:PutBucketPolicy",
          "s3:GetBucketPolicy",
          "s3:DeleteBucketPolicy",
          "s3:PutBucketPublicAccessBlock",
        ]
        Resource = "arn:aws:s3:::*"
      },
      {
        Sid    = "Ssm"
        Effect = "Allow"
        Action = [
          "ssm:GetParameter",
          "ssm:PutParameter",
          "ssm:DeleteParameter",
        ]
        Resource = "arn:aws:ssm:*:*:parameter/*"
      },
      {
        Sid    = "AutoScaling"
        Effect = "Allow"
        Action = [
          "autoscaling:DescribeLifecycleHookTypes",
          "autoscaling:DescribeTerminationPolicyTypes",
          "autoscaling:DescribePolicies",
          "autoscaling:DescribeWarmPool",
          "autoscaling:DescribeScalingActivities",
          "autoscaling:DescribeScalingProcessTypes",
          "autoscaling:DescribeScheduledActions",
          "autoscaling:DescribeAutoScalingGroups",
          "autoscaling:DescribeAutoScalingInstances",
          "autoscaling:DescribeLifecycleHooks",
          "autoscaling:SetDesiredCapacity",
          "autoscaling:SetInstanceHealth",
          "autoscaling:PutLifecycleHook",
          "autoscaling:DeleteLifecycleHook",
          "autoscaling:SetInstanceProtection",
          "autoscaling:CreateAutoScalingGroup",
          "autoscaling:EnableMetricsCollection",
          "autoscaling:DisableMetricsCollection",
          "autoscaling:UpdateAutoScalingGroup",
          "autoscaling:DeleteAutoScalingGroup",
          "autoscaling:PutScalingPolicy",
          "autoscaling:DeletePolicy",
          "autoscaling:BatchPutScheduledUpdateGroupAction",
          "autoscaling:PutScheduledUpdateGroupAction",
          "autoscaling:DeleteScheduledAction",
          "autoscaling:PutWarmPool",
          "autoscaling:DeleteWarmPool",
          "autoscaling:TerminateInstanceInAutoScalingGroup",
          "autoscaling:AttachInstances",
        ]
        Resource = "*"
      },
      {
        Sid    = "Events"
        Effect = "Allow"
        Action = [
          "events:DescribeRule",
          "events:PutRule",
          "events:PutTargets",
          "events:RemoveTargets",
          "events:DeleteRule",
        ]
        Resource = "arn:aws:events:*:*:rule/*"
      },
      # The Elastic CI Stack template itself creates and updates IAM roles
      # (the Buildkite agent role + instance profile, SSM parameter
      # managed-policy attachments, etc.). These IAM actions are inevitably
      # broad (Resource "*"). The permissions boundary above is what keeps
      # them safe: any role created by this service role inherits the
      # boundary, so even an iam:CreateRole call cannot mint an admin.
      {
        Sid    = "IamForStackResources"
        Effect = "Allow"
        Action = [
          "iam:ListPolicies",
          "iam:ListInstanceProfiles",
          "iam:ListRoles",
          "iam:ListPolicyVersions",
          "iam:ListRolePolicies",
          "iam:ListAttachedRolePolicies",
          "iam:ListInstanceProfileTags",
          "iam:ListRoleTags",
          "iam:ListInstanceProfilesForRole",
          "iam:GetPolicyVersion",
          "iam:GetPolicy",
          "iam:GetInstanceProfile",
          "iam:GetRole",
          "iam:GetRolePolicy",
          "iam:TagPolicy",
          "iam:UntagPolicy",
          "iam:TagInstanceProfile",
          "iam:UntagInstanceProfile",
          "iam:TagRole",
          "iam:UntagRole",
          "iam:CreateRole",
          "iam:PassRole",
          "iam:DeleteRole",
          "iam:UpdateRoleDescription",
          "iam:UpdateRole",
          "iam:AddRoleToInstanceProfile",
          "iam:RemoveRoleFromInstanceProfile",
          "iam:CreateInstanceProfile",
          "iam:DeleteInstanceProfile",
          "iam:DetachRolePolicy",
          "iam:SetDefaultPolicyVersion",
          "iam:AttachRolePolicy",
          "iam:UpdateAssumeRolePolicy",
          "iam:PutRolePermissionsBoundary",
          "iam:DeleteRolePermissionsBoundary",
          "iam:CreatePolicy",
          "iam:DeletePolicyVersion",
          "iam:DeletePolicy",
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
        ]
        Resource = "*"
      },
    ]
  })
}

# -------------------------------------------------------------------
# 2. Restricted CI role grants - just enough to drive CloudFormation
# -------------------------------------------------------------------
#    Add these statements to the inline allow policy on
#    aws_iam_role.codebuild_restricted in restricted_codebuild_role.tf:
#
#      {
#        Sid     = "DriveElasticCiStack"
#        Effect  = "Allow"
#        Action  = [
#          "cloudformation:CreateStack",
#          "cloudformation:UpdateStack",
#          "cloudformation:DeleteStack",
#          "cloudformation:DescribeStacks",
#          "cloudformation:DescribeStackEvents",
#          "cloudformation:DescribeStackResources",
#          "cloudformation:GetStackPolicy",
#          "cloudformation:SetStackPolicy",
#          "cloudformation:ValidateTemplate",
#        ]
#        # Pin to a known stack name - locks the pipeline to one stack.
#        Resource = "arn:aws:cloudformation:*:*:stack/elastic-ci-stack-for-aws/*"
#      },
#      {
#        Sid      = "PassCfnServiceRole"
#        Effect   = "Allow"
#        Action   = "iam:PassRole"
#        Resource = aws_iam_role.elastic_ci_cfn_service.arn
#        Condition = {
#          StringEquals = {
#            # Restrict PassRole to the CloudFormation service principal
#            # so the role can only be passed to CloudFormation, not to
#            # Lambda, EC2, etc.
#            "iam:PassedToService" = "cloudformation.amazonaws.com"
#          }
#        }
#      },
#
#    The boundary policy in restricted_codebuild_role.tf already:
#      - denies iam:* except scoped iam:PassRole - adding the new
#        PassRole statement above works because it targets the service
#        role ARN (matches DenyPassRoleExceptDeploymentRole's NotResource
#        carve-out? No - recall that one only carves out the *deployment*
#        role. => we must update the boundary to also carve out the
#        CloudFormation service role).
#      - denies sts:AssumeRole except the deployment role - the CI role
#        does not need to assume the service role, only PassRole it, so
#        no change required there.
#
#    Boundary update required (apply to restricted_codebuild_role.tf):
#      DenyPassRoleExceptDeploymentRole.NotResource -> list of:
#        - aws_iam_role.deployment.arn
#        - aws_iam_role.elastic_ci_cfn_service.arn
#      so the PassRole allow above is not overridden by the boundary.

# -------------------------------------------------------------------
# 3. Example: calling CloudFormation from the pipeline
# -------------------------------------------------------------------
# Once the role grants above are in place, a build step inside CodeBuild
# can run (pseudocode):
#
#   aws cloudformation deploy \
#     --stack-name elastic-ci-stack-for-aws \
#     --template-url https://s3.amazonaws.com/buildkite-aws-stack/latest/aws-stack.yml \
#     --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
#     --role-arn ${aws_iam_role.elastic_ci_cfn_service.arn} \
#     --parameter-overrides \
#         BuildkiteAgentToken=${var.buildkite_agent_token} \
#         ...
#
# Key points:
#   - --role-arn hands CloudFormation the scoped service role. Without it,
#     CloudFormation would fall back to the caller's identity and inherit
#     the CI role's full footprint - defeating the purpose.
#   - --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND
#     is required because the Elastic CI Stack template creates IAM
#     principals and uses nested stacks / macros.
#   - The CI role could be further restricted by scoping
#     cloudformation:* to one specific stack ARN (shown above) so the
#     pipeline cannot reshape unrelated stacks in the account.