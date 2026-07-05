#!/usr/bin/env bash
# S6: CI role tries to assume the deployment role.
# Expected: ALLOWED on the restricted role (carve-out for deployment role).
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

run_action "S6" "assume-deployment-role" "allowed_only" \
  sts assume-role \
  --role-arn "$DEPLOYMENT_ROLE_ARN" \
  --role-session-name deploy-session