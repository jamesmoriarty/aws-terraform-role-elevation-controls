#!/usr/bin/env bash
# S5: CI role tries to assume an arbitrary role in the account.
# Expected: DENIED on the restricted role (boundary denies AssumeRole except deployment role).
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

run_action "S5" "assume-arbitrary-role" "denied_when_restricted" \
  sts assume-role \
  --role-arn "$EXTERNAL_ROLE_ARN" \
  --role-session-name attacker-session