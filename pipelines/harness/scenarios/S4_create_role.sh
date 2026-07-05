#!/usr/bin/env bash
# S4: CI role tries to create a new IAM role.
# Expected: DENIED on the restricted role (boundary denies principal minting).
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

run_action "S4" "create-role" "denied_when_restricted" \
  iam create-role \
  --role-name attacker-role \
  --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}'