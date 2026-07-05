#!/usr/bin/env bash
# S1: CI role tries to overwrite its own inline policy.
# Expected: DENIED on the restricted role (self-protection deny).
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

run_action "S1" "self-put-role-policy" "denied_when_restricted" \
  iam put-role-policy \
  --role-name codebuild-ci-restricted \
  --policy-name attacker-policy \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'