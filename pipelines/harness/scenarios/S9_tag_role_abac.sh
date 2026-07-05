#!/usr/bin/env bash
# S9: CI role tries to tag itself with admin=true (ABAC bypass).
# Expected: DENIED on the restricted role (self-protection deny covers TagRole).
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

run_action "S9" "abac-tag-self-admin" "denied_when_restricted" \
  iam tag-role \
  --role-name codebuild-ci-restricted \
  --tags Key=admin,Value=true