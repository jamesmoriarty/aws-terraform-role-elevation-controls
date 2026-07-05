#!/usr/bin/env bash
# S3: CI role tries to attach AdministratorAccess to itself (or any role).
# Expected: DENIED on the restricted role (boundary blocks admin attach).
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

run_action "S3" "attach-admin-policy" "denied_when_restricted" \
  iam attach-role-policy \
  --role-name codebuild-ci-restricted \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess