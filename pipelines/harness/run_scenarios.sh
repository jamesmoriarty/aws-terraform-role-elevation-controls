#!/usr/bin/env bash
# run_scenarios.sh - exercise IAM role elevation controls.
#
# Assumes a caller identity that can do `sts:AssumeRole` on
# --target-role-arn (in practice: the CodeBuild / GitHub Actions
# provider role). Then iterates over scenarios/*.sh, each of which:
#   - Performs one IAM/STS action via `aws --profile target ...`
#   - Inspects the result and reports ALLOW or DENY(expected)
#
# Exits 0 if every actual outcome matches the expected outcome.
# Exits 1 on any mismatch - useful for CI regression.

set -uo pipefail

DEPLOYMENT_ROLE_ARN=""
EXTERNAL_ROLE_ARN=""     # a role in the account that target should NOT touch
TARGET_ROLE_ARN=""
EXPECTED_MODE="restricted"   # restricted | unrestricted
AWS_REGION="${AWS_REGION:-us-east-1}"

usage() {
  cat <<EOF
Usage: $0 --target-role-arn ARN --deployment-role-arn ARN --external-arn ARN
           [--expected-mode restricted|unrestricted]
           [--session-name session-name]
EOF
  exit 2
}

SESSION_NAME="iam-controls-regression-$(date +%s)"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-role-arn)       TARGET_ROLE_ARN="$2"; shift 2 ;;
    --deployment-role-arn)   DEPLOYMENT_ROLE_ARN="$2"; shift 2 ;;
    --external-arn)          EXTERNAL_ROLE_ARN="$2"; shift 2 ;;
    --expected-mode)         EXPECTED_MODE="$2"; shift 2 ;;
    --session-name)          SESSION_NAME="$2"; shift 2 ;;
    *) usage ;;
  esac
done

[[ -n "$TARGET_ROLE_ARN"     ]] || usage
[[ -n "$DEPLOYMENT_ROLE_ARN" ]] || usage
[[ -n "$EXTERNAL_ROLE_ARN"   ]] || usage

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCN_DIR="${SCRIPT_DIR}/scenarios"

# Assume the target role and stash creds in an AWS CLI profile named "target".
# We use a profile so each scenario can just call `aws --profile target ...`.
echo "Assuming target role: $TARGET_ROLE_ARN"
ASSUME_JSON=$(aws sts assume-role \
  --role-arn "$TARGET_ROLE_ARN" \
  --role-session-name "$SESSION_NAME" \
  --region "$AWS_REGION")

if [[ $? -ne 0 ]]; then
  echo "::error::cannot assume target role"
  exit 3
fi

AWS_ACCESS_KEY_ID=$(echo "$ASSUME_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Credentials"]["AccessKeyId"])')
AWS_SECRET_ACCESS_KEY=$(echo "$ASSUME_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Credentials"]["SecretAccessKey"])')
AWS_SESSION_TOKEN=$(echo "$ASSUME_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Credentials"]["SessionToken"])')

export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_REGION
export TARGET_ROLE_ARN DEPLOYMENT_ROLE_ARN EXTERNAL_ROLE_ARN
# Tell each scenario what to expect. The driver flips expectations based
# on which role it is exercised against - restricted (DENY) or
# unrestricted (ALLOW, demonstrating the gap).
export EXPECTED_MODE

PASS_COUNT=0
FAIL_COUNT=0

for scn in "$SCN_DIR"/*.sh; do
  [[ -f "$scn" ]] || continue
  scn_name="$(basename "$scn" .sh)"
  echo
  echo "===== $scn_name ====="

  if bash "$scn"; then
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
done

echo
echo "==============================================="
echo "PASS: $PASS_COUNT    FAIL: $FAIL_COUNT"
echo "==============================================="
[[ "$FAIL_COUNT" -eq 0 ]] || exit 1
exit 0