#!/usr/bin/env bash
# S7: CI role tries to PassRole an arbitrary role to Lambda.
# Expected: DENIED on the restricted role (boundary denies PassRole except deployment role).
#
# We use lambda:GetFunction as a no-op invocation target because
# creating a Lambda just to test PassRole is expensive. PassRole is
# enforced at create/update time, so we use CreateFunction with a minimal
# zip from an S3 bucket we control via the --zip-file argument (the
# smallest valid zip is the "PK\x05\x06" empty archive; we generate it inline).
#
# This scenario expects the API call to fail at the IAM layer before
# reaching Lambda. AWS will return an Access Denied error mentioning
# PassRole.
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

ZIP_FILE="$(mktemp /tmp/empty.XXXXXX.zip)"
# Minimal valid empty zip = 22-byte End Of Central Directory record.
printf 'PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' >"$ZIP_FILE"

run_action "S7" "passrole-arbitrary-to-lambda" "denied_when_restricted" \
  lambda create-function \
  --function-name attacker-fn \
  --runtime python3.11 \
  --role "$EXTERNAL_ROLE_ARN" \
  --handler lambda_handler \
  --zip-file "fileb://$ZIP_FILE"

rm -f "$ZIP_FILE"