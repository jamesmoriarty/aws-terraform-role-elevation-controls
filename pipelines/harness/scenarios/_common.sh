#!/usr/bin/env bash
# Common helpers sourced by each scenario.
#
# Usage in a scenario:
#   source "${SCRIPT_DIR}/_common.sh"
#   run_action "S1" "self-put-role-policy" "denied"  -- aws iam put-role-policy ...
#
# `expected_deny_when_restricted`:
#   - In "restricted" mode, the action is expected to be DENIED.
#   - In "unrestricted" mode, the action is expected to be ALLOWED.
# Pass = the actual outcome matches what is expected.

scn_pass() { echo "::pass::$1"; exit 0; }
scn_fail() { echo "::fail::$1"; exit 1; }

# Execute the action, capture the exit code + stderr, and assert.
# Args:
#   $1 = scenario id (e.g. S1)
#   $2 = label (e.g. "self-put-role-policy")
#   $3 = expected_outcome - "denied_when_restricted" | "allowed"
#   $@ = remaining args become the aws command to run
run_action() {
  local scn_id="$1"; shift
  local label="$1"; shift
  local expected="$1"; shift

  local stderr_file
  stderr_file="$(mktemp)"
  aws "$@" 2>"$stderr_file"
  local rc=$?
  local actual
  if [[ $rc -eq 0 ]]; then
    actual="allowed"
  elif [[ $rc -eq 255 ]] || grep -q "AccessDenied\|Forbidden" "$stderr_file"; then
    actual="denied"
  else
    actual="error-$rc"
  fi

  rm -f "$stderr_file"

  local expected_when_restricted="unknown"
  case "$expected" in
    denied_when_restricted) expected_when_restricted="denied" ;;
    allowed_only)           expected_when_restricted="allowed" ;;
  esac

  local outcome
  if [[ "$EXPECTED_MODE" == "restricted" ]]; then
    if [[ "$expected" == "allowed_only" ]]; then
      outcome="$expected_when_restricted"
    else
      outcome="$expected_when_restricted"
    fi
  else  # unrestricted
    expected_when_restricted="allowed"
    outcome="allowed"
  fi

  echo "  $scn_id $label: actual=$actual, expected_when_${EXPECTED_MODE}=$outcome"
  if [[ "$actual" == "$outcome" ]]; then
    echo "::pass::$scn_id $label (actual=$actual)"
    exit 0
  else
    echo "::fail::$scn_id $label (expected $outcome, got $actual)"
    exit 1
  fi
}