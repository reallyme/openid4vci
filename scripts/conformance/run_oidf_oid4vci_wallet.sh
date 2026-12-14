#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

suite_dir="${CONFORMANCE_SUITE_DIR:-${1:-}}"
plan_id="${OIDF_PLAN_ID:-oid4vci-1_0-wallet-haip-test-plan}"
suite_contract="${OIDF_SUITE_CONTRACT:-conformance/oidf/suite-contract.json}"
profile_matrix="${OIDF_PROFILE_MATRIX:-conformance/oidf/profile-matrix.json}"
module_inventory="${OIDF_MODULE_INVENTORY:-conformance/oidf/certification-module-inventory.json}"
suite_commit="${OIDF_SUITE_COMMIT:-}"
runner_mode="${OIDF_WALLET_RUNNER_MODE:-${OIDF_RUNNER_MODE:-execute}}"
results_dir="${CONFORMANCE_RESULTS_DIR:-target/conformance-results}"
result_assertion="${OIDF_RESULT_ASSERTION:-scripts/conformance/assert_oidf_results.sh}"
wallet_harness_endpoint="${OPENID4VCI_WALLET_HARNESS_ENDPOINT:-${OIDF_WALLET_HARNESS_ENDPOINT:-}}"
wallet_harness_health_endpoint="${OPENID4VCI_WALLET_HARNESS_HEALTH_ENDPOINT:-${OIDF_WALLET_HARNESS_HEALTH_ENDPOINT:-}}"
wallet_harness_token="${OPENID4VCI_WALLET_HARNESS_TOKEN:-${OIDF_WALLET_HARNESS_TOKEN:-}}"
wallet_harness_binary="${OPENID4VCI_WALLET_HARNESS_BINARY:-}"
wallet_source_repository="${OPENID4VCI_WALLET_SOURCE_REPOSITORY:-}"
wallet_source_repository_dir="${OPENID4VCI_WALLET_SOURCE_REPOSITORY_DIR:-}"
source_repository_dir="${OPENID4VCI_SOURCE_REPOSITORY_DIR:-.}"
config_file="${OIDF_WALLET_CONFIG_FILE:-}"
plan_expression="${OIDF_WALLET_PLAN_EXPRESSION:-${plan_id}[vci_authorization_code_flow_variant=wallet_initiated][credential_format=sd_jwt_vc]}"
python_bin="${PYTHON:-python3}"
summary_codec="scripts/conformance/oidf_certification_summary.py"
contract_codec="scripts/conformance/oidf_contract.py"
evidence_dir=""
export_dir=""
implementation_evidence_dir=""
wallet_driver_pid=""

cleanup_wallet_driver() {
  if [ -n "$wallet_driver_pid" ]; then
    kill "$wallet_driver_pid" 2>/dev/null || true
    wait "$wallet_driver_pid" 2>/dev/null || true
    wallet_driver_pid=""
  fi
}

trap cleanup_wallet_driver EXIT
trap 'exit 130' HUP INT TERM

write_result() {
  "$python_bin" "$contract_codec" write-wallet-result "$results_dir" "$plan_id" "$1"
}

fail_with_result() {
  reason="$1"
  printf '%s\n' "$reason" >&2
  if ! write_result "$reason" 2>/dev/null; then
    printf '%s\n' 'wallet runner evidence could not be written' >&2
  fi
  exit 2
}

require_lower_hex() {
  value="$1"
  expected_length="$2"
  reason="$3"
  if [ "${#value}" -ne "$expected_length" ]; then
    fail_with_result "$reason"
  fi
  case "$value" in
    *[!0-9a-f]*)
      fail_with_result "$reason"
      ;;
  esac
}

derive_health_endpoint() {
  endpoint="$1"
  case "$endpoint" in
    */oidf/wallet/credential-offer)
      printf '%s/healthz\n' "${endpoint%/oidf/wallet/credential-offer}"
      ;;
    *)
      printf '\n'
      ;;
  esac
}

require_composed_wallet_harness() {
  endpoint="$1"
  if [ -z "$endpoint" ]; then
    fail_with_result "missing_wallet_harness_health_endpoint"
  fi
  if ! command -v curl >/dev/null 2>&1; then
    fail_with_result "missing_curl"
  fi
  if ! "$python_bin" -c 'import google.protobuf' 2>/dev/null; then
    fail_with_result "missing_wallet_harness_protobuf_runtime"
  fi
  health_body="$(mktemp)" || fail_with_result "wallet_harness_health_buffer_unavailable"
  if ! health_response="$(curl -fsS --max-time 30 --max-filesize 65536 \
    -H 'Accept: application/protobuf' -w '%{http_code} %{content_type}' \
    -o "$health_body" "$endpoint")" || [ "$health_response" != '200 application/protobuf' ]; then
    rm -f -- "$health_body"
    fail_with_result "wallet_harness_incompatible_control_contract"
  fi
  if ! "$python_bin" scripts/conformance/oidf_wallet_proto.py < "$health_body"; then
    rm -f -- "$health_body"
    fail_with_result "wallet_harness_missing_composed_flow_driver"
  fi
  rm -f -- "$health_body"
}

require_safe_evidence_dir() {
  dir="$1"
  case "$dir" in
    "" | "/" | "." | "..")
      fail_with_result "unsafe_wallet_evidence_dir"
      ;;
    /*)
      ;;
    *)
      case "$dir" in
        target/conformance-results/*)
          ;;
        *)
          fail_with_result "unsafe_wallet_evidence_dir"
          ;;
      esac
      ;;
  esac
}

if [ -z "$suite_dir" ] || [ ! -d "$suite_dir" ]; then
  fail_with_result "missing_conformance_suite"
fi

if [ ! -f "$suite_contract" ]; then
  fail_with_result "missing_oidf_suite_contract"
fi

if [ ! -f "$profile_matrix" ]; then
  fail_with_result "missing_oidf_profile_matrix"
fi

if [ ! -f "$module_inventory" ]; then
  fail_with_result "missing_oidf_module_inventory"
fi

for command_name in git jq openssl; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    fail_with_result "missing_required_command"
  fi
done

reviewed_commit="$("$python_bin" "$contract_codec" suite-commit "$suite_contract" "$module_inventory")" ||
  fail_with_result "invalid_oidf_suite_contract"
suite_commit="${suite_commit:-$reviewed_commit}"
if [ "$suite_commit" != "$reviewed_commit" ]; then
  fail_with_result "conformance_suite_commit_mismatch"
fi

actual_commit="$(git -C "$suite_dir" rev-parse HEAD 2>/dev/null || true)"
if [ "$actual_commit" != "$suite_commit" ]; then
  fail_with_result "conformance_suite_commit_mismatch"
fi

if [ ! -f "conformance/oidf-wallet-plan.toml" ]; then
  fail_with_result "missing_oidf_wallet_plan"
fi

runner="${suite_dir}/scripts/run-test-plan.py"

echo "OIDF suite: ${suite_dir}"
echo "OIDF suite commit: ${suite_commit}"
echo "Plan: ${plan_id}"
echo "OpenID4VCI wallet harness: ${wallet_harness_endpoint:-not_configured}"

if [ "$runner_mode" != "execute" ]; then
  fail_with_result "wallet_runner_disabled"
fi

selected_profile="$("$python_bin" "$contract_codec" select-profile \
  "$profile_matrix" wallet "$plan_id" "$plan_expression")" ||
  fail_with_result "wallet_plan_expression_not_allowlisted"
profile_id="$(printf '%s' "$selected_profile" | jq -er '.profile.profile_id')"
expected_module_count="$(printf '%s' "$selected_profile" | jq -er '.profile.expected_module_count')"
source_repository="$(printf '%s' "$selected_profile" | jq -er '.source_repository')"

if [ -z "$wallet_source_repository" ]; then
  fail_with_result "wallet_source_repository_identity_missing"
fi

source_commit="$(git -C "$source_repository_dir" rev-parse --verify 'HEAD^{commit}' 2>/dev/null)" ||
  fail_with_result "source_commit_unavailable"
require_lower_hex "$source_commit" 40 "source_commit_invalid"
if [ -n "$(git -C "$source_repository_dir" status --porcelain --untracked-files=normal)" ]; then
  fail_with_result "source_worktree_not_clean"
fi

if [ -z "$wallet_source_repository_dir" ] || [ ! -d "$wallet_source_repository_dir" ]; then
  fail_with_result "wallet_source_repository_missing"
fi
wallet_source_commit="$(git -C "$wallet_source_repository_dir" rev-parse --verify 'HEAD^{commit}' 2>/dev/null)" ||
  fail_with_result "wallet_source_commit_unavailable"
require_lower_hex "$wallet_source_commit" 40 "wallet_source_commit_invalid"
if [ -n "$(git -C "$wallet_source_repository_dir" status --porcelain --untracked-files=normal)" ]; then
  fail_with_result "wallet_source_worktree_not_clean"
fi
if [ -z "$wallet_harness_binary" ] || [ ! -f "$wallet_harness_binary" ]; then
  fail_with_result "wallet_harness_binary_missing"
fi
wallet_harness_binary_sha256="$(openssl dgst -sha256 "$wallet_harness_binary" | awk '{print $NF}')" ||
  fail_with_result "wallet_harness_binary_digest_failed"
require_lower_hex "$wallet_harness_binary_sha256" 64 "wallet_harness_binary_digest_invalid"

evidence_dir="${OIDF_WALLET_EVIDENCE_DIR:-${results_dir}/${profile_id}}"
export_dir="${evidence_dir}/suite-export"
implementation_evidence_dir="${evidence_dir}/wallet-implementation-evidence"

case "$plan_expression" in
  *'[vci_authorization_code_flow_variant=wallet_initiated]'*)
    launch_mode="wallet_initiated"
    ;;
  *'[vci_authorization_code_flow_variant=issuer_initiated]'*)
    launch_mode="issuer_initiated"
    ;;
  *)
    fail_with_result "wallet_plan_launch_mode_missing"
    ;;
esac

if [ -z "${CONFORMANCE_SERVER:-}" ]; then
  fail_with_result "missing_conformance_server"
fi

if [ -z "$wallet_harness_endpoint" ]; then
  fail_with_result "missing_wallet_harness_endpoint"
fi

if [ -z "$wallet_harness_token" ]; then
  fail_with_result "missing_wallet_harness_token"
fi

if [ "${OIDF_CONFORMANCE_MODE:-}" = "local" ] && \
  ! "$python_bin" scripts/conformance/oidf_local_suite.py; then
  fail_with_result "invalid_local_suite_transport"
fi

if [ -z "$wallet_harness_health_endpoint" ]; then
  wallet_harness_health_endpoint="$(derive_health_endpoint "$wallet_harness_endpoint")"
fi

require_composed_wallet_harness "$wallet_harness_health_endpoint"

if [ ! -f "$runner" ]; then
  fail_with_result "missing_oidf_runner"
fi

if [ -z "$config_file" ] || [ ! -f "$config_file" ]; then
  fail_with_result "missing_oidf_wallet_config"
fi

if [ ! -f "$result_assertion" ]; then
  fail_with_result "missing_oidf_result_assertion"
fi

wallet_driver="scripts/conformance/drive_oidf_wallet_modules.py"
implementation_assertion="scripts/conformance/assert_oidf_wallet_implementation_evidence.py"
if [ ! -f "$wallet_driver" ]; then
  fail_with_result "missing_oidf_wallet_module_driver"
fi
if [ ! -f "$implementation_assertion" ]; then
  fail_with_result "missing_oidf_wallet_implementation_assertion"
fi

oidf_alias="$(jq -er '.alias | select(type == "string" and length > 0)' "$config_file")" ||
  fail_with_result "missing_oidf_wallet_alias"

if ! "$python_bin" "$summary_codec" --help >/dev/null; then
  fail_with_result "missing_oidf_certification_protobuf_support"
fi

require_safe_evidence_dir "$evidence_dir"
rm -rf "$evidence_dir"
mkdir -p "$export_dir" "$implementation_evidence_dir"
printf '%s\n' "$actual_commit" > "$evidence_dir/oidf-suite-revision.txt"
scripts/conformance/redact_oidf_config.sh \
  "$config_file" \
  "$evidence_dir/oid4vci-wallet-config.redacted.json"
"$python_bin" scripts/conformance/discover_oidf_openid4vci.py \
  "$suite_dir" \
  "$evidence_dir/oidf-discovery" \
  --contract "$suite_contract" || fail_with_result "oidf_suite_contract_mismatch"

CONFORMANCE_SERVER="$CONFORMANCE_SERVER" \
  OIDF_PLAN_ID="$plan_id" \
  OIDF_ALIAS="$oidf_alias" \
  OIDF_WALLET_PLAN_EXPRESSION="$plan_expression" \
  OPENID4VCI_WALLET_HARNESS_ENDPOINT="$wallet_harness_endpoint" \
  OPENID4VCI_WALLET_HARNESS_TOKEN="$wallet_harness_token" \
  OPENID4VCI_WALLET_IMPLEMENTATION_EVIDENCE_DIR="$implementation_evidence_dir" \
  "$python_bin" "$wallet_driver" &
wallet_driver_pid=$!

runner_status=0
if OPENID4VCI_WALLET_HARNESS_ENDPOINT="$wallet_harness_endpoint" \
  OIDF_WALLET_HARNESS_ENDPOINT="$wallet_harness_endpoint" \
  scripts/conformance/execute_oidf_test_plan.sh \
    "$runner" "$export_dir" "$plan_expression" "$config_file"; then
  runner_status=0
else
  runner_status=$?
fi

if ! kill -0 "$wallet_driver_pid" 2>/dev/null; then
  wait "$wallet_driver_pid" 2>/dev/null || true
  wallet_driver_pid=""
  fail_with_result "oidf_wallet_module_driver_exited"
fi
kill "$wallet_driver_pid" 2>/dev/null || true
if ! wait "$wallet_driver_pid"; then
  wallet_driver_pid=""
  fail_with_result "oidf_wallet_module_driver_failed"
fi
wallet_driver_pid=""

if [ "$runner_status" -eq 0 ]; then
  if ! PYTHON="$python_bin" "$result_assertion" \
    "$export_dir" \
    "$expected_module_count" \
    "$module_inventory" \
    "$plan_expression" \
    "$oidf_alias"; then
    fail_with_result "oidf_suite_export_missing"
  fi
  if ! implementation_evidence_count="$("$python_bin" "$implementation_assertion" \
    "$export_dir" "$implementation_evidence_dir" "$launch_mode" --report-count)"; then
    fail_with_result "oidf_wallet_implementation_evidence_failed"
  fi
  suite_export_count="$(find "$export_dir" -maxdepth 1 -type f -name '*.zip' | wc -l | tr -d ' ')"
  if [ "$suite_export_count" != "1" ]; then
    fail_with_result "oidf_suite_export_count_invalid"
  fi
  suite_export_file="$(find "$export_dir" -maxdepth 1 -type f -name '*.zip' -print)"
  suite_export_sha256="$(openssl dgst -sha256 "$suite_export_file" | awk '{print $NF}')" ||
    fail_with_result "oidf_suite_export_digest_failed"
  require_lower_hex "$suite_export_sha256" 64 "oidf_suite_export_digest_invalid"
  current_source_commit="$(git -C "$source_repository_dir" rev-parse --verify 'HEAD^{commit}' 2>/dev/null)" ||
    fail_with_result "source_commit_unavailable_after_execution"
  if [ "$current_source_commit" != "$source_commit" ] ||
    [ -n "$(git -C "$source_repository_dir" status --porcelain --untracked-files=normal)" ]; then
    fail_with_result "source_changed_during_execution"
  fi
  current_wallet_source_commit="$(git -C "$wallet_source_repository_dir" rev-parse --verify 'HEAD^{commit}' 2>/dev/null)" ||
    fail_with_result "wallet_source_commit_unavailable_after_execution"
  if [ "$current_wallet_source_commit" != "$wallet_source_commit" ] ||
    [ -n "$(git -C "$wallet_source_repository_dir" status --porcelain --untracked-files=normal)" ]; then
    fail_with_result "wallet_source_changed_during_execution"
  fi
  current_wallet_binary_sha256="$(openssl dgst -sha256 "$wallet_harness_binary" | awk '{print $NF}')" ||
    fail_with_result "wallet_harness_binary_digest_failed_after_execution"
  if [ "$current_wallet_binary_sha256" != "$wallet_harness_binary_sha256" ]; then
    fail_with_result "wallet_harness_binary_changed_during_execution"
  fi
  if ! "$python_bin" "$summary_codec" write-wallet \
    --directory "$evidence_dir" \
    --source-repository "$source_repository" \
    --source-commit "$source_commit" \
    --profile-id "$profile_id" \
    --plan-id "$plan_id" \
    --plan-expression "$plan_expression" \
    --oidf-alias "$oidf_alias" \
    --suite-commit "$actual_commit" \
    --suite-export-sha256 "$suite_export_sha256" \
    --redacted-config "oid4vci-wallet-config.redacted.json" \
    --binary-sha256 "$wallet_harness_binary_sha256" \
    --harness-endpoint "$wallet_harness_endpoint" \
    --harness-health-endpoint "$wallet_harness_health_endpoint" \
    --implementation-repository "$wallet_source_repository" \
    --implementation-commit "$wallet_source_commit" \
    --evidence-count "$implementation_evidence_count"; then
    fail_with_result "oidf_certification_summary_failed"
  fi
  write_result "oidf_wallet_suite_runner_completed"
else
  fail_with_result "oidf_wallet_suite_runner_failed"
fi
