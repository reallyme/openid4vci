#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

case "${KANI_PACKAGE:-}:${KANI_FEATURES:-}" in
  openid4vci-issuer:native) expected_harnesses=17 ;;
  openid4vci-http:axum) expected_harnesses=5 ;;
  reallyme-openid4vci-wallet:native) expected_harnesses=4 ;;
  *) printf '%s\n' 'Unknown Kani verification profile.' >&2; exit 2 ;;
esac
readonly expected_harnesses

cargo metadata --locked --format-version 1 > /dev/null
flags=(-Z unstable-options -Z stubbing --harness-timeout 10m --output-format terse)
output=$(mktemp)
trap 'rm -f -- "$output"' EXIT
cargo kani -p "$KANI_PACKAGE" --no-default-features --features "$KANI_FEATURES" "${flags[@]}" | tee "$output"
# A successful process with zero discovered proofs must never qualify a release.
expected="Complete - ${expected_harnesses} successfully verified harnesses, 0 failures, ${expected_harnesses} total."
grep -Fxq "$expected" "$output"
