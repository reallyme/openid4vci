#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

if (( $# != 1 )); then
  printf 'Usage: %s /path/to/tla2tools-1.7.4.jar\n' "$0" >&2
  exit 2
fi

readonly expected_sha256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
jar_sha256=$(shasum -a 256 < "$1")
if [[ ${jar_sha256%% *} != "$expected_sha256" ]]; then
  printf '%s\n' 'The TLA+ Tools JAR does not match the pinned SHA-256 digest.' >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
model_dir=$(mktemp -d)
trap 'rm -rf -- "$model_dir"' EXIT

# Keep model state and any generated counterexample files out of the checkout.
jar="$(cd "$(dirname -- "$1")" && pwd)/$(basename -- "$1")"
cd "$model_dir"
for model in NonceReplay DeferredIssuance DeferredClaimDurability \
    OAuthRedemption OAuthReplayRevocation OAuthCodeRetention OAuthCodePublicationDeadline; do
  cp "$repo_root/conformance/formal/$model.tla" \
    "$repo_root/conformance/formal/$model.cfg" "$model_dir/"
  java -Xmx512m -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 2 "$model"
done
