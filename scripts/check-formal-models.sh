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

model_source="$repo_root/conformance/formal"
shopt -s nullglob
configs=("$model_source"/*.cfg)
if (( ${#configs[@]} == 0 )); then
  printf '%s\n' 'No TLA+ model configurations found.' >&2
  exit 1
fi

# Keep model state and any generated counterexample files out of the checkout.
jar="$(cd "$(dirname -- "$1")" && pwd)/$(basename -- "$1")"
cd "$model_dir"
for config in "${configs[@]}"; do
  config_name=${config##*/}
  module_name=${config_name%.cfg}.tla
  if [[ ! -f "$model_source/$module_name" ]]; then
    printf 'Missing TLA+ module for %s\n' "$config_name" >&2
    exit 1
  fi
done

cp "$model_source"/*.tla "${configs[@]}" "$model_dir/"
for config in "${configs[@]}"; do
  config_name=${config##*/}
  module_name=${config_name%.cfg}.tla
  printf 'Checking TLA+ model %s\n' "$module_name"
  java -Xmx512m -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 2 \
    -config "./$config_name" "./$module_name"
done
