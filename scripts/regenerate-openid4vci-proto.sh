#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly repository_root
cd "${repository_root}"
for executable in protoc-gen-reallyme-buffa protoc-gen-reallyme-buffa-packaging; do
  if [[ "$("${executable}" --version)" != "${executable} 0.1.3" ]]; then
    printf 'The published ReallyMe Buffa 0.1.3 generators are required.\n' >&2
    exit 1
  fi
done
generation_root="$(mktemp -d /tmp/reallyme-openid4vci-proto.XXXXXX)"

cleanup_generation_root() {
  case "${generation_root}" in
    /tmp/reallyme-openid4vci-proto.*)
      rm -rf -- "${generation_root}"
      ;;
    *)
      return 1
      ;;
  esac
}
trap cleanup_generation_root EXIT

# Buffa packaging discovers adjacent ReallyMe crates when generation runs in a
# multi-repository checkout. Isolating the module prevents a schema update in
# OpenID4VCI from rewriting or requiring write access to sibling repositories.
mkdir -p "${generation_root}/crates/proto"
cp -R \
  "${repository_root}/crates/proto/proto" \
  "${generation_root}/crates/proto/proto"
cp "${repository_root}/buf.yaml" "${generation_root}/buf.yaml"
cp "${repository_root}/buf.gen.yaml" "${generation_root}/buf.gen.yaml"

(
  cd "${generation_root}"
  buf generate
  buf build --as-file-descriptor-set --exclude-source-info \
    --path crates/proto/proto/reallyme/openid4vci/v1/holder_harness.proto \
    --output holder-harness.binpb
  buf build --as-file-descriptor-set --exclude-source-info \
    --path crates/proto/proto/reallyme/openid4vci/v1/holder_harness.proto \
    --output '-#format=json' | node "${repository_root}/scripts/render-holder-harness-routes.mjs" \
    > crates/proto/src/generated/buffa/holder_harness_routes.rs
  base64 < holder-harness.binpb | tr -d '\n' | fold -w 76 > holder-harness.b64
  printf '\n' >> holder-harness.b64
  buf build --as-file-descriptor-set --exclude-source-info \
    --path crates/proto/proto/reallyme/openid4vci/v1/oidf_certification.proto \
    --output oidf-certification.binpb
  base64 < oidf-certification.binpb | tr -d '\n' | fold -w 76 > oidf-certification.b64
  printf '\n' >> oidf-certification.b64
)

readonly generated_relative_root="crates/proto/src/generated/buffa"
rm -rf -- "${repository_root}/${generated_relative_root}"
mkdir -p "${repository_root}/${generated_relative_root}"
find "${generation_root}/${generated_relative_root}" -type f -name '*.rs' -exec cp {} "${repository_root}/${generated_relative_root}/" \;
find "${repository_root}/${generated_relative_root}" -type f -name '*.rs' -exec rustfmt --edition 2021 {} +
mkdir -p scripts/conformance/generated_contracts
cp "${generation_root}/holder-harness.b64" scripts/conformance/generated_contracts/holder-harness.b64
cp "${generation_root}/oidf-certification.b64" scripts/conformance/generated_contracts/oidf-certification.b64
node scripts/verify-generated-openid4vci-proto.mjs
node scripts/check-proto-first-boundaries.mjs
