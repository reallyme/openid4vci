#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const failures = [];

const read = (path) => readFileSync(resolve(root, path), "utf8");

const requireText = (path, needle) => {
  if (!read(path).includes(needle)) {
    failures.push(`${path}: missing required marker ${JSON.stringify(needle)}`);
  }
};

const rejectText = (path, needle) => {
  if (read(path).includes(needle)) {
    failures.push(`${path}: contains forbidden boundary text ${JSON.stringify(needle)}`);
  }
};

const extractProtoBlock = (path, declarationKind, name) => {
  const source = read(path);
  const marker = `${declarationKind} ${name}`;
  const declarationIndex = source.indexOf(marker);
  if (declarationIndex === -1) {
    failures.push(`${path}: missing ${marker}`);
    return undefined;
  }

  const openingBrace = source.indexOf("{", declarationIndex + marker.length);
  if (openingBrace === -1) {
    failures.push(`${path}: ${marker} has no opening brace`);
    return undefined;
  }

  let depth = 1;
  for (let index = openingBrace + 1; index < source.length; index += 1) {
    if (source[index] === "{") {
      depth += 1;
    } else if (source[index] === "}") {
      depth -= 1;
      if (depth === 0) {
        return source.slice(openingBrace + 1, index);
      }
    }
  }

  failures.push(`${path}: ${marker} has no closing brace`);
  return undefined;
};

const requireSequentialWireNumbers = (
  path,
  declarationKind,
  name,
  firstNumber,
) => {
  const block = extractProtoBlock(path, declarationKind, name);
  if (block === undefined) {
    return;
  }

  const assignmentPattern =
    declarationKind === "enum"
      ? /^\s*[A-Z][A-Z0-9_]*\s*=\s*(\d+)\s*;/gmu
      : /^\s*(?:(?:repeated|optional)\s+)?[A-Za-z][A-Za-z0-9_.]*\s+[a-z][a-z0-9_]*\s*=\s*(\d+)(?:\s*\[[^\]]+\])?\s*;/gmu;
  const numbers = [...block.matchAll(assignmentPattern)].map((match) =>
    Number.parseInt(match[1], 10),
  );
  for (const [offset, actual] of numbers.entries()) {
    const expected = firstNumber + offset;
    if (actual !== expected) {
      failures.push(
        `${path}: ${declarationKind} ${name} wire number ${actual} is out of sequence; expected ${expected}`,
      );
    }
  }
};

const collectRustFiles = (directory) => {
  const files = [];
  for (const entry of readdirSync(resolve(root, directory))) {
    const relative = `${directory}/${entry}`;
    const metadata = statSync(resolve(root, relative));
    if (metadata.isDirectory()) {
      files.push(...collectRustFiles(relative));
    } else if (entry.endsWith(".rs")) {
      files.push(relative);
    }
  }
  return files;
};

const messageSchema =
  "crates/proto/proto/reallyme/openid4vci/v1/openid4vci.proto";
const serviceSchema =
  "crates/proto/proto/reallyme/openid4vci/v1/openid4vci_service.proto";
const holderHarnessSchema =
  "crates/proto/proto/reallyme/openid4vci/v1/holder_harness.proto";
const certificationSchema =
  "crates/proto/proto/reallyme/openid4vci/v1/oidf_certification.proto";
const conformanceFixturesSchema =
  "crates/proto/proto/reallyme/openid4vci/v1/conformance_fixtures.proto";
const messageSchemas = [
  messageSchema,
  holderHarnessSchema,
  certificationSchema,
  conformanceFixturesSchema,
];
const holderHarnessArtifacts = [
  holderHarnessSchema,
  "crates/proto/src/generated/buffa/holder_harness_routes.rs",
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.holder_harness.__oneof.rs",
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.holder_harness.__view.rs",
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.holder_harness.__view_oneof.rs",
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.holder_harness.rs",
  "scripts/conformance/generated_contracts/holder-harness.b64",
];
const trackedHarnessArtifacts = spawnSync(
  "git", ["ls-files", "--error-unmatch", "--", ...holderHarnessArtifacts],
  { cwd: root, encoding: "utf8" },
);
if (trackedHarnessArtifacts.status !== 0) {
  failures.push("holder harness schema and generated artifacts must be tracked");
}
const certificationArtifacts = [
  certificationSchema,
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.oidf_certification.rs",
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.oidf_certification.__oneof.rs",
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.oidf_certification.__view.rs",
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.oidf_certification.__view_oneof.rs",
  "scripts/conformance/generated_contracts/oidf-certification.b64",
];
const trackedCertificationArtifacts = spawnSync(
  "git", ["ls-files", "--error-unmatch", "--", ...certificationArtifacts],
  { cwd: root, encoding: "utf8" },
);
if (trackedCertificationArtifacts.status !== 0) {
  failures.push("OIDF certification summary schema and generated artifacts must be tracked");
}
requireText(certificationSchema, "message OidfCertificationSummary");
requireText(certificationSchema, "message OidfReviewedSuiteContract");
requireText(certificationSchema, "message OidfCertificationProfileMatrix");
requireText(certificationSchema, "message OidfCertificationModuleInventory");
requireText(certificationSchema, "message OidfSuiteDiscovery");
requireText(certificationSchema, "message OidfWalletRunnerResult");
for (const role of ["issuer", "wallet"]) {
  const runner = `scripts/conformance/run_oidf_oid4vci_${role}.sh`;
  requireText(runner, `"$summary_codec" write-${role}`);
  requireText(runner, '"$contract_codec" select-profile');
  requireText(runner, '"$contract_codec" suite-commit');
  rejectText(runner, ".profiles[]");
  rejectText(runner, "summary.json");
}
requireText("scripts/conformance/run_oidf_oid4vci_wallet.sh", '"$contract_codec" write-wallet-result');
requireText("scripts/conformance/oidf_contract.py", "json_format.ParseDict(");
requireText("scripts/conformance/oidf_contract.py", "message.SerializeToString(deterministic=True)");
requireText("scripts/conformance/discover_oidf_openid4vci.py", "write_binary_record(");
rejectText("scripts/conformance/discover_oidf_openid4vci.py", "import json");
requireText("scripts/conformance/assert_oidf_results.py", "read_inventory_contract(inventory_path)");
requireText(holderHarnessSchema, "service OpenId4VciHolderHarnessService");
requireText(holderHarnessSchema, "message HolderHarnessEvidenceRecord");
requireText("crates/http/src/axum_holder_harness.rs", "openid4vci_proto::holder_harness_routes");
requireText("scripts/conformance/oidf_wallet_evidence.py", "record.SerializeToString(");
requireText("scripts/conformance/assert_oidf_wallet_implementation_evidence.py", "decode_evidence(body)");
for (const file of [
  "crates/http/src/parse_holder_offer.rs",
  "crates/http/src/respond_holder_harness.rs",
  "crates/http/src/holder_harness_flow_summary.rs",
]) {
  rejectText(file, "serde_json");
}
rejectText("scripts/conformance/oidf_wallet_evidence.py", "import json");

rejectText("Cargo.toml", "connectrpc");
rejectText("crates/proto/Cargo.toml", "connectrpc");
requireText("Cargo.toml", '"crates/proto-codec"');
requireText("crates/proto-codec/Cargo.toml", 'name = "openid4vci-proto-codec"');
requireText("crates/proto-codec/Cargo.toml", "publish = true");
requireText("crates/types/Cargo.toml", 'name = "reallyme-openid4vci-types"');
requireText("crates/types/Cargo.toml", "publish = true");
requireText("crates/proto/Cargo.toml", 'name = "reallyme-openid4vci-proto"');
requireText("crates/proto/Cargo.toml", "publish = true");
requireText(
  ".github/workflows/crates-package-preflight.yml",
  "node scripts/publish-crates-in-order.mjs inspect",
);
requireText("scripts/publish-crates-in-order.mjs", '"--locked"');
requireText(
  "scripts/publish-crates-in-order.mjs",
  '"reallyme-openid4vci-proto"',
);
requireText(
  "scripts/publish-crates-in-order.mjs",
  '"reallyme-openid4vci-types"',
);
rejectText("buf.gen.yaml", "protoc-gen-connect");
rejectText("buf.gen.yaml", "bufbuild/es");
requireText("scripts/verify-generated-openid4vci-proto.mjs", "assertGeneratedProtoHardeningPolicy");
requireText("scripts/verify-generated-openid4vci-proto.mjs", "OPENID4VCI_SCALAR_FIELD_CLASSIFICATIONS");
rejectText(messageSchema, "service OpenId4VciIssuerService");
requireText(serviceSchema, 'import "reallyme/openid4vci/v1/openid4vci.proto";');
requireText(serviceSchema, "service OpenId4VciIssuerService");
requireText(messageSchema, "rejects duplicate object keys");
requireText(messageSchema, "262144 bytes per value");
requireText(messageSchema, "nesting deeper than 64 containers");
requireText(messageSchema, "message ProblemDetails");
requireText(messageSchema, "message OpenId4VciOperationRequest");
requireText(messageSchema, "message OpenId4VciOperationResult");
requireText(messageSchema, "message OpenId4VciOperationResponse");
rejectText(messageSchema, "CodecProtoResultEnvelope");
rejectText("crates/proto-codec/src/operation.rs", "process_proto(");

for (const path of messageSchemas) {
  const schemaSource = read(path);
  for (const match of schemaSource.matchAll(/^enum\s+([A-Za-z][A-Za-z0-9_]*)\s*\{/gmu)) {
    requireSequentialWireNumbers(path, "enum", match[1], 0);
  }
  for (const match of schemaSource.matchAll(/^message\s+([A-Za-z][A-Za-z0-9_]*)\s*\{/gmu)) {
    requireSequentialWireNumbers(path, "message", match[1], 1);
  }
}

if (existsSync(resolve(root, "crates/proto/src/generated/connect"))) {
  failures.push("message-only proto crate contains generated Connect Rust");
}
if (existsSync(resolve(root, "protos/reallyme/openid4vci/v1/openid4vci.proto"))) {
  failures.push("legacy top-level OpenID4VCI schema must not return");
}
for (const platformPath of [
  "crates/ffi",
  "crates/jni",
  "crates/wasm",
  "packages/android",
  "packages/kotlin",
  "packages/kotlin-android",
  "packages/swift",
  "packages/ts",
  "packages/typescript",
  "packages/wasm",
]) {
  if (existsSync(resolve(root, platformPath))) {
    failures.push(
      `${platformPath}: platform bindings and packaging must remain owned by the ReallyMe Identity SDK`,
    );
  }
}
for (const platformWorkflow of [
  ".github/workflows/android-package-preflight.yml",
  ".github/workflows/jvm-package-preflight.yml",
  ".github/workflows/npm-package-preflight.yml",
  ".github/workflows/swift-package-preflight.yml",
  ".github/workflows/xcframework-package-preflight.yml",
]) {
  if (existsSync(resolve(root, platformWorkflow))) {
    failures.push(
      `${platformWorkflow}: platform package workflows must remain owned by the ReallyMe Identity SDK`,
    );
  }
}

for (const dependency of [
  "openid4vci-attestation",
  "reallyme-openid4vci-wallet",
  "openid4vci-issuer",
  "openid4vci-profiles",
  "openid4vci-types",
  "reallyme-ssi-proto",
]) {
  rejectText("crates/proto/Cargo.toml", dependency);
}
for (const moduleName of [
  "convert",
  "decode",
  "encode",
  "error",
  "limits",
  "map_error_reason",
]) {
  rejectText("crates/proto/src/lib.rs", `mod ${moduleName}`);
}

for (const domainManifest of [
  "crates/attestation/Cargo.toml",
  "crates/wallet/Cargo.toml",
  "crates/profiles/Cargo.toml",
  "crates/types/Cargo.toml",
]) {
  rejectText(domainManifest, "openid4vci-proto");
  rejectText(domainManifest, "openid4vci-proto-codec");
  rejectText(domainManifest, "openid4vci-http");
  rejectText(domainManifest, "axum");
}
// The issuer's custom reallyme_zk_v1 credential encoder produces a schema-owned
// Buffa payload. This narrow transport encoder may depend on generated types.
requireText("crates/issuer/Cargo.toml", "openid4vci-proto = { workspace = true");
rejectText("crates/proto-codec/Cargo.toml", "openid4vci-http");
rejectText("crates/proto-codec/Cargo.toml", "axum");
requireText("crates/http/Cargo.toml", 'name = "openid4vci-http"');
requireText("crates/http/Cargo.toml", "publish = true");
requireText("crates/http/Cargo.toml", "openid4vci-proto-codec");
rejectText("crates/http/Cargo.toml", "openid4vci-runtime");
rejectText("crates/openid4vci/Cargo.toml", "openid4vci-runtime");
rejectText("crates/openid4vci/src/lib.rs", "openid4vci_runtime");
rejectText("crates/http/src/lib.rs", "mod issuer_service");

requireText(
  "crates/proto-codec/src/decode.rs",
  ".with_recursion_limit(OPENID4VCI_PROTO_RECURSION_LIMIT)",
);
requireText(
  "crates/proto-codec/src/decode.rs",
  "remaining_depth: OPENID4VCI_PROTO_JSON_RECURSION_LIMIT",
);
requireText(
  "crates/proto-codec/src/decode.rs",
  "ProtoJsonStructureError::DuplicateMember",
);
requireText(
  "crates/proto-codec/src/json.rs",
  "JsonPolicyViolation::DuplicateKey",
);
requireText(
  "crates/proto-codec/src/convert/convert_values.rs",
  "pub fn problem_details_from_proto",
);
requireText(
  "crates/proto-codec/tests/protojson_fixture_tests.rs",
  "fn problem_details_fixture_has_binary_json_and_domain_parity",
);

const protoJsonFixtures = [
  "credential-offer.json",
  "issuer-metadata.json",
  "credential-request.json",
  "credential-response.json",
  "deferred-credential-request.json",
  "notification-request.json",
  "problem-details.json",
];
for (const fixture of protoJsonFixtures) {
  const path = `crates/proto/tests/fixtures/protojson/${fixture}`;
  if (!existsSync(resolve(root, path))) {
    failures.push(`${path}: missing golden ProtoJSON fixture`);
  }
}
for (const fixture of [
  "credential-offer.pb.hex",
  "issuer-metadata.pb.hex",
  "credential-request.pb.hex",
  "credential-response.pb.hex",
  "deferred-credential-request.pb.hex",
  "notification-request.pb.hex",
  "problem-details.pb.hex",
]) {
  const path = `crates/proto/tests/fixtures/protobuf/${fixture}`;
  if (!existsSync(resolve(root, path))) {
    failures.push(`${path}: missing exact protobuf wire fixture`);
  }
}
requireText(
  "crates/proto/tests/fixtures/protojson/manifest.json",
  '"schema_package": "reallyme.openid4vci.v1"',
);
requireText(
  "crates/proto-codec/src/json.rs",
  "OPENID4VCI_EMBEDDED_JSON_RECURSION_LIMIT",
);
requireText(
  "crates/proto-codec/src/json.rs",
  "MAX_OPENID4VCI_EMBEDDED_JSON_BYTES",
);
requireText(
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.openid4vci.rs",
  "::buffa::sensitive::JsonErrorReason::UnknownField",
);
requireText(
  "crates/proto-codec/tests/protojson_fixture_tests.rs",
  "fn every_public_generated_message_has_binary_and_protojson_parity",
);
requireText(
  "crates/proto-codec/tests/protojson_fixture_tests.rs",
  "fn protobuf_wire_fixtures_match_protojson_contracts",
);
for (const fuzzSeed of [
  "fuzz/corpus/credential_offer_json/valid.json",
  "fuzz/corpus/issuer_metadata_json/valid.json",
  "fuzz/corpus/issuer_metadata_json/duplicate-configuration-entry.json",
  "fuzz/corpus/credential_request_json/valid.json",
  "fuzz/corpus/credential_response_json/valid.json",
  "fuzz/corpus/deferred_credential_request_json/valid.json",
  "fuzz/corpus/notification_request_json/valid.json",
  "fuzz/corpus/problem_details_json/valid.json",
  "fuzz/corpus/operation_wire/credential-offer-request.json",
  "fuzz/corpus/protojson_messages/operation-request.json",
  "fuzz/corpus/protojson_messages/duplicate-operation-member.json",
]) {
  if (!existsSync(resolve(root, fuzzSeed))) {
    failures.push(`${fuzzSeed}: required generated contract fuzz seed is missing`);
  }
}
requireText(
  "fuzz/fuzz_targets/protojson_messages.rs",
  "pb::OpenId4VciOperationResponse",
);
requireText("fuzz/fuzz_targets/protojson_messages.rs", "json_to_proto");
requireText("fuzz/fuzz_targets/protojson_messages.rs", "proto_to_json");
requireText(
  "crates/proto-codec/tests/roundtrip_tests.rs",
  "fn malformed_protojson_inputs_fail_with_typed_errors",
);
requireText(
  "crates/http/tests/axum_issuer_transport_tests.rs",
  "fn internal_connect_service_is_not_exposed_by_public_router",
);
requireText(
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.openid4vci.rs",
  "impl ::core::ops::Drop for Proofs",
);
requireText(
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.openid4vci.rs",
  '.field("di_vp_json", &::core::format_args!("[REDACTED]"))',
);
requireText(
  "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.openid4vci.__oneof.rs",
  "impl ::core::ops::Drop for Credential",
);
requireText(
  "crates/proto/Cargo.toml",
  '"dep:zeroize"',
);
requireText(
  "crates/proto-codec/src/decode.rs",
  ".with_unknown_field_limit(OPENID4VCI_PROTO_UNKNOWN_FIELD_LIMIT)",
);
requireText(
  "crates/proto-codec/src/decode.rs",
  "decode_proto_with_limit(bytes, MAX_OPENID4VCI_PROTO_MESSAGE_BYTES)",
);
requireText(
  "crates/proto-codec/src/decode.rs",
  ".with_max_message_size(maximum_bytes)",
);
requireText(
  "crates/proto-codec/src/proto_json.rs",
  "pub trait OpenId4VciProtoJson",
);
requireText(
  "crates/proto-codec/src/proto_json.rs",
  "pb::OpenId4VciOperationResponse",
);
const schemaMessages = messageSchemas.flatMap((path) =>
  [...read(path).matchAll(/^message\s+([A-Za-z][A-Za-z0-9_]*)\s*\{/gmu)]
    .map((match) => match[1]),
);
const protoJsonAllowlist = [
  ...read("crates/proto-codec/src/proto_json.rs").matchAll(/\bpb::([A-Za-z][A-Za-z0-9_]*)\b/gu),
].map((match) => match[1]);
const uniqueProtoJsonAllowlist = new Set(protoJsonAllowlist);
// Certification inputs and evidence are owned by the runner. The protocol
// SDK does not need to expose them through its generic ProtoJSON codec.
const certificationRunnerMessages = new Set([
  "OidfReviewedPlan",
  "OidfReviewedSuiteContract",
  "OidfCertificationProfile",
  "OidfCertificationProfileMatrix",
  "OidfCertificationProfileSelection",
  "OidfPlanVariantDefaults",
  "OidfPlanModuleInventory",
  "OidfCertificationModuleInventory",
  "OidfDiscoveredPlan",
  "OidfDiscoveredModule",
  "OidfSuiteDiscovery",
  "OidfExcludedModule",
  "OidfSuiteExclusions",
  "OidfWalletRunnerResult",
]);
const classifiedMessages = new Set([...uniqueProtoJsonAllowlist, ...certificationRunnerMessages]);
for (const message of schemaMessages) {
  if (!classifiedMessages.has(message)) {
    failures.push(
      `crates/proto-codec/src/proto_json.rs: generated message ${message} is not classified for ProtoJSON`,
    );
  }
}
for (const message of classifiedMessages) {
  if (!schemaMessages.includes(message)) {
    failures.push(
      `crates/proto-codec/src/proto_json.rs: stale ProtoJSON message ${message}`,
    );
  }
}
if (
  uniqueProtoJsonAllowlist.size + certificationRunnerMessages.size !== classifiedMessages.size ||
  classifiedMessages.size !== schemaMessages.length
) {
  failures.push(
    "crates/proto-codec/src/proto_json.rs: ProtoJSON allowlist is not a closed-world schema classification",
  );
}
requireText("crates/proto-codec/src/encode.rs", "ProtoCodecResult<Zeroizing<Vec<u8>>>");
requireText("crates/proto-codec/src/encode.rs", "ProtoCodecResult<Zeroizing<String>>");
requireText("crates/proto-codec/src/encode.rs", "M: OpenId4VciProtoJson");
requireText("crates/proto-codec/src/decode.rs", "M: OpenId4VciProtoJson");
requireText("crates/proto-codec/src/encode.rs", "serde_json::to_writer");
requireText("crates/proto-codec/src/encode.rs", "invalid_bytes.zeroize()");
requireText(
  "crates/proto-codec/tests/roundtrip_tests.rs",
  "fn public_generated_encoders_return_zeroizing_owners",
);

const reviewedJsonChokePoints = new Set([
  "crates/proto-codec/src/convert.rs",
  "crates/proto-codec/src/decode.rs",
  "crates/proto-codec/src/encode.rs",
  "crates/proto-codec/src/json.rs",
]);

for (const path of collectRustFiles("crates/proto/src")) {
  if (path.includes("/generated/")) {
    continue;
  }
  rejectText(path, "decode_from_slice(");
  rejectText(path, "serde_json::from_");
  rejectText(path, "serde_json::to_");
}

for (const path of collectRustFiles("crates/proto-codec/src")) {
  if (path !== "crates/proto-codec/src/decode.rs") {
    rejectText(path, "decode_from_slice(");
  }
  if (!reviewedJsonChokePoints.has(path)) {
    rejectText(path, "serde_json::from_");
    rejectText(path, "serde_json::to_");
  }
}

const nativeOwnership = spawnSync(
  process.execPath,
  [resolve(root, "scripts/verify-generated-openid4vci-proto.mjs")],
  { cwd: root, stdio: "inherit" },
);
if (nativeOwnership.error !== undefined || nativeOwnership.status !== 0) {
  failures.push("native generated ownership validation failed");
}

if (failures.length !== 0) {
  console.error("proto-first boundary checks failed:");
  for (const failure of failures) {
    console.error(`- ${failure}`);
  }
  process.exit(1);
}

console.log("proto-first boundary checks passed");
