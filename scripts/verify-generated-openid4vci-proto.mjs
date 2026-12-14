#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  CONFORMANCE_FIXTURES_SCALAR_FIELD_CLASSIFICATIONS,
  HOLDER_HARNESS_SCALAR_FIELD_CLASSIFICATIONS,
  OIDF_CERTIFICATION_SCALAR_FIELD_CLASSIFICATIONS,
  OPENID4VCI_SCALAR_FIELD_CLASSIFICATIONS,
} from "./proto-hardening/openid4vci-scalar-policy.mjs";

// Generation and CI enforce the same native ownership contract. Loading the
// pinned runner's core keeps this check aligned with release qualification.
const coreUrl = process.env.RELEASE_READINESS_CORE_URL ??
  new URL("../.release-readiness/core.mjs", import.meta.url).href;
const { createReleaseReadinessContext, RELEASE_READINESS_VERSION } = await import(coreUrl);
if (RELEASE_READINESS_VERSION !== "0.9.18") {
  console.error("native protobuf verification requires release readiness 0.9.18");
  process.exit(1);
}
process.env.RELEASE_READINESS_CORE_URL ??= coreUrl;
process.env.RELEASE_READINESS_ENFORCED_VERSION ??= RELEASE_READINESS_VERSION;
const context = createReleaseReadinessContext({
  scriptUrl: import.meta.url,
  requireTrackedFiles: true,
});

context.assertGeneratedProtoHardeningPolicy({
  protoSchema: "crates/proto/proto/reallyme/openid4vci/v1/openid4vci.proto",
  generatedRust: "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.openid4vci.rs",
  scalarFieldClassifications: OPENID4VCI_SCALAR_FIELD_CLASSIFICATIONS,
  buffaVersion: "0.1.3",
});

context.assertGeneratedProtoHardeningPolicy({
  protoSchema: "crates/proto/proto/reallyme/openid4vci/v1/holder_harness.proto",
  generatedRust: "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.holder_harness.rs",
  scalarFieldClassifications: HOLDER_HARNESS_SCALAR_FIELD_CLASSIFICATIONS,
  buffaVersion: "0.1.3",
});

context.assertGeneratedProtoHardeningPolicy({
  protoSchema: "crates/proto/proto/reallyme/openid4vci/v1/oidf_certification.proto",
  generatedRust: "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.oidf_certification.rs",
  scalarFieldClassifications: OIDF_CERTIFICATION_SCALAR_FIELD_CLASSIFICATIONS,
  buffaVersion: "0.1.3",
});

context.assertGeneratedProtoHardeningPolicy({
  protoSchema: "crates/proto/proto/reallyme/openid4vci/v1/conformance_fixtures.proto",
  generatedRust: "crates/proto/src/generated/buffa/reallyme.openid4vci.v1.conformance_fixtures.rs",
  scalarFieldClassifications: CONFORMANCE_FIXTURES_SCALAR_FIELD_CLASSIFICATIONS,
  buffaVersion: "0.1.3",
});

console.log("native OpenID4VCI protobuf ownership checks passed");
