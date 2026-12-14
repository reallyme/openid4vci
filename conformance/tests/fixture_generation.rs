// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reproducible synthetic fixtures for the OpenID4VCI wire and protobuf boundaries.

#[path = "fixture_generation/jwt.rs"]
mod jwt;
#[path = "fixture_generation/protocol.rs"]
mod protocol;

use std::fs;
use std::path::Path;

use openid4vci_conformance::{
    run_vector, ConformanceFixtureVersion, ConformanceTarget, ConformanceVector,
    ConformanceVectorSet, ExpectedResult, VectorOutcome,
};
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1::{
    EudiReferenceManifest, JweVectorSet,
};
use openid4vci_proto_codec::{json_to_proto, proto_to_json, OpenId4VciProtoJson};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
enum FixtureError {
    #[error("fixture I/O failed")]
    Io,
    #[error("fixture JSON encoding failed")]
    Json,
    #[error("fixture protobuf encoding failed")]
    Proto,
    #[error("fixture protocol value is invalid")]
    Wire,
    #[error("fixture signing failed")]
    Signing,
    #[error("fixture mutation has no matching baseline")]
    Mutation,
}

type FixtureResult<T> = Result<T, FixtureError>;

struct Artifact {
    path: &'static str,
    bytes: Vec<u8>,
}

#[test]
fn fixture_artifacts_match_generated_values() -> FixtureResult<()> {
    let root = workspace_root()?;
    for artifact in artifacts()? {
        let actual = fs::read(root.join(artifact.path)).map_err(|_| FixtureError::Io)?;
        assert!(actual == artifact.bytes, "stale fixture {}", artifact.path);
    }
    Ok(())
}

#[test]
#[ignore = "writes fixture assets in the workspace"]
fn regenerate_fixtures() -> FixtureResult<()> {
    let root = workspace_root()?;
    for artifact in artifacts()? {
        fs::write(root.join(artifact.path), artifact.bytes).map_err(|_| FixtureError::Io)?;
    }
    Ok(())
}

fn artifacts() -> FixtureResult<Vec<Artifact>> {
    let mut artifacts = Vec::new();
    let tokens = jwt::tokens()?;
    let protocol_cases = protocol::append_artifacts(&mut artifacts, &tokens)?;
    let final_spec_cases = protocol_cases
        .into_iter()
        .chain(jwt::proof_vectors(&tokens)?)
        .collect::<Vec<_>>();
    for (path, vectors) in [
        ("vectors/openid4vci-final-negative.json", final_spec_cases),
        (
            "vectors/openid4vci-trust-evidence.json",
            jwt::trust_vectors()?,
        ),
    ] {
        for vector in &vectors {
            assert_eq!(
                run_vector(vector),
                Ok(VectorOutcome::Passed),
                "vector {}",
                vector.id.as_str()
            );
        }
        let suite = ConformanceVectorSet {
            contract_version: ConformanceFixtureVersion::V1.into(),
            cases: vectors.into(),
        };
        artifacts.push(protojson_artifact(path, &suite)?);
    }
    // Keep the independent ciphertext and pinned reference hashes as inputs.
    // Their surrounding catalog is serialized by the same generated schema.
    let jwe: JweVectorSet = json_to_proto(include_str!("../../vectors/openid4vci-jwe.json"))
        .map_err(|_| FixtureError::Proto)?;
    artifacts.push(protojson_artifact("vectors/openid4vci-jwe.json", &jwe)?);
    let reference: EudiReferenceManifest = json_to_proto(include_str!(
        "../eudi/eudi-jvm-v0.16.0-resource-expectations.json"
    ))
    .map_err(|_| FixtureError::Proto)?;
    artifacts.push(protojson_artifact(
        "conformance/eudi/eudi-jvm-v0.16.0-resource-expectations.json",
        &reference,
    )?);
    Ok(artifacts)
}

fn protojson_artifact(
    path: &'static str,
    message: &impl OpenId4VciProtoJson,
) -> FixtureResult<Artifact> {
    let generated = proto_to_json(message).map_err(|_| FixtureError::Proto)?;
    Ok(Artifact {
        path,
        bytes: pretty_json(&parse_json(&generated)?)?,
    })
}

fn workspace_root() -> FixtureResult<&'static Path> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or(FixtureError::Io)
}

fn pretty_json(value: &impl serde::Serialize) -> FixtureResult<Vec<u8>> {
    let mut encoded = serde_json::to_vec_pretty(value).map_err(|_| FixtureError::Json)?;
    encoded.push(b'\n');
    Ok(encoded)
}

fn parse_json(input: &str) -> FixtureResult<Value> {
    serde_json::from_str(input).map_err(|_| FixtureError::Json)
}

fn compact_json(value: &Value) -> FixtureResult<String> {
    serde_json::to_string(value).map_err(|_| FixtureError::Json)
}

fn vector(
    id: &str,
    spec_section: &str,
    target: ConformanceTarget,
    input_json: String,
    expected: ExpectedResult,
) -> ConformanceVector {
    ConformanceVector {
        id: id.into(),
        spec_section: spec_section.into(),
        target: target.into(),
        input: input_json.into(),
        expected: expected.into(),
    }
}
