// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Produces redacted parser-comparison evidence from pinned EUDI resources.

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use openid4vci_profiles::parse_credential_reuse_policy;
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1::{
    ConformanceFixtureVersion, EudiReferenceComparison, EudiReferenceComparisonSet,
    EudiReferenceExpectation as Expectation, EudiReferenceManifest,
    EudiReferenceOutcome as ParserOutcome, EudiReferenceParserTarget as ParserTarget,
    EudiReferenceResult, EudiReferenceSemanticProfile as SemanticProfile, EudiReferenceSummary,
    EudiReferenceTotals,
};
use openid4vci_proto_codec::{json_to_proto, proto_to_json, OpenId4VciProtoJson};
use openid4vci_types::{
    CredentialErrorResponse, CredentialOffer, CredentialResponse, IssuerMetadata, NonceResponse,
    ProblemDetails,
};
use reallyme_codec::hex::lower_hex_to_bytes;
use reallyme_crypto::sha2::digest as digest_sha2_256;

const EXIT_INVALID_ARGS: u8 = 2;
const EXIT_IO: u8 = 3;
const EXIT_JSON: u8 = 4;
const EXIT_PATH: u8 = 5;
const EXIT_INTEGRITY: u8 = 6;
const EXPECTATIONS_JSON: &str =
    include_str!("../../../conformance/eudi/eudi-jvm-v0.16.0-resource-expectations.json");

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => ExitCode::from(reason.exit_code()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolFailure {
    InvalidArgs,
    Io,
    Json,
    Path,
    Integrity,
}

impl ToolFailure {
    const fn exit_code(self) -> u8 {
        match self {
            Self::InvalidArgs => EXIT_INVALID_ARGS,
            Self::Io => EXIT_IO,
            Self::Json => EXIT_JSON,
            Self::Path => EXIT_PATH,
            Self::Integrity => EXIT_INTEGRITY,
        }
    }
}

struct Config {
    source_id: String,
    source_release: String,
    source_commit: String,
    resource_root: PathBuf,
    evidence_dir: PathBuf,
}

fn run() -> Result<(), ToolFailure> {
    let config = read_config()?;
    let expected = read_expectations(&config)?;
    fs::create_dir_all(&config.evidence_dir).map_err(|_| ToolFailure::Io)?;

    let mut files = Vec::new();
    collect_json_files(&config.resource_root, &mut files)?;
    let mut actual_files = files
        .into_iter()
        .map(|file| {
            let relative = relative_path_string(&config.resource_root, &file)?;
            Ok((relative, file))
        })
        .collect::<Result<BTreeMap<_, _>, ToolFailure>>()?;
    if actual_files.len() != expected.resources.len() {
        return Err(ToolFailure::Integrity);
    }

    let mut totals = EudiReferenceTotals::default();
    let mut comparisons = Vec::with_capacity(expected.resources.len());
    for fixture in &expected.resources {
        totals.resources_seen = increment(totals.resources_seen)?;
        validate_relative_path(fixture.relative_path.as_str())?;
        let file = actual_files
            .remove(fixture.relative_path.as_str())
            .ok_or(ToolFailure::Integrity)?;
        let body = fs::read_to_string(&file).map_err(|_| ToolFailure::Io)?;
        if digest_sha2_256(body.as_bytes()).as_bytes() != fixture.sha256.as_slice() {
            return Err(ToolFailure::Integrity);
        }
        let target = fixture
            .parser_target
            .as_known()
            .ok_or(ToolFailure::Integrity)?;
        let expectation = fixture
            .expectation
            .as_known()
            .ok_or(ToolFailure::Integrity)?;
        let semantic_profile = fixture
            .semantic_profile
            .as_known()
            .ok_or(ToolFailure::Integrity)?;
        if expectation == Expectation::Unspecified
            || (expectation == Expectation::NotApplicable) != (target == ParserTarget::Unspecified)
            || (semantic_profile != SemanticProfile::Unspecified
                && target != ParserTarget::IssuerMetadata)
        {
            return Err(ToolFailure::Integrity);
        }
        let outcome = parse(target, semantic_profile, &body);
        update_totals(&mut totals, expectation, outcome)?;

        comparisons.push(EudiReferenceComparison {
            fixture: fixture.clone().into(),
            outcome: outcome.into(),
            expectation_matched: expectation_matches(expectation, outcome),
        });
    }
    if !actual_files.is_empty() {
        return Err(ToolFailure::Integrity);
    }

    let result = if totals.expectation_mismatches == 0 {
        EudiReferenceResult::Passed
    } else {
        EudiReferenceResult::Failed
    };
    let summary = EudiReferenceSummary {
        contract_version: expected.contract_version,
        source: expected.source.clone(),
        result: result.into(),
        totals: totals.into(),
    };
    let parser_comparison = EudiReferenceComparisonSet {
        contract_version: expected.contract_version,
        source: expected.source.clone(),
        comparisons: comparisons.into(),
    };

    write_protojson(&config.evidence_dir.join("summary.json"), &summary)?;
    write_protojson(
        &config.evidence_dir.join("fixture_manifest.json"),
        &expected,
    )?;
    write_protojson(
        &config.evidence_dir.join("parser_comparison.json"),
        &parser_comparison,
    )?;
    Ok(())
}

fn read_expectations(config: &Config) -> Result<EudiReferenceManifest, ToolFailure> {
    let manifest: EudiReferenceManifest =
        json_to_proto(EXPECTATIONS_JSON).map_err(|_| ToolFailure::Json)?;
    let source = manifest.source.as_option().ok_or(ToolFailure::Integrity)?;
    let commit = lower_hex_to_bytes(&config.source_commit).map_err(|_| ToolFailure::InvalidArgs)?;
    if manifest.contract_version.as_known() != Some(ConformanceFixtureVersion::V1)
        || manifest.resources.is_empty()
        || source.id.as_str() != config.source_id
        || source.release.as_str() != config.source_release
        || source.commit_sha1.as_slice() != commit
        || source.resource_root.as_str() != redacted_resource_root(&config.source_id)
    {
        return Err(ToolFailure::Integrity);
    }
    Ok(manifest)
}

fn redacted_resource_root(source_id: &str) -> String {
    match source_id {
        "eudi-jvm-openid4vci" => "upstream:eudi-jvm-openid4vci/src/test/resources".to_owned(),
        "eudi-ios-openid4vci" => "upstream:eudi-ios-openid4vci/Sources/Resources".to_owned(),
        _ => ["upstream:", source_id, "/resources"].concat(),
    }
}

fn read_config() -> Result<Config, ToolFailure> {
    let args: Vec<OsString> = env::args_os().collect();
    if args.len() != 6 {
        return Err(ToolFailure::InvalidArgs);
    }
    Ok(Config {
        source_id: os_arg_to_string(&args[1])?,
        source_release: os_arg_to_string(&args[2])?,
        source_commit: os_arg_to_string(&args[3])?,
        resource_root: PathBuf::from(&args[4]),
        evidence_dir: PathBuf::from(&args[5]),
    })
}

fn os_arg_to_string(value: &OsString) -> Result<String, ToolFailure> {
    value
        .clone()
        .into_string()
        .map_err(|_| ToolFailure::InvalidArgs)
}

fn collect_json_files(root: &Path, files: &mut Vec<PathBuf>) -> Result<(), ToolFailure> {
    let entries = fs::read_dir(root).map_err(|_| ToolFailure::Io)?;
    for entry in entries {
        let entry = entry.map_err(|_| ToolFailure::Io)?;
        let path = entry.path();
        if path.is_dir() {
            collect_json_files(&path, files)?;
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
            files.push(path);
        }
    }
    Ok(())
}

fn relative_path_string(root: &Path, file: &Path) -> Result<String, ToolFailure> {
    let relative = file.strip_prefix(root).map_err(|_| ToolFailure::Path)?;
    relative
        .to_str()
        .map(str::to_owned)
        .ok_or(ToolFailure::Path)
}

fn validate_relative_path(relative_path: &str) -> Result<(), ToolFailure> {
    let path = Path::new(relative_path);
    if path
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
    {
        Ok(())
    } else {
        Err(ToolFailure::Path)
    }
}

fn parse(target: ParserTarget, semantic_profile: SemanticProfile, body: &str) -> ParserOutcome {
    let accepted = match target {
        ParserTarget::Unspecified => return ParserOutcome::Skipped,
        ParserTarget::IssuerMetadata => parse_issuer_metadata(body, semantic_profile),
        ParserTarget::CredentialOffer => CredentialOffer::parse_json(body).is_ok(),
        ParserTarget::NonceResponse => NonceResponse::parse_json(body).is_ok(),
        ParserTarget::CredentialResponse => CredentialResponse::parse_json(body).is_ok(),
        ParserTarget::CredentialErrorResponse => CredentialErrorResponse::parse_json(body).is_ok(),
        ParserTarget::ProblemDetails => serde_json::from_str::<ProblemDetails>(body).is_ok(),
    };
    if accepted {
        ParserOutcome::Accepted
    } else {
        ParserOutcome::Rejected
    }
}

fn parse_issuer_metadata(body: &str, semantic_profile: SemanticProfile) -> bool {
    let Ok(metadata) = IssuerMetadata::parse_json(body) else {
        return false;
    };
    match semantic_profile {
        SemanticProfile::Unspecified => true,
        SemanticProfile::EtsiReusePolicy => metadata
            .credential_configurations_supported
            .values()
            .all(|configuration| {
                parse_credential_reuse_policy(configuration.credential_metadata.as_ref()).is_ok()
            }),
    }
}

fn update_totals(
    totals: &mut EudiReferenceTotals,
    expectation: Expectation,
    outcome: ParserOutcome,
) -> Result<(), ToolFailure> {
    match outcome {
        ParserOutcome::Accepted => totals.accepted = increment(totals.accepted)?,
        ParserOutcome::Rejected => totals.rejected = increment(totals.rejected)?,
        ParserOutcome::Skipped => totals.skipped = increment(totals.skipped)?,
        ParserOutcome::Unspecified => return Err(ToolFailure::Integrity),
    }
    if outcome != ParserOutcome::Skipped {
        totals.compared = increment(totals.compared)?;
    }
    if expectation_matches(expectation, outcome) {
        totals.expectation_matches = increment(totals.expectation_matches)?;
    } else {
        totals.expectation_mismatches = increment(totals.expectation_mismatches)?;
    }
    Ok(())
}

fn expectation_matches(expectation: Expectation, outcome: ParserOutcome) -> bool {
    matches!(
        (expectation, outcome),
        (Expectation::Accept, ParserOutcome::Accepted)
            | (Expectation::Reject, ParserOutcome::Rejected)
            | (Expectation::NotApplicable, ParserOutcome::Skipped)
    )
}

fn increment(value: u64) -> Result<u64, ToolFailure> {
    value.checked_add(1).ok_or(ToolFailure::Io)
}

fn write_protojson(path: &Path, value: &impl OpenId4VciProtoJson) -> Result<(), ToolFailure> {
    let body = proto_to_json(value).map_err(|_| ToolFailure::Json)?;
    fs::write(path, body.as_bytes()).map_err(|_| ToolFailure::Io)
}
