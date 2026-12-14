// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fmt::Write;

use openid4vci_conformance::{ConformanceTarget, ConformanceVector, ExpectedResult};
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use openid4vci_proto_codec::convert::{
    credential_offer_to_proto, credential_request_to_proto, credential_response_to_proto,
    deferred_credential_request_to_proto, issuer_metadata_to_proto, notification_request_to_proto,
    problem_details_to_proto,
};
use openid4vci_proto_codec::{
    encode_proto, json_to_proto, proto_to_json, OpenId4VciProtoJson, ProtoCodecError,
};
use openid4vci_types::{
    BatchCredentialIssuance, CredentialConfiguration, CredentialEnvelope, CredentialFormat,
    CredentialOffer, CredentialRequest, CredentialResponse, DeferredCredentialRequest,
    IssuerMetadata, NotificationEvent, NotificationRequest, ProblemDetails, ProblemType, Proofs,
    Reason,
};
use serde_json::{json, Value};

use super::jwt::{Tokens, ISSUER, VCT};
use super::{compact_json, parse_json, pretty_json, vector, Artifact, FixtureError, FixtureResult};

const CONFIGURATION: &str = "pid";
const NOTIFICATION: &str = "synthetic-notification-1";
const TRANSACTION: &str = "synthetic-transaction-1";
// The ProtoJSON fuzz target uses the first byte as its generated-message selector.
const OPERATION_REQUEST_SELECTOR: u8 = b'8';

pub(super) fn append_artifacts(
    artifacts: &mut Vec<Artifact>,
    tokens: &Tokens,
) -> FixtureResult<Vec<ConformanceVector>> {
    let offer = CredentialOffer {
        credential_issuer: ISSUER.to_owned(),
        credential_configuration_ids: vec![CONFIGURATION.to_owned()],
        grants: None,
    };
    let metadata = metadata()?;
    let request = CredentialRequest {
        credential_configuration_id: Some(CONFIGURATION.to_owned()),
        credential_identifier: None,
        proofs: Some(Proofs {
            jwt: vec![tokens.proof_jwk.clone()],
            di_vp: Vec::new(),
            attestation: Vec::new(),
        }),
        credential_response_encryption: None,
        reallyme_zk_v1_issuance: None,
    };
    let response = CredentialResponse::immediate(
        vec![CredentialEnvelope::compact(tokens.credential.clone())],
        Some(NOTIFICATION.to_owned()),
    )
    .map_err(|_| FixtureError::Wire)?;
    let deferred = DeferredCredentialRequest {
        transaction_id: TRANSACTION.to_owned(),
        credential_response_encryption: None,
    };
    let notification = NotificationRequest {
        notification_id: NOTIFICATION.to_owned(),
        event: NotificationEvent::CredentialAccepted,
        event_description: Some("synthetic credential stored".to_owned()),
    };
    let problem = ProblemDetails::new(
        ProblemType::InvalidProof,
        Some("urn:reallyme:synthetic:problem:1".to_owned()),
    );

    let offer_json = offer.to_json().map_err(|_| FixtureError::Wire)?;
    let metadata_json = metadata.to_json().map_err(|_| FixtureError::Wire)?;
    let request_json = request.to_json().map_err(|_| FixtureError::Wire)?;
    let response_json = response.to_json().map_err(|_| FixtureError::Wire)?;
    let notification_json = notification.to_json().map_err(|_| FixtureError::Wire)?;
    let offer_proto = credential_offer_to_proto(&offer);

    macro_rules! fixture_pair {
        ($name:literal, $fuzz:literal, $proto:expr, $json:expr) => {{
            append_pair(
                artifacts,
                concat!("crates/proto/tests/fixtures/protojson/", $name, ".json"),
                concat!("crates/proto/tests/fixtures/protobuf/", $name, ".pb.hex"),
                $proto,
            )?;
            append_wire(
                artifacts,
                concat!("fuzz/corpus/", $fuzz, "/valid.json"),
                $json,
            )?;
        }};
    }

    fixture_pair!(
        "credential-offer",
        "credential_offer_json",
        &offer_proto,
        &offer_json
    );
    fixture_pair!(
        "issuer-metadata",
        "issuer_metadata_json",
        &issuer_metadata_to_proto(&metadata).map_err(|_| FixtureError::Proto)?,
        &metadata_json
    );
    fixture_pair!(
        "credential-request",
        "credential_request_json",
        &credential_request_to_proto(&request).map_err(|_| FixtureError::Proto)?,
        &request_json
    );
    fixture_pair!(
        "credential-response",
        "credential_response_json",
        &credential_response_to_proto(&response).map_err(|_| FixtureError::Proto)?,
        &response_json
    );
    fixture_pair!(
        "deferred-credential-request",
        "deferred_credential_request_json",
        &deferred_credential_request_to_proto(&deferred).map_err(|_| FixtureError::Proto)?,
        &deferred.to_json().map_err(|_| FixtureError::Wire)?
    );
    fixture_pair!(
        "notification-request",
        "notification_request_json",
        &notification_request_to_proto(&notification),
        &notification_json
    );
    fixture_pair!(
        "problem-details",
        "problem_details_json",
        &problem_details_to_proto(&problem).map_err(|_| FixtureError::Proto)?,
        &problem.to_json().map_err(|_| FixtureError::Wire)?
    );

    let metadata_duplicate = duplicate_property(
        &metadata_json,
        "credential_configurations_supported",
        CONFIGURATION,
        None,
    )?;
    assert!(IssuerMetadata::parse_json(&metadata_json).is_ok());
    assert_eq!(
        IssuerMetadata::parse_json(&metadata_duplicate)
            .err()
            .map(|error| error.reason()),
        Some(Reason::InvalidJson)
    );
    artifacts.push(Artifact {
        path: "fuzz/corpus/issuer_metadata_json/duplicate-configuration-entry.json",
        bytes: with_newline(metadata_duplicate),
    });
    append_operation_seeds(artifacts, offer_proto)?;

    protocol_vectors(
        &offer_json,
        &metadata,
        &request_json,
        &response_json,
        &notification_json,
        tokens,
    )
}

pub(super) fn metadata() -> FixtureResult<IssuerMetadata> {
    IssuerMetadata::builder(ISSUER.to_owned(), format!("{ISSUER}/credential"))
        .nonce_endpoint(format!("{ISSUER}/nonce"))
        .credential_configuration(
            CONFIGURATION.to_owned(),
            CredentialConfiguration {
                format: CredentialFormat::SdJwtVc,
                scope: Some(CONFIGURATION.to_owned()),
                cryptographic_binding_methods_supported: None,
                credential_signing_alg_values_supported: None,
                proof_types_supported: None,
                vct: Some(VCT.to_owned()),
                doctype: None,
                credential_metadata: None,
            },
        )
        .build()
        .map_err(|_| FixtureError::Wire)
}

fn append_pair<M: OpenId4VciProtoJson>(
    artifacts: &mut Vec<Artifact>,
    json_path: &'static str,
    binary_path: &'static str,
    message: &M,
) -> FixtureResult<()> {
    let json = proto_to_json(message).map_err(|_| FixtureError::Proto)?;
    append_wire(artifacts, json_path, &json)?;

    let binary = encode_proto(message).map_err(|_| FixtureError::Proto)?;
    let mut hex = String::new();
    for byte in binary.iter() {
        write!(hex, "{byte:02x}").map_err(|_| FixtureError::Proto)?;
    }
    artifacts.push(Artifact {
        path: binary_path,
        bytes: with_newline(hex),
    });
    Ok(())
}

fn append_wire(artifacts: &mut Vec<Artifact>, path: &'static str, json: &str) -> FixtureResult<()> {
    artifacts.push(Artifact {
        path,
        bytes: pretty_json(&parse_json(json)?)?,
    });
    Ok(())
}

fn append_operation_seeds(
    artifacts: &mut Vec<Artifact>,
    offer: pb::CredentialOffer,
) -> FixtureResult<()> {
    let request = pb::OpenId4VciOperationRequest {
        contract_version: pb::OpenId4VciOperationContractVersion::V1.into(),
        operation: Some(
            pb::open_id4vci_operation_request::Operation::CredentialOffer(Box::new(offer)),
        ),
    };
    let json = proto_to_json(&request).map_err(|_| FixtureError::Proto)?;
    let duplicate = duplicate_property(
        &json,
        "credentialOffer",
        "credentialIssuer",
        Some(&json!("https://other.example")),
    )?;
    assert_eq!(json_to_proto(&json), Ok(request));
    assert_eq!(
        json_to_proto::<pb::OpenId4VciOperationRequest>(&duplicate),
        Err(ProtoCodecError::JsonDeserialize)
    );
    append_wire(
        artifacts,
        "fuzz/corpus/operation_wire/credential-offer-request.json",
        &json,
    )?;
    for (path, body) in [
        (
            "fuzz/corpus/protojson_messages/operation-request.json",
            json.to_string(),
        ),
        (
            "fuzz/corpus/protojson_messages/duplicate-operation-member.json",
            duplicate,
        ),
    ] {
        let mut bytes = vec![OPERATION_REQUEST_SELECTOR];
        bytes.extend(with_newline(body));
        artifacts.push(Artifact { path, bytes });
    }
    Ok(())
}

fn duplicate_property(
    source: &str,
    parent: &str,
    name: &str,
    replacement: Option<&Value>,
) -> FixtureResult<String> {
    // Mutate after the production serializer because a JSON object cannot retain duplicate keys.
    let key = compact_json(&json!(name))?;
    let document = parse_json(source)?;
    let original = document
        .get(parent)
        .and_then(|object| object.get(name))
        .ok_or(FixtureError::Mutation)?;
    // Reserialize before locating the key so the value uses the same canonical key order.
    let source = compact_json(&document)?;
    let field = format!("{key}:{}", compact_json(original)?);
    if source.matches(&field).count() != 1 {
        return Err(FixtureError::Mutation);
    }
    let second_field = format!("{key}:{}", compact_json(replacement.unwrap_or(original))?);
    Ok(source.replacen(&field, &format!("{field},{second_field}"), 1))
}

fn with_newline(mut value: String) -> Vec<u8> {
    value.push('\n');
    value.into_bytes()
}

fn mutation(
    source: &str,
    removed: Option<&str>,
    replacement: Option<(&str, Value)>,
) -> FixtureResult<String> {
    let mut document = parse_json(source)?;
    let object = document.as_object_mut().ok_or(FixtureError::Mutation)?;
    if let Some(name) = removed {
        object.remove(name).ok_or(FixtureError::Mutation)?;
    }
    if let Some((name, value)) = replacement {
        object.insert(name.to_owned(), value);
    }
    compact_json(&document)
}

fn protocol_vectors(
    offer: &str,
    metadata: &IssuerMetadata,
    request: &str,
    response: &str,
    notification: &str,
    tokens: &Tokens,
) -> FixtureResult<Vec<ConformanceVector>> {
    let mut minimum = metadata.clone();
    minimum.nonce_endpoint = None;
    let configuration = minimum
        .credential_configurations_supported
        .get_mut(CONFIGURATION)
        .ok_or(FixtureError::Mutation)?;
    configuration.scope = None;
    configuration.vct = None;
    let mut batch_metadata = minimum.clone();
    batch_metadata.batch_credential_issuance = Some(BatchCredentialIssuance { batch_size: 2 });
    let batch_json = batch_metadata.to_json().map_err(|_| FixtureError::Wire)?;
    let metadata = minimum.to_json().map_err(|_| FixtureError::Wire)?;
    let pending = CredentialResponse::deferred(TRANSACTION.to_owned(), 5)
        .and_then(|value| value.to_json())
        .map_err(|_| FixtureError::Wire)?;
    let attestation_proofs = Some((
        "proofs",
        json!({"attestation": [&tokens.attestation, &tokens.attestation]}),
    ));
    let mixed_proofs = Some((
        "proofs",
        json!({"jwt": [&tokens.proof_jwk], "attestation": [&tokens.attestation]}),
    ));

    Ok([
        (
            "oid4vci-8-2-selector-both",
            "OpenID4VCI 8.2",
            ConformanceTarget::CredentialRequest,
            mutation(
                request,
                None,
                Some(("credential_identifier", json!("dataset-1"))),
            )?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-8-2-selector-none",
            "OpenID4VCI 8.2",
            ConformanceTarget::CredentialRequest,
            mutation(request, Some("credential_configuration_id"), None)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-8-2-selector-configuration-id",
            "OpenID4VCI 8.2",
            ConformanceTarget::CredentialRequest,
            request.to_owned(),
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-f-attestation-cardinality",
            "OpenID4VCI Appendix F",
            ConformanceTarget::CredentialRequest,
            mutation(request, None, attestation_proofs)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-8-2-proofs-two-types",
            "OpenID4VCI 8.2",
            ConformanceTarget::CredentialRequest,
            mutation(request, None, mixed_proofs)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-11-notification-description-ascii",
            "OpenID4VCI 11.1",
            ConformanceTarget::NotificationRequest,
            mutation(
                notification,
                None,
                Some(("event_description", json!("contains unicode é"))),
            )?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-11-notification-event-accepted",
            "OpenID4VCI 11.1",
            ConformanceTarget::NotificationRequest,
            notification.to_owned(),
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-8-3-interval-with-credentials",
            "OpenID4VCI 8.3",
            ConformanceTarget::CredentialResponse,
            mutation(response, None, Some(("interval", json!(5))))?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-8-3-immediate-response",
            "OpenID4VCI 8.3",
            ConformanceTarget::CredentialResponse,
            response.to_owned(),
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-9-2-pending-response",
            "OpenID4VCI 9.2",
            ConformanceTarget::CredentialResponse,
            pending,
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-12-2-1-offer-issuer-fragment",
            "OpenID4VCI 12.2.1",
            ConformanceTarget::CredentialOffer,
            mutation(
                offer,
                None,
                Some(("credential_issuer", json!(format!("{ISSUER}#frag")))),
            )?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-4-1-1-offer-minimum",
            "OpenID4VCI 4.1.1",
            ConformanceTarget::CredentialOffer,
            offer.to_owned(),
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-12-2-metadata-batch-size-below-two",
            "OpenID4VCI 12.2.4",
            ConformanceTarget::IssuerMetadata,
            mutation(
                &batch_json,
                None,
                Some(("batch_credential_issuance", json!({"batch_size": 1}))),
            )?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-12-2-metadata-minimum",
            "OpenID4VCI 12.2.4",
            ConformanceTarget::IssuerMetadata,
            metadata,
            ExpectedResult::Accept,
        ),
    ]
    .into_iter()
    .map(|(id, section, target, input, expected)| vector(id, section, target, input, expected))
    .collect())
}
