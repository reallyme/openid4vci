// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Security contract tests for generated OpenID4VCI protobuf bindings.

#![allow(missing_docs)]

use buffa::{Message, MessageView};
use reallyme_openid4vci_proto::generated::proto::reallyme::openid4vci::v1::{
    credential_envelope::Credential, CredentialEnvelope, CredentialEnvelopeView,
    HolderHarnessEvidenceRecord, Proofs, ProofsView,
};
use reallyme_openid4vci_proto::wallet_harness::{
    routes, WalletHarnessContractVersion, WalletHarnessEvidenceRecord, WalletHarnessFlowStatus,
    WalletHarnessLaunchMode,
};
use reallyme_openid4vci_proto::{GuardedBytes, GuardedText};
use zeroize::{Zeroize, ZeroizeOnDrop};

const SENSITIVE_BYTE_1: u8 = 241;
const SENSITIVE_BYTE_2: u8 = 242;
const SENSITIVE_JWT: &str = "sensitive-proof-jwt";
const SENSITIVE_ATTESTATION: &str = "sensitive-attestation-jwt";
const SENSITIVE_COMPACT: &str = "sensitive.compact.credential";

#[test]
fn wallet_harness_exports_keep_the_published_protobuf_contract() -> Result<(), buffa::DecodeError> {
    let evidence = WalletHarnessEvidenceRecord {
        schema_version: WalletHarnessContractVersion::V1.into(),
        test_id: "case-1".into(),
        module_id: "wallet-issuance".into(),
        launch_mode: WalletHarnessLaunchMode::WalletInitiated.into(),
        flow_status: WalletHarnessFlowStatus::CredentialStored.into(),
        flow_reason: Default::default(),
    };
    let decoded = HolderHarnessEvidenceRecord::decode_from_slice(&evidence.encode_to_vec())?;

    assert_eq!(decoded, evidence);
    assert_eq!(
        routes::LAUNCH_OFFER,
        "/reallyme.openid4vci.v1.OpenId4VciHolderHarnessService/LaunchOffer"
    );
    Ok(())
}

fn assert_redacted(debug: &str, field: &str) {
    assert!(debug.contains(field), "{debug}");
    assert!(debug.contains("[REDACTED]"), "{debug}");
    assert!(!debug.contains(SENSITIVE_JWT), "{debug}");
    assert!(!debug.contains(SENSITIVE_ATTESTATION), "{debug}");
    assert!(!debug.contains("241"), "{debug}");
    assert!(!debug.contains("242"), "{debug}");
}

fn assert_redacted_view(debug: &str) {
    assert!(debug.contains("[REDACTED]"), "{debug}");
    assert!(!debug.contains(SENSITIVE_JWT), "{debug}");
    assert!(!debug.contains(SENSITIVE_ATTESTATION), "{debug}");
    assert!(!debug.contains("241"), "{debug}");
    assert!(!debug.contains("242"), "{debug}");
}

#[test]
fn generated_proof_debug_output_is_redacted() -> Result<(), buffa::DecodeError> {
    let proofs = Proofs {
        jwt: vec![SENSITIVE_JWT.into()].into(),
        di_vp_json: vec![vec![SENSITIVE_BYTE_1, SENSITIVE_BYTE_2].into()].into(),
        attestation: vec![SENSITIVE_ATTESTATION.into()].into(),
    };

    let debug = format!("{proofs:?}");
    assert_redacted(&debug, "jwt");
    assert_redacted(&debug, "di_vp_json");
    assert_redacted(&debug, "attestation");

    let backing = proofs.encode_to_vec();
    let view = ProofsView::decode_view(&backing)?;
    let view_debug = format!("{view:?}");
    assert_redacted_view(&view_debug);
    assert!(format!("{view:?}").contains("[REDACTED]"));
    Ok(())
}

#[test]
fn generated_credential_oneof_debug_output_is_redacted() -> Result<(), buffa::DecodeError> {
    let compact = CredentialEnvelope {
        credential: Some(Credential::Compact(SENSITIVE_COMPACT.into())),
    };
    let binary = CredentialEnvelope {
        credential: Some(Credential::Binary(
            vec![SENSITIVE_BYTE_1, SENSITIVE_BYTE_2].into(),
        )),
    };

    for envelope in [&compact, &binary] {
        let debug = format!("{envelope:?}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
        assert!(!debug.contains(SENSITIVE_COMPACT), "{debug}");
        assert!(!debug.contains("241"), "{debug}");

        let backing = envelope.encode_to_vec();
        let view = CredentialEnvelopeView::decode_view(&backing)?;
        let view_debug = format!("{view:?}");
        assert!(view_debug.contains("[REDACTED]"), "{view_debug}");
        assert!(!view_debug.contains(SENSITIVE_COMPACT), "{view_debug}");
        assert!(!view_debug.contains("241"), "{view_debug}");
    }
    Ok(())
}

#[test]
fn generated_proto_json_round_trips_hardened_fields() -> Result<(), serde_json::Error> {
    let proofs = Proofs {
        jwt: vec![SENSITIVE_JWT.into()].into(),
        di_vp_json: vec![br#"{"vp_token":"sensitive"}"#.to_vec().into()].into(),
        attestation: vec![SENSITIVE_ATTESTATION.into()].into(),
    };

    let json = serde_json::to_string(&proofs)?;
    assert!(json.contains("diVpJson"), "{json}");
    assert!(!json.contains("vp_token"), "{json}");
    let decoded: Proofs = serde_json::from_str(&json)?;
    assert_eq!(decoded, proofs);
    Ok(())
}

#[test]
fn generated_clear_zeroizes_sensitive_fields() {
    let mut proofs = Proofs {
        jwt: vec![SENSITIVE_JWT.into()].into(),
        di_vp_json: vec![vec![SENSITIVE_BYTE_1, SENSITIVE_BYTE_2].into()].into(),
        attestation: vec![SENSITIVE_ATTESTATION.into()].into(),
    };

    proofs.clear();
    assert!(proofs.jwt.is_empty());
    assert!(proofs.di_vp_json.is_empty());
    assert!(proofs.attestation.is_empty());
}

#[test]
fn generated_sensitive_owners_have_drop_guards() {
    assert!(std::mem::needs_drop::<Proofs>());
    assert!(std::mem::needs_drop::<Credential>());
    assert!(std::mem::needs_drop::<CredentialEnvelope>());
}

#[test]
fn generated_proto_json_rejects_unknown_fields_and_invalid_elements() {
    for json in [
        r#"{"jwt":["sensitive-proof-jwt"],"unexpected":"sensitive"}"#,
        r#"{"jwt":[null]}"#,
        r#"{"diVpJson":[null]}"#,
        r#"{"diVpJson":["!!!!"]}"#,
        r#"{"attestation":[42]}"#,
    ] {
        let result = serde_json::from_str::<Proofs>(json);
        assert!(result.is_err());
    }
}

#[test]
fn generated_binary_rejects_invalid_utf8() {
    assert_eq!(
        Proofs::decode_from_slice(&[0x0a, 0x01, 0xff]),
        Err(buffa::DecodeError::InvalidUtf8),
    );
}

#[test]
fn generated_binary_discards_unknown_payloads() -> Result<(), buffa::DecodeError> {
    let decoded = Proofs::decode_from_slice(&[0x7a, 0x02, SENSITIVE_BYTE_1, SENSITIVE_BYTE_2])?;
    assert!(decoded.encode_to_vec().is_empty());
    let debug = format!("{decoded:?}");
    assert!(!debug.contains("241"));
    assert!(!debug.contains("242"));
    Ok(())
}

#[test]
fn guarded_field_owners_wipe_and_redact_independent_allocations() {
    fn require_drop_guard<T: ZeroizeOnDrop>() {}
    require_drop_guard::<GuardedBytes>();
    require_drop_guard::<GuardedText>();

    let mut bytes = GuardedBytes::from(vec![SENSITIVE_BYTE_1, SENSITIVE_BYTE_2]);
    let cloned_bytes = bytes.clone();
    let mut text = GuardedText::from(SENSITIVE_JWT);
    let cloned_text = text.clone();
    assert!(!format!("{bytes:?}").contains("241"));
    assert!(!format!("{text:?}").contains(SENSITIVE_JWT));

    bytes.zeroize();
    text.zeroize();
    assert!(bytes.is_empty());
    assert!(text.is_empty());
    assert_eq!(
        cloned_bytes.as_slice(),
        &[SENSITIVE_BYTE_1, SENSITIVE_BYTE_2]
    );
    assert_eq!(cloned_text.as_str(), SENSITIVE_JWT);
}

#[test]
fn fragmented_fields_preserve_guarded_ownership_and_utf8() -> Result<(), buffa::DecodeError> {
    use buffa::bytes::Buf;

    let proofs = Proofs {
        jwt: vec!["proof-π-🙂".into()].into(),
        di_vp_json: vec![vec![SENSITIVE_BYTE_1, SENSITIVE_BYTE_2].into()].into(),
        attestation: vec![SENSITIVE_ATTESTATION.into()].into(),
    };
    let wire = proofs.encode_to_vec();
    for split in 0..=wire.len() {
        let (left, right) = wire.split_at(split);
        let decoded = Proofs::decode(&mut left.chain(right))?;
        assert_eq!(decoded, proofs);
    }
    let view = ProofsView::decode_view(&wire)?;
    let mut materialized = view.to_owned_message()?;
    assert_eq!(materialized, proofs);
    materialized.clear();
    assert!(materialized.jwt.is_empty());
    assert_eq!(proofs.jwt.len(), 1);
    Ok(())
}

#[test]
fn invalid_utf8_after_an_owned_field_returns_a_typed_failure() {
    let wire = [10_u8, 1, b'a', 10, 1, 255];
    assert!(matches!(
        Proofs::decode_from_slice(&wire),
        Err(buffa::DecodeError::InvalidUtf8)
    ));
}
