// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for the Credential Endpoint and its provider calls.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use openid4vci_types::{
    CredentialEnvelope, CredentialRequest, CredentialResponse, CredentialSelector, Proofs,
};
use serde_json::Value;

use crate::{
    handle_credential_request, preflight_credential_request, ConfirmationJwk,
    CredentialEndpointConfig, CredentialIssuer, CredentialRequestProfile, IssuanceAuthorization,
    IssuanceOutcome, IssuerError, IssuerResult, IssuerStatus, NonceManager, ProofAlgorithm,
    ProofKind, ProofVerificationContext, ProofVerifier, VerifiedProof, VerifiedProofSet,
};

const ISSUER: &str = "https://issuer.example";
const CLIENT: &str = "c";
const NONCE: &str = "n";
const AUTHORIZED_CONFIGURATION: &str = "a";
const OTHER_CONFIGURATION: &str = "b";
const CREDENTIAL_IDENTIFIER: &str = "i";
const SUBJECT_HANDLE: &str = "s";
const NOW: u64 = 10;

#[derive(Clone, Copy)]
enum SelectorCase {
    Configuration,
    Identifier,
    Both,
    Neither,
    Empty,
}

#[derive(Clone, Copy)]
enum ProofCase {
    Missing,
    Rejected,
    WrongKind,
    MissingNonce,
    RejectedNonce,
    Accepted,
}

fn config(proof_required: bool) -> CredentialEndpointConfig {
    CredentialEndpointConfig {
        credential_issuer: ISSUER.to_owned(),
        proof_required,
        accepted_proof_algorithms: vec![ProofAlgorithm::Es256],
        accepted_attestation_proof_algorithms: Vec::new(),
        key_attestation_required: false,
        key_attestation_policy: None,
        key_attestation_local_policy: None,
        proof_type_policies: BTreeMap::new(),
        max_batch_size: None,
        response_encryption_required: false,
        response_encryption_metadata: None,
        nonce_required: proof_required,
        request_encryption_required: false,
        credential_request_profile: CredentialRequestProfile::OpenId4Vci,
    }
}

fn request(case: SelectorCase, configuration_id: &str, proof: bool) -> CredentialRequest {
    let (configuration_id, identifier) = match case {
        SelectorCase::Configuration => (Some(configuration_id), None),
        SelectorCase::Identifier => (None, Some(CREDENTIAL_IDENTIFIER)),
        SelectorCase::Both => (Some(configuration_id), Some(CREDENTIAL_IDENTIFIER)),
        SelectorCase::Neither => (None, None),
        SelectorCase::Empty => (Some(""), None),
    };
    CredentialRequest {
        credential_configuration_id: configuration_id.map(str::to_owned),
        credential_identifier: identifier.map(str::to_owned),
        proofs: proof.then(|| Proofs {
            jwt: vec!["a.b.c".to_owned()],
            di_vp: Vec::new(),
            attestation: Vec::new(),
        }),
        credential_response_encryption: None,
        reallyme_zk_v1_issuance: None,
    }
}

struct ObserveIssuer<'a> {
    authorization: &'a IssuanceAuthorization,
    request: &'a CredentialRequest,
    selector: Option<CredentialSelector>,
    nonce_attempted: &'a AtomicBool,
    binding_key: Option<u8>,
    deferred: bool,
    called: Cell<bool>,
}

impl CredentialIssuer for ObserveIssuer<'_> {
    fn issue(
        &self,
        authorization: &IssuanceAuthorization,
        request: &CredentialRequest,
        selector: &CredentialSelector,
        verified_proofs: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome> {
        assert!(!self.called.replace(true));
        // The engine must pass the caller's authorization itself, including its
        // opaque subject/grant handle, client binding, and replay partition.
        assert!(ptr::eq(self.authorization, authorization));
        assert!(ptr::eq(self.request, request));
        assert!(self.selector.as_ref() == Some(selector));
        assert_eq!(
            self.nonce_attempted.load(Ordering::Relaxed),
            self.binding_key.is_some()
        );
        assert_eq!(verified_proofs.is_some(), self.binding_key.is_some());
        if let Some(proofs) = verified_proofs {
            assert_eq!(proofs.binding_key_count(), 1);
            let proof = proofs.proofs().first();
            let key = proof.and_then(VerifiedProof::confirmation_key);
            assert_eq!(
                key.map(|key| key.public_key.as_slice()),
                self.binding_key.as_ref().map(std::slice::from_ref)
            );
            assert_eq!(key.map(|key| key.algorithm), Some(ProofAlgorithm::Es256));
            let expected_jwk = self.binding_key.map(Value::from);
            assert!(proof.and_then(VerifiedProof::public_jwk) == expected_jwk.as_ref());
        }
        let outcome = if self.deferred {
            CredentialResponse::deferred("t".to_owned(), 1).map(IssuanceOutcome::Deferred)
        } else {
            CredentialResponse::immediate(vec![CredentialEnvelope::compact("v".to_owned())], None)
                .map(IssuanceOutcome::Immediate)
        };
        outcome.map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))
    }
}

struct ObserveNonce<'a> {
    attempted: &'a AtomicBool,
    partition: &'a [u8; 32],
    accepted: bool,
}

impl NonceManager for ObserveNonce<'_> {
    fn issue(&self, _now_unix: u64, _ttl_seconds: u64) -> IssuerResult<String> {
        Err(IssuerError::new(IssuerStatus::InvalidRequest))
    }

    fn consume(&self, nonce: &str, partition: &[u8; 32], now_unix: u64) -> IssuerResult<()> {
        assert!(!self.attempted.swap(true, Ordering::Relaxed));
        assert_eq!(nonce, NONCE);
        assert!(partition == self.partition);
        assert_eq!(now_unix, NOW);
        if self.accepted {
            Ok(())
        } else {
            Err(IssuerError::new(IssuerStatus::InvalidNonce))
        }
    }
}

struct ObserveVerifier {
    case: ProofCase,
    expected_selector: CredentialSelector,
    binding_key: u8,
    called: Cell<bool>,
}

impl ProofVerifier for ObserveVerifier {
    fn verify(
        &self,
        proofs: &Proofs,
        context: &ProofVerificationContext,
    ) -> IssuerResult<VerifiedProofSet> {
        assert!(!self.called.replace(true));
        assert!(context.selector == self.expected_selector);
        assert_eq!(context.credential_issuer, ISSUER);
        assert_eq!(context.client_id.as_deref(), Some(CLIENT));
        assert_eq!(context.accepted_proof_algorithms, [ProofAlgorithm::Es256]);
        assert!(context.nonce_required);
        assert_eq!(context.current_time, 10);
        assert!(proofs.jwt.len() == 1 && proofs.jwt[0] == "a.b.c");
        if matches!(self.case, ProofCase::Rejected) {
            return Err(IssuerError::new(IssuerStatus::InvalidProof));
        }
        let kind = if matches!(self.case, ProofCase::WrongKind) {
            ProofKind::Attestation
        } else {
            ProofKind::Jwt
        };
        let nonce = (!matches!(self.case, ProofCase::MissingNonce)).then(|| NONCE.to_owned());
        // A key marker makes substitution at dispatch observable through the
        // verifier's receipt.
        let proof = VerifiedProof::new(
            kind,
            nonce,
            Some(ISSUER.to_owned()),
            None,
            None,
            Some(Value::from(self.binding_key)),
            Some(ConfirmationJwk {
                algorithm: ProofAlgorithm::Es256,
                public_key: vec![self.binding_key],
                key_id: None,
            }),
        )?;
        VerifiedProofSet::new(vec![proof], Vec::new())
    }
}

fn check_selector(case: SelectorCase, matches_grant: bool, deferred: bool) {
    let requested = if matches_grant {
        AUTHORIZED_CONFIGURATION
    } else {
        OTHER_CONFIGURATION
    };
    let authorization = IssuanceAuthorization::new(
        AUTHORIZED_CONFIGURATION.to_owned(),
        SUBJECT_HANDLE.to_owned(),
        [7; 32],
    );
    assert!(authorization.is_ok());
    let Ok(authorization) = authorization else {
        return;
    };
    let request = request(case, requested, false);
    let (expected_selector, expected_status) = match case {
        SelectorCase::Configuration if matches_grant => (
            Some(CredentialSelector::ConfigurationId(
                AUTHORIZED_CONFIGURATION.to_owned(),
            )),
            None,
        ),
        SelectorCase::Identifier => (
            Some(CredentialSelector::CredentialIdentifier(
                CREDENTIAL_IDENTIFIER.to_owned(),
            )),
            None,
        ),
        SelectorCase::Configuration => (None, Some(IssuerStatus::UnsupportedCredential)),
        SelectorCase::Both | SelectorCase::Neither | SelectorCase::Empty => {
            (None, Some(IssuerStatus::InvalidRequest))
        }
    };
    let nonce_attempted = AtomicBool::new(false);
    let issuer = ObserveIssuer {
        authorization: &authorization,
        request: &request,
        selector: expected_selector,
        nonce_attempted: &nonce_attempted,
        binding_key: None,
        deferred,
        called: Cell::new(false),
    };
    let verifier = ObserveVerifier {
        case: ProofCase::Missing,
        expected_selector: CredentialSelector::ConfigurationId(AUTHORIZED_CONFIGURATION.to_owned()),
        binding_key: 0,
        called: Cell::new(false),
    };
    let response = handle_credential_request(
        &authorization,
        &request,
        &config(false),
        &verifier,
        &issuer,
        &ObserveNonce {
            attempted: &nonce_attempted,
            partition: &[7; 32],
            accepted: false,
        },
        NOW,
    );
    assert!(!verifier.called.get());
    assert!(!nonce_attempted.load(Ordering::Relaxed));
    assert_eq!(issuer.called.get(), expected_status.is_none());
    if let Ok(response) = &response {
        assert_eq!(response.transaction_id.is_some(), deferred);
    }
    assert_eq!(
        response.as_ref().err().map(IssuerError::status),
        expected_status
    );
}

fn check_proof(
    case: ProofCase,
    matches_grant: bool,
    binding_key: u8,
    partition: [u8; 32],
    deferred: bool,
) {
    let authorization = IssuanceAuthorization::new(
        AUTHORIZED_CONFIGURATION.to_owned(),
        SUBJECT_HANDLE.to_owned(),
        partition,
    )
    .and_then(|grant| grant.with_client_id(CLIENT.to_owned()));
    assert!(authorization.is_ok());
    let Ok(authorization) = authorization else {
        return;
    };
    let requested = if matches_grant {
        AUTHORIZED_CONFIGURATION
    } else {
        OTHER_CONFIGURATION
    };
    let request = request(
        SelectorCase::Configuration,
        requested,
        !matches!(case, ProofCase::Missing),
    );
    let policy = config(true);
    let selector = CredentialSelector::ConfigurationId(AUTHORIZED_CONFIGURATION.to_owned());
    let verifier = ObserveVerifier {
        case,
        expected_selector: selector.clone(),
        binding_key,
        called: Cell::new(false),
    };

    if !matches_grant {
        let preflight =
            preflight_credential_request(&authorization, &request, &policy, &verifier, NOW);
        assert_eq!(
            preflight.as_ref().err().map(IssuerError::status),
            Some(IssuerStatus::UnsupportedCredential)
        );
        assert!(!verifier.called.get());
    }

    let nonce_attempted = AtomicBool::new(false);
    let issuer = ObserveIssuer {
        authorization: &authorization,
        request: &request,
        selector: Some(selector),
        nonce_attempted: &nonce_attempted,
        binding_key: Some(binding_key),
        deferred,
        called: Cell::new(false),
    };
    let result = handle_credential_request(
        &authorization,
        &request,
        &policy,
        &verifier,
        &issuer,
        &ObserveNonce {
            attempted: &nonce_attempted,
            partition: &partition,
            accepted: !matches!(case, ProofCase::RejectedNonce),
        },
        NOW,
    );
    let expected_status = if matches_grant {
        match case {
            ProofCase::Missing => Some(IssuerStatus::ProofRequired),
            ProofCase::Rejected | ProofCase::WrongKind => Some(IssuerStatus::InvalidProof),
            ProofCase::MissingNonce | ProofCase::RejectedNonce => Some(IssuerStatus::InvalidNonce),
            ProofCase::Accepted => None,
        }
    } else {
        Some(IssuerStatus::UnsupportedCredential)
    };
    assert_eq!(
        verifier.called.get(),
        matches_grant && !matches!(case, ProofCase::Missing)
    );
    assert_eq!(
        nonce_attempted.load(Ordering::Relaxed),
        matches_grant && matches!(case, ProofCase::RejectedNonce | ProofCase::Accepted)
    );
    assert_eq!(issuer.called.get(), expected_status.is_none());
    if let Ok(response) = &result {
        assert_eq!(response.transaction_id.is_some(), deferred);
    }
    assert_eq!(
        result.as_ref().err().map(IssuerError::status),
        expected_status
    );
}

#[test]
fn credential_selector_dispatch() {
    for case in [
        SelectorCase::Configuration,
        SelectorCase::Identifier,
        SelectorCase::Both,
        SelectorCase::Neither,
        SelectorCase::Empty,
    ] {
        for matches_grant in [false, true] {
            for deferred in [false, true] {
                check_selector(case, matches_grant, deferred);
            }
        }
    }
}

#[test]
fn credential_proof_dispatch() {
    for case in [
        ProofCase::Missing,
        ProofCase::Rejected,
        ProofCase::WrongKind,
        ProofCase::MissingNonce,
        ProofCase::RejectedNonce,
        ProofCase::Accepted,
    ] {
        for matches_grant in [false, true] {
            for deferred in [false, true] {
                check_proof(case, matches_grant, 42, [7; 32], deferred);
            }
        }
    }
}

#[test]
fn optional_nonce_batches_never_partially_consume_challenges() {
    use crate::endpoint::consume_bound_nonce;
    for (values, accepted, consumed) in [
        ([None, None], true, false),
        ([Some(NONCE), Some(NONCE)], true, true),
        ([None, Some(NONCE)], false, false),
        ([Some(NONCE), None], false, false),
        ([Some(NONCE), Some("other")], false, false),
        ([Some(" "), Some(" ")], false, false),
    ] {
        let mut called = false;
        let result = consume_bound_nonce(values.into_iter(), false, |nonce| {
            assert_eq!(nonce, NONCE);
            called = true;
            Ok(())
        });
        assert_eq!(
            result.err().map(|error| error.status()),
            (!accepted).then_some(IssuerStatus::InvalidNonce)
        );
        assert_eq!(called, consumed);
    }
}
