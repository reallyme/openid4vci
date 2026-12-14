// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Advertised batch issuance through the credential endpoint.

use openid4vci_issuer::{
    handle_credential_request, CredentialEndpointConfig, CredentialIssuer, IssuanceAuthorization,
    IssuanceOutcome, IssuerError, IssuerResult, IssuerStatus, VerifiedProofSet,
};
use openid4vci_types::{
    CredentialEnvelope, CredentialRequest, CredentialResponse, CredentialSelector,
};

use super::{authorization, default_config, nonce_manager, AcceptingProofVerifier};

struct BatchIssuer;

impl CredentialIssuer for BatchIssuer {
    fn issue(
        &self,
        _authorization: &IssuanceAuthorization,
        _request: &CredentialRequest,
        _selector: &CredentialSelector,
        verified: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome> {
        let verified = verified.ok_or_else(|| IssuerError::new(IssuerStatus::InvalidProof))?;
        if verified.binding_key_count() != 2 {
            return Err(IssuerError::new(IssuerStatus::InvalidProof));
        }
        let response = CredentialResponse::immediate(
            vec![
                CredentialEnvelope::compact("first-credential".to_owned()),
                CredentialEnvelope::compact("second-credential".to_owned()),
            ],
            None,
        )
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
        Ok(IssuanceOutcome::Immediate(response))
    }
}

#[test]
fn endpoint_issues_the_advertised_batch_and_preserves_it_on_the_wire() -> IssuerResult<()> {
    let request = CredentialRequest::parse_json(
        r#"{"credential_configuration_id":"pid","proofs":{"jwt":["a.b.c","d.e.f"]}}"#,
    )
    .map_err(|_| IssuerError::new(IssuerStatus::InvalidRequest))?;
    let config = CredentialEndpointConfig {
        max_batch_size: Some(2),
        ..default_config()
    };
    let result = handle_credential_request(
        &authorization(),
        &request,
        &config,
        &AcceptingProofVerifier,
        &BatchIssuer,
        &nonce_manager(),
        0,
    )?;
    let invalid_response = |_| IssuerError::new(IssuerStatus::EncodingFailed);
    let decoded = CredentialResponse::parse_json(&result.to_json().map_err(invalid_response)?)
        .map_err(invalid_response)?;
    assert_eq!(
        decoded.credentials.as_deref(),
        Some(
            [
                CredentialEnvelope::compact("first-credential".to_owned()),
                CredentialEnvelope::compact("second-credential".to_owned()),
            ]
            .as_slice()
        ),
    );
    Ok(())
}
