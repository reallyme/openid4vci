// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Binds client attestation preparation to a single issuance authority.

use std::cell::Cell;

use openid4vci_types::IssuerMetadata;
use reallyme_openid4vci_wallet::{ValidatedIssuance, WalletError, WalletResult, WalletStatus};
use reallyme_openid_oauth::{
    AttestationPopRequest, AuthorizationServerMetadata, CompactJwt, JwtSigner, OauthResult,
    OAUTH_CLIENT_ATTESTATION_HEADER, OAUTH_CLIENT_ATTESTATION_POP_HEADER,
};
use serde_json::Value;

const ISSUER: &str = "https://as.example";

struct TestSigner<'a> {
    algorithm: &'a str,
    calls: Cell<u32>,
}

impl JwtSigner for TestSigner<'_> {
    fn algorithm(&self) -> &str {
        self.algorithm
    }

    fn sign(&self, _: &[u8]) -> OauthResult<Vec<u8>> {
        self.calls.set(self.calls.get() + 1);
        Ok(vec![1; 64])
    }
}

fn issuance() -> WalletResult<ValidatedIssuance> {
    let metadata = IssuerMetadata::parse_json(
        r#"{
        "credential_issuer":"https://issuer.example",
        "credential_endpoint":"https://issuer.example/credential",
        "authorization_servers":["https://as.example"],
        "credential_configurations_supported":{"pid":{"format":"dc+sd-jwt","vct":"urn:example:pid"}}
    }"#,
    )
    .map_err(|_| invalid())?;
    ValidatedIssuance::wallet_initiated(&metadata, ISSUER.to_owned())
}

fn attestation() -> WalletResult<CompactJwt> {
    CompactJwt::new("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ3YWxsZXQifQ.c2ln".to_owned())
        .map_err(|_| invalid())
}

fn proof() -> AttestationPopRequest {
    AttestationPopRequest {
        audience: ISSUER.to_owned(),
        jti: "fresh-proof-id".to_owned(),
        iat: 1_700_000_000,
        challenge: Some("server-challenge".to_owned()),
    }
}

const fn invalid() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}

#[test]
fn prepares_attestation_headers_only_for_the_selected_authority() -> WalletResult<()> {
    let issuance = issuance()?;
    let server = AuthorizationServerMetadata::new(ISSUER.to_owned()).map_err(|_| invalid())?;
    let artifact = attestation()?;
    let signer = TestSigner {
        algorithm: "ES256",
        calls: Cell::new(0),
    };
    let prepared = issuance.prepare_wallet_attestation(&server, &artifact, &proof(), &signer)?;
    let headers = prepared.headers().map_err(|_| invalid())?;
    assert_eq!(
        headers[0],
        (OAUTH_CLIENT_ATTESTATION_HEADER, artifact.as_str())
    );
    assert_eq!(headers[1].0, OAUTH_CLIENT_ATTESTATION_POP_HEADER);
    assert_ne!(headers[1].1, artifact.as_str());
    assert_eq!(signer.calls.get(), 1);
    Ok(())
}

#[test]
fn rejects_wrong_attestation_authority_and_advertised_algorithm_before_signing() -> WalletResult<()>
{
    let issuance = issuance()?;
    let mut server = AuthorizationServerMetadata::new(ISSUER.to_owned()).map_err(|_| invalid())?;
    let artifact = attestation()?;
    let signer = TestSigner {
        algorithm: "ES256",
        calls: Cell::new(0),
    };
    let mut request = proof();
    request.audience = "https://foreign-as.example".to_owned();
    assert_eq!(
        issuance
            .prepare_wallet_attestation(&server, &artifact, &request, &signer)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidAuthorizationServer)
    );
    server.client_attestation_pop_signing_alg_values_supported = Some(vec!["ES384".to_owned()]);
    assert_eq!(
        issuance
            .prepare_wallet_attestation(&server, &artifact, &proof(), &signer)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
    assert_eq!(signer.calls.get(), 0);
    Ok(())
}

#[test]
fn prepared_proof_roundtrips_the_fresh_challenge_and_issuer() -> WalletResult<()> {
    let issuance = issuance()?;
    let server = AuthorizationServerMetadata::new(ISSUER.to_owned()).map_err(|_| invalid())?;
    let signer = TestSigner {
        algorithm: "ES256",
        calls: Cell::new(0),
    };
    let prepared =
        issuance.prepare_wallet_attestation(&server, &attestation()?, &proof(), &signer)?;
    let jwt = CompactJwt::new(prepared.client_attestation_pop.clone()).map_err(|_| invalid())?;
    let (header, payload, _): (Value, Value, Vec<u8>) =
        reallyme_openid_oauth::jwt::decode_compact_jwt(&jwt).map_err(|_| invalid())?;
    assert_eq!(header["typ"], "oauth-client-attestation-pop+jwt");
    assert_eq!(payload["aud"], ISSUER);
    assert_eq!(payload["challenge"], "server-challenge");
    assert_eq!(payload["jti"], "fresh-proof-id");
    assert!(payload.get("iss").is_none());
    Ok(())
}
