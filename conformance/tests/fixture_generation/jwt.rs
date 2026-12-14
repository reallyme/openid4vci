// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use openid4vci_conformance::{ConformanceTarget, ConformanceVector, ExpectedResult};
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::core::Algorithm;
use reallyme_crypto::dispatch::sign;
use reallyme_crypto::ed25519::{generate_ed25519_keypair_from_seed, sign_ed25519};
use reallyme_crypto::jwk::{p256_public_key_to_jwk, JwkOptions};
use reallyme_crypto::p256::{
    generate_p256_keypair_from_secret_key, p256_ecdsa_der_to_jose_signature,
};
use reallyme_openid_oauth::{jwt::sign_compact_jwt, JwtSigner, OauthError, OauthResult, Reason};
use reallyme_sd_jwt::serialize_sd_jwt_compact;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{compact_json, parse_json, vector, FixtureError, FixtureResult};

pub(super) const ISSUER: &str = "https://issuer.example";
pub(super) const VCT: &str = "https://credentials.example/pid";
const SIGNER: &str = "https://signer.example";
const ISSUED_AT: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = 1_700_000_100;
const PROOF_TYPE: &str = "openid4vci-proof+jwt";
const SIGNED_METADATA_TYPE: &str = "openidvci-issuer-metadata+jwt";
const KEY_ATTESTATION_TYPE: &str = "key-attestation+jwt";

pub(super) struct Tokens {
    pub(super) proof_jwk: String,
    pub(super) attestation: String,
    pub(super) credential: String,
}

enum FixtureSigner {
    Ed25519(Zeroizing<Vec<u8>>),
    P256(Zeroizing<Vec<u8>>),
}

impl JwtSigner for FixtureSigner {
    fn algorithm(&self) -> &str {
        match self {
            Self::Ed25519(_) => "EdDSA",
            Self::P256(_) => "ES256",
        }
    }

    fn sign(&self, input: &[u8]) -> OauthResult<Vec<u8>> {
        let failure = |_| OauthError::new(Reason::SigningFailed);
        match self {
            Self::Ed25519(key) => sign_ed25519(key, input).map_err(failure),
            Self::P256(key) => {
                let der = sign(Algorithm::P256, key, input).map_err(failure)?;
                p256_ecdsa_der_to_jose_signature(&der)
                    .map(|signature| signature.to_vec())
                    .map_err(failure)
            }
        }
    }
}

fn ed25519_key() -> FixtureResult<(Value, FixtureSigner)> {
    let seed = Zeroizing::new([7_u8; 32]);
    let (public, private) =
        generate_ed25519_keypair_from_seed(&seed).map_err(|_| FixtureError::Signing)?;
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": bytes_to_base64url(&public)});
    Ok((jwk, FixtureSigner::Ed25519(private)))
}

fn p256_key() -> FixtureResult<(Value, FixtureSigner)> {
    let mut scalar = Zeroizing::new([0_u8; 32]);
    let last_byte = scalar.last_mut().ok_or(FixtureError::Signing)?;
    *last_byte = 5;
    let (public, private) =
        generate_p256_keypair_from_secret_key(&scalar).map_err(|_| FixtureError::Signing)?;
    let jwk = p256_public_key_to_jwk(
        &public,
        JwkOptions {
            alg: false,
            use_sig: false,
            use_enc: false,
            kid: None,
        },
    )
    .map_err(|_| FixtureError::Signing)?;
    Ok((
        serde_json::to_value(jwk).map_err(|_| FixtureError::Json)?,
        FixtureSigner::P256(private),
    ))
}

fn signed(header: &Value, claims: &Value, signer: &FixtureSigner) -> FixtureResult<String> {
    sign_compact_jwt(header, claims, signer)
        .map(|jwt| jwt.as_str().to_owned())
        .map_err(|_| FixtureError::Signing)
}

fn proof_claims() -> Value {
    json!({"aud": ISSUER, "iat": ISSUED_AT, "nonce": "nonce-1"})
}

fn attestation_claims(jwk: &Value) -> Value {
    json!({"iat": ISSUED_AT, "exp": EXPIRES_AT, "attested_keys": [jwk]})
}

pub(super) fn tokens() -> FixtureResult<Tokens> {
    let (holder_jwk, holder_signer) = ed25519_key()?;
    let (issuer_jwk, issuer_signer) = p256_key()?;
    let proof_jwk = signed(
        &json!({"alg": holder_signer.algorithm(), "typ": PROOF_TYPE, "jwk": holder_jwk}),
        &proof_claims(),
        &holder_signer,
    )?;
    let attestation = signed(
        &json!({"alg": issuer_signer.algorithm(), "typ": KEY_ATTESTATION_TYPE}),
        &attestation_claims(&issuer_jwk),
        &issuer_signer,
    )?;
    let issuer_jws = signed(
        &json!({"alg": issuer_signer.algorithm(), "typ": "dc+sd-jwt", "kid": "fixture-issuer-key"}),
        &json!({
            "iss": ISSUER,
            "sub": "urn:example:credential-subject",
            "vct": VCT,
            "iat": ISSUED_AT,
            "exp": EXPIRES_AT,
            "cnf": {"jwk": holder_jwk},
        }),
        &issuer_signer,
    )?;
    let credential =
        serialize_sd_jwt_compact(&issuer_jws, &[]).map_err(|_| FixtureError::Signing)?;
    Ok(Tokens {
        proof_jwk,
        attestation,
        credential,
    })
}

pub(super) fn proof_vectors(tokens: &Tokens) -> FixtureResult<Vec<ConformanceVector>> {
    let (holder_jwk, holder_signer) = ed25519_key()?;
    let (_, issuer_signer) = p256_key()?;
    let kid_header =
        json!({"alg": holder_signer.algorithm(), "typ": PROOF_TYPE, "kid": "proof-key-1"});
    let claims = proof_claims();
    let kid = signed(&kid_header, &claims, &holder_signer)?;

    // The x5c vector exercises the parser's binding choice. Chain trust is
    // covered by the issuer's x5c verifier tests with a matching signing key.
    let certificate = include_str!("../../fixtures/oidf/openid4vci-conformance-mdoc-iaca.pem")
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    let x5c_header =
        json!({"alg": issuer_signer.algorithm(), "typ": PROOF_TYPE, "x5c": [certificate]});
    let x5c = signed(&x5c_header, &claims, &issuer_signer)?;

    let mut missing = kid_header.clone();
    remove(&mut missing, "kid")?;
    let conflicting = replace(kid_header, "x5c", json!([certificate]))?;
    let private_jwk = replace(holder_jwk, "k", json!("synthetic-symmetric-key"))?;
    let private_header =
        json!({"alg": holder_signer.algorithm(), "typ": PROOF_TYPE, "jwk": private_jwk});

    Ok([
        (
            "oid4vci-f-1-jwt-proof-kid-binding",
            "OpenID4VCI Appendix F.1",
            kid.clone(),
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-f-1-jwt-proof-jwk-binding",
            "OpenID4VCI Appendix F.1",
            tokens.proof_jwk.clone(),
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-f-1-jwt-proof-x5c-binding",
            "OpenID4VCI Appendix F.1",
            x5c,
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-f-1-jwt-proof-missing-key-binding",
            "OpenID4VCI Appendix F.1",
            replace_header(&kid, &missing)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-f-1-jwt-proof-conflicting-key-bindings",
            "OpenID4VCI Appendix F.1",
            replace_header(&kid, &conflicting)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-f-4-jwt-proof-rejects-symmetric-jwk-material",
            "OpenID4VCI Appendix F.4",
            replace_header(&tokens.proof_jwk, &private_header)?,
            ExpectedResult::Reject,
        ),
    ]
    .into_iter()
    .map(|(id, section, input, expected)| {
        vector(
            id,
            section,
            ConformanceTarget::CompactProofJwt,
            input,
            expected,
        )
    })
    .collect())
}

pub(super) fn trust_vectors() -> FixtureResult<Vec<ConformanceVector>> {
    let (jwk, signer) = p256_key()?;
    let mut cases = attestation_vectors(&jwk, &signer)?;
    cases.extend(metadata_vectors(&signer)?);
    Ok(cases)
}

fn attestation_vectors(
    jwk: &Value,
    signer: &FixtureSigner,
) -> FixtureResult<Vec<ConformanceVector>> {
    let header = json!({"alg": signer.algorithm(), "typ": KEY_ATTESTATION_TYPE});
    let claims = attestation_claims(jwk);
    let valid = signed(&header, &claims, signer)?;
    let (expired, future) = temporal_mutations(&claims)?;
    let extension = replace(claims, "key_storage", json!(["future_registry_value"]))?;
    let unencoded = replace(
        replace(header.clone(), "b64", json!(false))?,
        "crit",
        json!(["b64"]),
    )?;

    Ok([
        (
            "oid4vci-d-1-key-attestation-valid-current",
            "OpenID4VCI Appendix D.1 and F.3",
            valid.clone(),
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-d-1-key-attestation-expired",
            "OpenID4VCI Appendix D.1 and RFC 7519 4.1.4",
            signed(&header, &expired, signer)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-d-1-key-attestation-future-iat",
            "OpenID4VCI Appendix D.1 and RFC 7519 4.1.6",
            signed(&header, &future, signer)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-d-1-key-attestation-unregistered-resistance",
            "OpenID4VCI Appendix D.1",
            signed(&header, &extension, signer)?,
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-d-1-key-attestation-rfc7797-b64-rejected",
            "RFC 7515 4.1.11 and RFC 7797 3, 6",
            replace_header(&valid, &unencoded)?,
            ExpectedResult::Reject,
        ),
    ]
    .into_iter()
    .map(|(id, section, input, expected)| {
        vector(
            id,
            section,
            ConformanceTarget::KeyAttestation,
            input,
            expected,
        )
    })
    .collect())
}

fn metadata_vectors(signer: &FixtureSigner) -> FixtureResult<Vec<ConformanceVector>> {
    let header =
        json!({"alg": signer.algorithm(), "typ": SIGNED_METADATA_TYPE, "kid": "metadata-key-1"});
    let metadata = super::protocol::metadata()?
        .to_json()
        .map_err(|_| FixtureError::Wire)?;
    let mut claims = parse_json(&metadata)?;
    for (key, value) in [
        ("iss", json!(SIGNER)),
        ("sub", json!(ISSUER)),
        ("iat", json!(ISSUED_AT)),
        ("exp", json!(EXPIRES_AT)),
    ] {
        claims = replace(claims, key, value)?;
    }
    let valid = signed(&header, &claims, signer)?;
    let (expired, _) = temporal_mutations(&claims)?;
    let wrong_subject = replace(claims, "sub", json!("https://other.example"))?;
    let mut symmetric = replace(header.clone(), "alg", json!("HS256"))?;
    remove(&mut symmetric, "kid")?;
    let critical = replace(header.clone(), "crit", json!(["future-extension"]))?;
    let (signing_input, _) = valid.rsplit_once('.').ok_or(FixtureError::Mutation)?;
    // The trust-verifier fixture recognizes a single zero byte as rejection.
    let rejected_signature = format!("{signing_input}.{}", bytes_to_base64url(&[0_u8]));

    Ok([
        (
            "oid4vci-12-2-3-signed-metadata-valid",
            "OpenID4VCI 12.2.3",
            valid.clone(),
            ExpectedResult::Accept,
        ),
        (
            "oid4vci-12-2-3-signed-metadata-expired",
            "OpenID4VCI 12.2.3 and RFC 7519 4.1.4",
            signed(&header, &expired, signer)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-12-2-3-signed-metadata-wrong-subject",
            "OpenID4VCI 12.2.3",
            signed(&header, &wrong_subject, signer)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-12-2-3-signed-metadata-symmetric-algorithm",
            "OpenID4VCI 12.2.3, RFC 7515 4.1.1, and RFC 8725 3.1",
            replace_header(&valid, &symmetric)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-12-2-3-signed-metadata-unknown-critical-header",
            "OpenID4VCI 12.2.3 and RFC 7515 4.1.11",
            replace_header(&valid, &critical)?,
            ExpectedResult::Reject,
        ),
        (
            "oid4vci-12-2-3-signed-metadata-signature-rejected",
            "OpenID4VCI 12.2.3 and RFC 7515 5.2",
            rejected_signature,
            ExpectedResult::Reject,
        ),
    ]
    .into_iter()
    .map(|(id, section, input, expected)| {
        vector(
            id,
            section,
            ConformanceTarget::SignedIssuerMetadata,
            input,
            expected,
        )
    })
    .collect())
}

fn temporal_mutations(base: &Value) -> FixtureResult<(Value, Value)> {
    let expired = replace(
        replace(base.clone(), "iat", json!(1_699_999_900_u64))?,
        "exp",
        json!(1_699_999_940_u64),
    )?;
    let future = replace(
        replace(base.clone(), "iat", json!(1_700_000_061_u64))?,
        "exp",
        json!(1_700_000_200_u64),
    )?;
    Ok((expired, future))
}

fn replace(mut object: Value, key: &str, value: Value) -> FixtureResult<Value> {
    object
        .as_object_mut()
        .ok_or(FixtureError::Mutation)?
        .insert(key.to_owned(), value);
    Ok(object)
}

fn remove(object: &mut Value, key: &str) -> FixtureResult<()> {
    object
        .as_object_mut()
        .and_then(|object| object.remove(key))
        .ok_or(FixtureError::Mutation)?;
    Ok(())
}

fn replace_header(jwt: &str, header: &Value) -> FixtureResult<String> {
    // The protocol signer refuses deliberately invalid protected headers.
    let (_, payload_and_signature) = jwt.split_once('.').ok_or(FixtureError::Mutation)?;
    let encoded = bytes_to_base64url(compact_json(header)?.as_bytes());
    Ok(format!("{encoded}.{payload_and_signature}"))
}
