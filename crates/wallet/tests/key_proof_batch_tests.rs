// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Batch validation must happen before a signer can observe any proof input.
#![allow(clippy::expect_used)]
use reallyme_openid4vci_wallet::{KeyProofJwtRequest, KeyProofSigner, WalletStatus};
use reallyme_openid_oauth::{jwk_thumbprint, JwtSigner, OauthError};
use secrecy::SecretString;
use serde_json::{json, Value};
use std::cell::Cell;

struct Signer {
    thumbprint: String,
    calls: Cell<usize>,
}
impl JwtSigner for Signer {
    fn algorithm(&self) -> &str {
        "ES256"
    }
    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, OauthError> {
        self.calls
            .set(self.calls.get().checked_add(1).expect("test calls"));
        Ok(input.to_vec())
    }
}
impl KeyProofSigner for Signer {
    fn public_jwk_thumbprint(&self) -> &str {
        &self.thumbprint
    }
}
fn jwk() -> Value {
    json!({"kty":"EC", "crv":"P-256",
        "x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
        "y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"})
}
fn other_jwk() -> Value {
    json!({"kty":"EC", "crv":"P-256",
        "x":"f83OJ3D2xF4w6Fh-r4mYHj8v8M4u0DmytG2mM7jzZs0",
        "y":"x_FEzRu9r7S0Hk6Yz8rE4uY0cQp4G2fP5sM8nB1kD3A"})
}
fn request(jwk: Value) -> KeyProofJwtRequest {
    KeyProofJwtRequest::new(
        "ES256".to_owned(),
        jwk,
        "https://issuer.example".to_owned(),
        1_700_000_000,
        SecretString::from("nonce".to_owned()),
        None,
    )
    .expect("proof inputs")
}
fn signer(jwk: &Value) -> Signer {
    Signer {
        thumbprint: jwk_thumbprint(jwk).expect("thumbprint"),
        calls: Cell::new(0),
    }
}
#[test]
fn rejects_aliases_before_signing() {
    let first = request(jwk());
    let signer = signer(&jwk());
    for extra in [json!({"kid":"alias-one"}), json!({"kid":"alias-two"})] {
        let mut alias = jwk();
        alias
            .as_object_mut()
            .expect("JWK object")
            .extend(extra.as_object().expect("decorations").clone());
        let second = request(alias);
        let result = KeyProofJwtRequest::sign_batch(&[(&first, &signer), (&second, &signer)], 2);
        assert_eq!(
            result.err().map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
        assert_eq!(signer.calls.get(), 0);
    }
}
#[test]
fn preflights_later_signer_mismatch_and_batch_limits() {
    let first = request(jwk());
    let second = request(other_jwk());
    let signer = signer(&jwk());
    for maximum in [1, 2] {
        assert!(
            KeyProofJwtRequest::sign_batch(&[(&first, &signer), (&second, &signer)], maximum)
                .is_err()
        );
        assert_eq!(signer.calls.get(), 0);
    }
    assert!(KeyProofJwtRequest::sign_batch(&[], 2).is_err());
}
#[test]
fn distinct_keys_keep_order_and_identical_individual_wire_bytes() {
    let first = request(jwk());
    let second = request(other_jwk());
    let a = signer(&jwk());
    let b = signer(&other_jwk());
    let expected_a = first.sign(&a).expect("first individual");
    let expected_b = second.sign(&b).expect("second individual");
    let batch = KeyProofJwtRequest::sign_batch(&[(&first, &a), (&second, &b)], 2).expect("batch");
    let actual: Vec<&str> = batch.iter().map(|jwt| jwt.as_str()).collect();
    assert_eq!(actual, [expected_a.as_str(), expected_b.as_str()]);
    assert_eq!((a.calls.get(), b.calls.get()), (2, 2));
}

#[test]
fn rejects_certificate_resolution_before_signing() {
    let signer = signer(&jwk());
    let mut public = jwk();
    public
        .as_object_mut()
        .expect("JWK object")
        .insert("x5c".to_owned(), json!(["certificate"]));
    let result = KeyProofJwtRequest::new(
        "ES256".to_owned(),
        public,
        "https://issuer.example".to_owned(),
        1_700_000_000,
        SecretString::from("nonce".to_owned()),
        None,
    );
    assert_eq!(
        result.err().map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
    assert_eq!(signer.calls.get(), 0);
}

#[test]
fn later_signing_failure_returns_no_partial_batch() {
    use reallyme_openid_oauth::{CompactJwt, Reason};
    fn wiping<T: zeroize::ZeroizeOnDrop>() {}
    wiping::<CompactJwt>();
    struct FailingSigner(Signer);
    impl JwtSigner for FailingSigner {
        fn algorithm(&self) -> &str {
            self.0.algorithm()
        }
        fn sign(&self, _input: &[u8]) -> Result<Vec<u8>, OauthError> {
            self.0.calls.set(1);
            Err(OauthError::new(Reason::SigningFailed))
        }
    }
    impl KeyProofSigner for FailingSigner {
        fn public_jwk_thumbprint(&self) -> &str {
            self.0.public_jwk_thumbprint()
        }
    }
    let first = request(jwk());
    let second = request(other_jwk());
    let a = signer(&jwk());
    let b = FailingSigner(signer(&other_jwk()));
    assert_eq!(
        KeyProofJwtRequest::sign_batch(&[(&first, &a), (&second, &b)], 2)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
    assert_eq!((a.calls.get(), b.0.calls.get()), (1, 1));
}

#[test]
fn mixed_audience_or_nonce_is_rejected_before_signing() {
    let first = request(jwk());
    let a = signer(&jwk());
    let b = signer(&other_jwk());
    for (audience, nonce) in [
        ("https://issuer.example", "another"),
        ("https://other.example", "nonce"),
    ] {
        let second = KeyProofJwtRequest::new(
            "ES256".to_owned(),
            other_jwk(),
            audience.to_owned(),
            1_700_000_000,
            SecretString::from(nonce.to_owned()),
            None,
        )
        .expect("valid individual proof");
        assert!(KeyProofJwtRequest::sign_batch(&[(&first, &a), (&second, &b)], 2).is_err());
        assert_eq!((a.calls.get(), b.calls.get()), (0, 0));
    }
}
