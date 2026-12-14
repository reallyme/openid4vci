// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authorization-server validation for an S256 PKCE code exchange.

use reallyme_crypto::operations::constant_time::equal;
use reallyme_openid_oauth::PkceVerifier;
use secrecy::SecretString;

use super::{OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult};

// Bound allocation independently of how the authorization server receives the
// token request. The OAuth substrate validates the full verifier grammar.
const MAX_CODE_VERIFIER_BYTES: usize = 128;

/// Checks the request verifier against the S256 challenge bound to the code.
///
/// The caller must obtain the challenge from the live authorization record.
/// All rejected verifiers and mismatched challenges return `invalid_grant`.
pub fn verify_s256_pkce(verifier: &str, stored_challenge: &str) -> OAuthHttpResult<()> {
    if verifier.len() > MAX_CODE_VERIFIER_BYTES {
        return Err(invalid_grant());
    }
    let verifier =
        PkceVerifier::new(SecretString::new(verifier.into())).map_err(|_| invalid_grant())?;
    let derived = verifier.challenge();
    if equal(
        derived.code_challenge.as_bytes(),
        stored_challenge.as_bytes(),
    ) {
        Ok(())
    } else {
        Err(invalid_grant())
    }
}

const fn invalid_grant() -> OAuthHttpError {
    OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant)
}

#[cfg(test)]
#[path = "tests/verify_pkce_tests.rs"]
mod tests;
