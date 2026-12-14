// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{invalid_grant, verify_s256_pkce, OAuthHttpResult, MAX_CODE_VERIFIER_BYTES};
use crate::parse_oauth_form;

// RFC 7636 Appendix B supplies an independent verifier/challenge pair.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[test]
fn verifies_the_rfc_7636_s256_vector() {
    assert_eq!(verify_s256_pkce(VERIFIER, CHALLENGE), Ok(()));
}

#[test]
fn rejects_malformed_verifiers_and_mismatched_record_challenges() {
    let oversized = "a".repeat(MAX_CODE_VERIFIER_BYTES + 1);
    for (verifier, challenge) in [
        ("", CHALLENGE),
        ("short", CHALLENGE),
        ("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX!", CHALLENGE),
        (oversized.as_str(), CHALLENGE),
        (CHALLENGE, CHALLENGE),
        (VERIFIER, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cI"),
        (VERIFIER, ""),
    ] {
        assert_eq!(verify_s256_pkce(verifier, challenge), Err(invalid_grant()));
    }
}

#[test]
fn verifies_the_s256_verifier_decoded_from_a_token_form() -> OAuthHttpResult<()> {
    let form = parse_oauth_form(
        b"grant_type=authorization_code&code_verifier=dBjftJeZ4CVP%2DmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    )?;
    let verifier = form.get("code_verifier").ok_or_else(invalid_grant)?;
    verify_s256_pkce(verifier, CHALLENGE)
}
