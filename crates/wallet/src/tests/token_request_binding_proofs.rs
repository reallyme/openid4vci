// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verifies token requests from a bound issuance context and a validated verifier.

use core::mem::ManuallyDrop;

use reallyme_openid_oauth::GrantType;
use secrecy::SecretString;

use super::{AuthorizationCodeTokenRequest, PreAuthorizedTokenRequest};
use crate::resolve::issuance_binding_proofs::bound_issuance;
use crate::{AuthorizationCode, CredentialOfferGrantType, WalletStatus};

#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(
    zeroize::optimization_barrier,
    crate::resolve::issuance_binding_proofs::omit_assembly_optimization_barrier
)]
fn token_requests_require_the_selected_grant_and_retain_the_bound_server() {
    let authorization_code_selected: bool = kani::any();
    let grant_type = if authorization_code_selected {
        CredentialOfferGrantType::AuthorizationCode
    } else {
        CredentialOfferGrantType::PreAuthorizedCode
    };
    let server = if kani::any() { "a" } else { "b" };
    // Both grants are present in the fixture. Only the selected grant can be
    // used. Destruction of the fixtures is outside the binding proof.
    let issuance = ManuallyDrop::new(bound_issuance(grant_type, server));
    let code = ManuallyDrop::new(
        AuthorizationCode::new(SecretString::from("c".to_owned()))
            .expect("fixture authorization code is nonempty"),
    );
    let authorization_request =
        ManuallyDrop::new(AuthorizationCodeTokenRequest::from_verified_pkce(
            &issuance,
            &code,
            "r".to_owned(),
            "v",
            None,
        ));
    let pre_authorized_request =
        ManuallyDrop::new(PreAuthorizedTokenRequest::new(&issuance, None, None));

    if authorization_code_selected {
        let request = authorization_request.as_ref().expect("selected grant");
        assert_eq!(request.authorization_server(), server);
        assert_eq!(request.grant_type, GrantType::AuthorizationCode);
        assert_eq!(request.code.as_str(), "c");
        assert_eq!(request.code_verifier.as_str(), "v");
        assert_eq!(
            pre_authorized_request
                .as_ref()
                .err()
                .map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
    } else {
        let request = pre_authorized_request.as_ref().expect("selected grant");
        assert_eq!(request.authorization_server(), server);
        assert_eq!(request.grant_type, GrantType::PreAuthorizedCode);
        assert_eq!(request.pre_authorized_code.as_str(), "p");
        assert_eq!(
            authorization_request
                .as_ref()
                .err()
                .map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
    }
}
