// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authorization request construction for an already validated wallet issuance.

use std::collections::BTreeSet;

use reallyme_openid_oauth::{AuthorizationServerMetadata, GrantType, ParRequest, ParResponse};
use url::{form_urlencoded, Url};
use zeroize::Zeroizing;

use crate::{CredentialOfferGrantType, ValidatedIssuance, WalletError, WalletResult, WalletStatus};

const AUTHORIZATION_CODE_RESPONSE: &str = "code";
const MAX_AUTHORIZATION_URL_BYTES: usize = 65_536;

impl ValidatedIssuance {
    /// Builds the front-channel Authorization Code request with S256 PKCE.
    ///
    /// The host must obtain the server metadata over its authenticated
    /// discovery transport. The OAuth form encoder owns the registered
    /// parameters and excludes credentials that belong in POST-only headers.
    pub fn authorization_request_url(
        &self,
        authorization_server: &AuthorizationServerMetadata,
        request: &ParRequest,
    ) -> WalletResult<Zeroizing<String>> {
        let endpoint = self.authorization_endpoint(authorization_server)?;
        if authorization_server.require_pushed_authorization_requests == Some(true)
            || request.response_type != AUTHORIZATION_CODE_RESPONSE
            || request.state.is_none()
            || request.issuer_state.as_deref() != self.authorization_code_issuer_state()
            || request.attestation_client_authentication.is_some()
        {
            return Err(invalid_request());
        }

        let form = Zeroizing::new(request.to_form_body().map_err(|_| invalid_request())?);
        append_authorization_parameters(&endpoint, &form)
    }

    /// Continues an issuance using a PAR response from its bound server.
    /// Only the registered client identifier and the returned request URI go
    /// to the front channel. State and proof parameters remain on the AS.
    /// Receipt and current times must use the same trusted monotonic clock.
    pub fn pushed_authorization_request_url(
        &self,
        authorization_server: &AuthorizationServerMetadata,
        client_id: &str,
        response: &ParResponse,
        received_at_seconds: u64,
        now_seconds: u64,
    ) -> WalletResult<Zeroizing<String>> {
        let endpoint = self.authorization_endpoint(authorization_server)?;
        reallyme_openid_oauth::validation::validate_token(client_id)
            .map_err(|_| invalid_request())?;
        response.validate().map_err(|_| invalid_request())?;
        let age = now_seconds
            .checked_sub(received_at_seconds)
            .ok_or_else(invalid_request)?;
        if age >= response.expires_in {
            return Err(invalid_request());
        }
        let capacity = client_id
            .len()
            .checked_add(response.request_uri.len())
            .and_then(|size| size.checked_mul(3))
            .and_then(|size| size.checked_add("client_id=&request_uri=".len()))
            .ok_or_else(invalid_request)?;
        let mut form = form_urlencoded::Serializer::new(String::with_capacity(capacity));
        form.append_pair("client_id", client_id)
            .append_pair("request_uri", &response.request_uri);
        append_authorization_parameters(&endpoint, &Zeroizing::new(form.finish()))
    }

    fn authorization_endpoint(&self, server: &AuthorizationServerMetadata) -> WalletResult<Url> {
        self.require_grant(CredentialOfferGrantType::AuthorizationCode)?;
        server.validate().map_err(|_| invalid_server())?;
        if server.issuer != self.authorization_server()
            || server
                .grant_types_supported
                .as_ref()
                .is_some_and(|grants| !grants.contains(&GrantType::AuthorizationCode))
        {
            return Err(invalid_server());
        }
        let advertised = server
            .authorization_endpoint
            .as_deref()
            .ok_or_else(invalid_server)?;
        Url::parse(advertised).map_err(|_| invalid_server())
    }
}

fn append_authorization_parameters(endpoint: &Url, form: &str) -> WalletResult<Zeroizing<String>> {
    let base = endpoint.as_str();
    let length = base
        .len()
        .checked_add(form.len())
        .and_then(|length| length.checked_add(1))
        .filter(|length| *length <= MAX_AUTHORIZATION_URL_BYTES)
        .ok_or_else(invalid_request)?;

    let existing: BTreeSet<_> = endpoint.query_pairs().map(|(name, _)| name).collect();
    // These parameters are only supplied through a validated request. The
    // metadata endpoint cannot pre-populate them even if a given request
    // omits them, since that would change the grant or its credential scope.
    if existing.iter().any(|name| {
        matches!(
            name.as_ref(),
            "request_uri"
                | "request"
                | "client_secret"
                | "code_verifier"
                | "state"
                | "issuer_state"
                | "authorization_details"
                | "dpop_jkt"
                | "resource"
                | "scope"
                | "code_challenge"
                | "code_challenge_method"
                | "redirect_uri"
                | "response_type"
                | "client_id"
        )
    }) {
        return Err(invalid_server());
    }
    // Decode names alone. The form and final URL keep state, issuer state, and
    // other correlation values in wipe-on-drop buffers.
    for parameter in form.split('&') {
        let (name, _) = parameter.split_once('=').ok_or_else(invalid_request)?;
        let (decoded, _) = form_urlencoded::parse(name.as_bytes())
            .next()
            .ok_or_else(invalid_request)?;
        if existing.contains(&decoded) {
            return Err(invalid_server());
        }
    }
    let mut url = Zeroizing::new(String::with_capacity(length));
    url.push_str(base);
    match endpoint.query() {
        Some("") => {}
        Some(_) => url.push('&'),
        None => url.push('?'),
    }
    url.push_str(form);
    Ok(url)
}

const fn invalid_server() -> WalletError {
    WalletError::new(WalletStatus::InvalidAuthorizationServer)
}

const fn invalid_request() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}
