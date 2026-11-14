// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exchanges authorization codes and refresh tokens for DPoP-bound access tokens.
//!
//! The FAPI 2.0 final profile prohibits routine refresh-token rotation for
//! confidential, sender-constrained clients. Refresh exchanges therefore keep
//! the original opaque token valid until its bounded expiry while issuing a
//! fresh DPoP-bound access token.

use openid4vci_http::{
    CredentialAuthorizationDecision, OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult,
    OAuthParameters, OAuthRequestHeaders, TokenResponse, ValidatedAccessToken,
};
use openid4vci_types::CredentialSelector;
use reallyme_openid_oauth::{PkceChallenge, PkceVerifier};
use secrecy::SecretString;
use zeroize::Zeroizing;

use super::credential_authorization::{CredentialAuthorization, CredentialSelectorResolutionError};
use super::run::{ACCESS_TOKEN_EXPIRES_IN_SECONDS, REFRESH_TOKEN_EXPIRES_IN_SECONDS};
use super::store_authorization_state::{
    opaque_token_digest, AccessTokenRecord, AuthenticatedClient, CodeRecord,
    ExampleOAuthAuthorizationServer, RefreshTokenRecord,
};
use super::store_token_families::ClaimedCode;

const AUTHORIZATION_CODE_GRANT: &str = "authorization_code";
const REFRESH_TOKEN_GRANT: &str = "refresh_token";
const ACCESS_TOKEN_PREFIX: &str = "openid4vci-access-token-";
const REFRESH_TOKEN_PREFIX: &str = "openid4vci-refresh-token-";

#[path = "validate_code_exchange.rs"]
mod validate_code_exchange;

use validate_code_exchange::{
    dispatch_code_exchange, CodeBinding, CodeClient, CodeExchangeRequest,
};

impl ExampleOAuthAuthorizationServer {
    pub(super) fn exchange_token(
        &self,
        headers: &OAuthRequestHeaders,
        parameters: &OAuthParameters,
    ) -> OAuthHttpResult<TokenResponse> {
        let client = self.validate_client_attestation(headers)?;
        match Self::required(parameters, "grant_type")? {
            AUTHORIZATION_CODE_GRANT => {
                self.exchange_authorization_code(headers, parameters, &client)
            }
            REFRESH_TOKEN_GRANT => self.exchange_refresh_token(headers, parameters, &client),
            _ => Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest)),
        }
    }

    pub(super) fn lookup_access_token_security_context(
        &self,
        access_token: &str,
    ) -> OAuthHttpResult<ValidatedAccessToken> {
        self.tokens.with_access(access_token, |record| {
            ValidatedAccessToken::new(record.client_subject.clone(), Some(record.dpop_jkt.clone()))
        })
    }

    fn exchange_authorization_code(
        &self,
        headers: &OAuthRequestHeaders,
        parameters: &OAuthParameters,
        client: &AuthenticatedClient,
    ) -> OAuthHttpResult<TokenResponse> {
        let code = Self::required(parameters, "code")?;
        self.dispatch_authorization_code(code, parameters, client, |claim| {
            self.issue_tokens_for_code(claim, || {
                self.validate_dpop(headers, self.endpoint("/token"), None, None)
            })
        })
    }

    pub(super) fn dispatch_authorization_code<Token>(
        &self,
        code: &str,
        parameters: &OAuthParameters,
        client: &AuthenticatedClient,
        issue: impl FnOnce(&ClaimedCode) -> OAuthHttpResult<Token>,
    ) -> OAuthHttpResult<Token> {
        dispatch_code_exchange(
            CodeExchangeRequest {
                verifier: parameters.get("code_verifier").map(String::as_str),
                declared_id: parameters.get("client_id").map(String::as_str),
                subject: &client.subject,
                instance: &client.instance_key_thumbprint,
            },
            || {
                let claim = self.tokens.take_code(code)?;
                if Self::now_unix_seconds()? >= claim.record.expires_at {
                    return Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant));
                }
                Ok(claim)
            },
            |claim| code_binding(&claim.record),
            derive_s256_challenge,
            |claim| issue(&claim),
        )
    }

    pub(super) fn issue_tokens_for_code(
        &self,
        claim: &ClaimedCode,
        verify_dpop: impl FnOnce() -> OAuthHttpResult<String>,
    ) -> OAuthHttpResult<TokenResponse> {
        let record = &claim.record;
        let proof_jkt = Zeroizing::new(verify_dpop()?);
        if record
            .dpop_jkt
            .as_deref()
            .is_some_and(|expected| expected != proof_jkt.as_str())
        {
            return Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidDpopProof));
        }
        let mut access_token = Zeroizing::new(Self::random_token(ACCESS_TOKEN_PREFIX)?);
        let mut refresh_token = Zeroizing::new(Self::random_token(REFRESH_TOKEN_PREFIX)?);
        let access = access_record(
            proof_jkt,
            &record.client_subject,
            &record.credential_authorizations,
        )?;
        let refresh = RefreshTokenRecord {
            expires_at: expires_after(REFRESH_TOKEN_EXPIRES_IN_SECONDS)?,
            client_id: record.client_id.clone(),
            client_subject: record.client_subject.clone(),
            client_instance_key_thumbprint: record.client_instance_key_thumbprint.clone(),
            credential_authorizations: record.credential_authorizations.clone(),
        };
        self.tokens
            .publish_pair(claim, &access_token, access, &refresh_token, refresh)?;
        Ok(self.token_response(
            std::mem::take(&mut *access_token),
            std::mem::take(&mut *refresh_token),
            &record.credential_authorizations,
        ))
    }

    fn exchange_refresh_token(
        &self,
        headers: &OAuthRequestHeaders,
        parameters: &OAuthParameters,
        client: &AuthenticatedClient,
    ) -> OAuthHttpResult<TokenResponse> {
        self.dispatch_refresh_exchange(parameters, client, || {
            self.validate_dpop(headers, self.endpoint("/token"), None, None)
        })
    }

    pub(super) fn dispatch_refresh_exchange(
        &self,
        parameters: &OAuthParameters,
        client: &AuthenticatedClient,
        verify_dpop: impl FnOnce() -> OAuthHttpResult<String>,
    ) -> OAuthHttpResult<TokenResponse> {
        let presented = Self::required(parameters, "refresh_token")?;
        let grant = self.tokens.load_refresh(presented)?;
        let record = &grant.record;
        validate_refresh_client_binding(parameters, client, record)?;
        let proof_jkt = Zeroizing::new(verify_dpop()?);
        let mut access_token = Zeroizing::new(Self::random_token(ACCESS_TOKEN_PREFIX)?);
        let access = access_record(
            proof_jkt,
            &record.client_subject,
            &record.credential_authorizations,
        )?;
        self.tokens
            .publish_refresh(presented, &grant, &access_token, access)?;
        Ok(self.token_response(
            std::mem::take(&mut *access_token),
            presented.to_owned(),
            &record.credential_authorizations,
        ))
    }

    pub(super) fn authorize_access_token_credential(
        &self,
        access_token: &str,
        selector: &CredentialSelector,
    ) -> OAuthHttpResult<CredentialAuthorizationDecision> {
        self.tokens
            .with_access(access_token, |record| authorize_selector(record, selector))
    }

    fn token_response(
        &self,
        access_token: String,
        refresh_token: String,
        credential_authorizations: &[CredentialAuthorization],
    ) -> TokenResponse {
        TokenResponse::new(
            access_token,
            "DPoP".to_owned(),
            ACCESS_TOKEN_EXPIRES_IN_SECONDS,
            credential_authorizations
                .iter()
                .map(|authorization| authorization.response_detail(&self.credential_issuer))
                .collect(),
        )
        .with_refresh_token(refresh_token)
    }
}

fn authorize_selector(
    record: &AccessTokenRecord,
    selector: &CredentialSelector,
) -> OAuthHttpResult<CredentialAuthorizationDecision> {
    let requested_authorization = match CredentialAuthorization::from_selector(selector) {
        Ok(value) => value,
        Err(CredentialSelectorResolutionError::UnknownConfiguration) => {
            return Ok(CredentialAuthorizationDecision::UnknownCredentialConfiguration);
        }
        Err(CredentialSelectorResolutionError::UnknownIdentifier) => {
            return Ok(CredentialAuthorizationDecision::UnknownCredentialIdentifier);
        }
    };
    if record
        .credential_authorizations
        .iter()
        .any(|authorization| authorization == &requested_authorization)
    {
        let context = openid4vci_issuer::IssuanceAuthorization::new(
            requested_authorization.configuration_id().to_owned(),
            record.client_subject.clone(),
            opaque_token_digest(&record.client_subject),
        )
        .and_then(|authorization| authorization.with_client_id(record.client_subject.clone()))
        .map_err(|_| OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest))?;
        Ok(CredentialAuthorizationDecision::Authorized(context))
    } else {
        Ok(CredentialAuthorizationDecision::InsufficientAuthorization)
    }
}

fn code_binding(record: &CodeRecord) -> CodeBinding<'_> {
    CodeBinding {
        client: CodeClient {
            id: &record.client_id,
            subject: &record.client_subject,
            instance: &record.client_instance_key_thumbprint,
        },
        challenge: &record.code_challenge,
    }
}

pub(super) fn derive_s256_challenge(verifier: &str) -> OAuthHttpResult<PkceChallenge> {
    let verifier = PkceVerifier::new(SecretString::new(verifier.to_owned().into_boxed_str()))
        .map_err(|_| OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant))?;
    Ok(verifier.challenge())
}

pub(super) fn validate_refresh_client_binding(
    parameters: &OAuthParameters,
    client: &AuthenticatedClient,
    record: &RefreshTokenRecord,
) -> OAuthHttpResult<()> {
    if client.subject != record.client_subject
        || client.instance_key_thumbprint != record.client_instance_key_thumbprint
        || parameters
            .get("client_id")
            .is_some_and(|client_id| client_id != &record.client_id)
    {
        return Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant));
    }
    Ok(())
}

fn access_record(
    mut proof_jkt: Zeroizing<String>,
    client_subject: &str,
    credential_authorizations: &[CredentialAuthorization],
) -> OAuthHttpResult<AccessTokenRecord> {
    Ok(AccessTokenRecord {
        expires_at: expires_after(ACCESS_TOKEN_EXPIRES_IN_SECONDS)?,
        dpop_jkt: std::mem::take(&mut *proof_jkt),
        client_subject: client_subject.to_owned(),
        credential_authorizations: credential_authorizations.to_vec(),
    })
}

fn expires_after(lifetime: u64) -> OAuthHttpResult<u64> {
    ExampleOAuthAuthorizationServer::now_unix_seconds()?
        .checked_add(lifetime)
        .ok_or(OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest))
}
