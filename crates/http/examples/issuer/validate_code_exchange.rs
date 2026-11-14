// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Binds a code exchange to the stored client and PKCE challenge before issuance.

use reallyme_openid_oauth::PkceChallenge;

use super::{OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult};

pub(super) struct CodeClient<'a> {
    pub(super) id: &'a str,
    pub(super) subject: &'a str,
    pub(super) instance: &'a str,
}

pub(super) struct CodeBinding<'a> {
    pub(super) client: CodeClient<'a>,
    pub(super) challenge: &'a str,
}

pub(super) struct CodeExchangeRequest<'a> {
    pub(super) verifier: Option<&'a str>,
    pub(super) declared_id: Option<&'a str>,
    pub(super) subject: &'a str,
    pub(super) instance: &'a str,
}

impl CodeClient<'_> {
    fn validate(
        &self,
        declared_id: Option<&str>,
        subject: &str,
        instance: &str,
    ) -> OAuthHttpResult<()> {
        if subject != self.subject
            || instance != self.instance
            || declared_id.is_some_and(|id| id != self.id)
        {
            return Err(invalid_grant());
        }
        Ok(())
    }
}

pub(super) fn dispatch_code_exchange<Code, Token>(
    request: CodeExchangeRequest<'_>,
    take_live_code: impl FnOnce() -> OAuthHttpResult<Code>,
    binding: impl FnOnce(&Code) -> CodeBinding<'_>,
    derive_challenge: impl FnOnce(&str) -> OAuthHttpResult<PkceChallenge>,
    issue: impl FnOnce(Code) -> OAuthHttpResult<Token>,
) -> OAuthHttpResult<Token> {
    let verifier = request
        .verifier
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(invalid_grant)?;
    let code = take_live_code()?;
    let binding = binding(&code);
    binding
        .client
        .validate(request.declared_id, request.subject, request.instance)?;
    if derive_challenge(verifier)?.code_challenge != binding.challenge {
        return Err(invalid_grant());
    }
    issue(code)
}

fn invalid_grant() -> OAuthHttpError {
    OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant)
}
