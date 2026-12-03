// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checks the HTTP Credential Endpoint's production sequencing with bounded
//! inputs and symbolic provider results.

use std::cell::Cell;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use openid4vci_issuer::IssuanceAuthorization;
use openid4vci_types::ProblemDetails;
use zeroize::Zeroizing;

use crate::serve_oauth::{OAuthHttpError, OAuthHttpErrorReason};
use crate::validate_access_token::{CredentialAuthorizationDecision, ValidatedAccessToken};
use crate::validate_http_security::{validate_resource_token_binding, HttpSecurityError};

use super::dispatch_credential_request::{dispatch_credential_request, CredentialDispatchError};

#[derive(Clone, Copy, kani::Arbitrary)]
enum SelectorOutcome {
    Approved,
    UnknownConfiguration,
    UnknownIdentifier,
    InsufficientAuthorization,
    ValidatorError,
}

#[derive(Clone, Copy, kani::Arbitrary)]
enum SecurityOutcome {
    Accepted,
    InvalidToken,
    InvalidDpop,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Issued,
    InvalidToken,
    InvalidDpop,
    InvalidRequest,
    UnknownConfiguration,
    UnknownIdentifier,
    InsufficientAuthorization,
    ValidatorError,
}

// Distinct status markers track error forwarding without bringing HTTP error
// rendering or its string allocations into the dispatch proof.
const DPOP_FAILURE: u16 = 400;
const BODY_FAILURE: u16 = 413;

const fn problem(status: u16) -> ProblemDetails {
    ProblemDetails {
        type_url: String::new(),
        title: String::new(),
        status,
        instance: None,
        error: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Security,
    Read,
    Authorize,
    Configuration,
    Issue,
}

const TOKEN: &str = "t";
const CONFIRMATION: &str = "j";
const CONFIGURATION: &str = "c";
const SUBJECT: &str = "s";

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(
    zeroize::optimization_barrier,
    crate::proof_support::omit_assembly_optimization_barrier
)]
fn dpop_policy_requires_valid_token_and_matching_sender_constraint() {
    let token_accepted: bool = kani::any();
    let dpop_required: bool = kani::any();
    let sender_constrained: bool = kani::any();
    let dpop_accepted: bool = kani::any();
    let token = if token_accepted {
        let thumbprint = sender_constrained.then(|| CONFIRMATION.to_owned());
        ValidatedAccessToken::new("w".to_owned(), thumbprint)
    } else {
        Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant))
    };
    let dpop_checked = Cell::new(false);
    let security = validate_resource_token_binding(token, dpop_required, |confirmed| {
        assert!(!dpop_checked.replace(true));
        assert!(confirmed == CONFIRMATION);
        if dpop_accepted {
            Ok(())
        } else {
            Err(problem(DPOP_FAILURE).into())
        }
    });
    assert!(dpop_checked.get() == (token_accepted && dpop_required && sender_constrained));
    if !token_accepted || dpop_required != sender_constrained {
        assert!(matches!(
            security,
            Err(HttpSecurityError::InvalidAccessToken)
        ));
    } else if dpop_required && !dpop_accepted {
        assert!(
            matches!(security, Err(HttpSecurityError::Policy(problem)) if problem.status == DPOP_FAILURE)
        );
    } else {
        assert!(security.is_ok());
    }
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(
    zeroize::optimization_barrier,
    crate::proof_support::omit_assembly_optimization_barrier
)]
fn protected_credential_dispatch_requires_every_security_decision() {
    let security_outcome: SecurityOutcome = kani::any();
    let request_accepted: bool = kani::any();
    let selector_outcome: SelectorOutcome = kani::any();
    let config_exists: bool = kani::any();
    let security = match security_outcome {
        SecurityOutcome::Accepted => Ok(Zeroizing::new(TOKEN.to_owned())),
        SecurityOutcome::InvalidToken => Err(HttpSecurityError::InvalidAccessToken),
        SecurityOutcome::InvalidDpop => Err(problem(DPOP_FAILURE).into()),
    };
    let stage = Cell::new(Stage::Security);
    let dispatch = dispatch_credential_request(
        security,
        async {
            assert!(stage.replace(Stage::Read) == Stage::Security);
            if request_accepted {
                Ok(())
            } else {
                Err(problem(BODY_FAILURE))
            }
        },
        |access_token, &()| {
            assert!(stage.replace(Stage::Authorize) == Stage::Read);
            assert!(access_token == TOKEN);
            match selector_outcome {
                SelectorOutcome::Approved => {
                    let authorization = IssuanceAuthorization::new(
                        CONFIGURATION.to_owned(),
                        SUBJECT.to_owned(),
                        [0; 32],
                    )
                    .map_err(|_| OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest))?;
                    Ok(CredentialAuthorizationDecision::Authorized(authorization))
                }
                SelectorOutcome::UnknownConfiguration => {
                    Ok(CredentialAuthorizationDecision::UnknownCredentialConfiguration)
                }
                SelectorOutcome::UnknownIdentifier => {
                    Ok(CredentialAuthorizationDecision::UnknownCredentialIdentifier)
                }
                SelectorOutcome::InsufficientAuthorization => {
                    Ok(CredentialAuthorizationDecision::InsufficientAuthorization)
                }
                SelectorOutcome::ValidatorError => {
                    Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidClient).into())
                }
            }
        },
        |configuration_id| {
            assert!(stage.replace(Stage::Configuration) == Stage::Authorize);
            assert!(configuration_id == CONFIGURATION);
            config_exists.then_some(())
        },
        |authorization, &(), ()| {
            assert!(stage.replace(Stage::Issue) == Stage::Configuration);
            assert!(authorization.subject_handle() == SUBJECT);
            Ok(())
        },
    );
    // The body reader used by this harness completes on its first poll. This
    // exercises the production future without depending on a runtime or socket.
    let mut dispatch = pin!(dispatch);
    let result = dispatch
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    let outcome = match result {
        Poll::Ready(Ok(())) => Outcome::Issued,
        Poll::Ready(Err(CredentialDispatchError::Security(
            HttpSecurityError::InvalidAccessToken,
        ))) => Outcome::InvalidToken,
        Poll::Ready(Err(CredentialDispatchError::Security(HttpSecurityError::Policy(problem))))
            if problem.status == DPOP_FAILURE =>
        {
            Outcome::InvalidDpop
        }
        Poll::Ready(Err(CredentialDispatchError::Credential(problem)))
            if problem.status == BODY_FAILURE =>
        {
            Outcome::InvalidRequest
        }
        Poll::Ready(Err(CredentialDispatchError::UnknownConfiguration)) => {
            Outcome::UnknownConfiguration
        }
        Poll::Ready(Err(CredentialDispatchError::UnknownIdentifier)) => Outcome::UnknownIdentifier,
        Poll::Ready(Err(CredentialDispatchError::InsufficientAuthorization)) => {
            Outcome::InsufficientAuthorization
        }
        Poll::Ready(Err(CredentialDispatchError::Authorization(error)))
            if error.reason == OAuthHttpErrorReason::InvalidClient =>
        {
            Outcome::ValidatorError
        }
        _ => {
            assert!(false, "unexpected HTTP credential dispatch result");
            return;
        }
    };

    let (expected, last_stage) = match security_outcome {
        SecurityOutcome::InvalidToken => (Outcome::InvalidToken, Stage::Security),
        SecurityOutcome::InvalidDpop => (Outcome::InvalidDpop, Stage::Security),
        SecurityOutcome::Accepted if !request_accepted => (Outcome::InvalidRequest, Stage::Read),
        SecurityOutcome::Accepted => match selector_outcome {
            SelectorOutcome::Approved if config_exists => (Outcome::Issued, Stage::Issue),
            SelectorOutcome::Approved => (Outcome::UnknownConfiguration, Stage::Configuration),
            SelectorOutcome::UnknownConfiguration => {
                (Outcome::UnknownConfiguration, Stage::Authorize)
            }
            SelectorOutcome::UnknownIdentifier => (Outcome::UnknownIdentifier, Stage::Authorize),
            SelectorOutcome::InsufficientAuthorization => {
                (Outcome::InsufficientAuthorization, Stage::Authorize)
            }
            SelectorOutcome::ValidatorError => (Outcome::ValidatorError, Stage::Authorize),
        },
    };
    assert!(outcome == expected);
    assert!(stage.get() == last_stage);
}
