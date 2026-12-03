// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::cell::Cell;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use openid4vci_types::ProblemDetails;
use zeroize::Zeroizing;

use crate::serve_oauth::{OAuthHttpError, OAuthHttpErrorReason};
use crate::validate_http_security::HttpSecurityError;

use super::dispatch_protected_request::{dispatch_protected_request, ProtectedDispatchError};

const TOKEN: &str = "t";
const HEADER_FAILURE: u16 = 401;
const DPOP_FAILURE: u16 = 400;
const BODY_FAILURE: u16 = 413;

#[derive(Clone, Copy, kani::Arbitrary)]
enum Security {
    Accepted,
    InvalidHeader,
    InvalidToken,
    InvalidDpop,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Security,
    Read,
    Authorize,
    Execute,
}

const fn problem(status: u16) -> ProblemDetails {
    ProblemDetails {
        type_url: String::new(),
        title: String::new(),
        status,
        instance: None,
        error: None,
    }
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(
    zeroize::optimization_barrier,
    crate::proof_support::omit_assembly_optimization_barrier
)]
fn notification_and_deferred_dispatch_require_security_and_authorization() {
    let security: Security = kani::any();
    let valid_body: bool = kani::any();
    let authorized: bool = kani::any();
    let request_id: u8 = kani::any();
    let authorization: u8 = kani::any();
    let stage = Cell::new(Stage::Security);

    let result = match security {
        Security::Accepted => Ok(Zeroizing::new(TOKEN.to_owned())),
        Security::InvalidHeader => Err(problem(HEADER_FAILURE).into()),
        Security::InvalidToken => Err(HttpSecurityError::InvalidAccessToken),
        Security::InvalidDpop => Err(problem(DPOP_FAILURE).into()),
    };
    let mut dispatch = pin!(dispatch_protected_request(
        result,
        async {
            assert!(stage.replace(Stage::Read) == Stage::Security);
            if valid_body {
                Ok(request_id)
            } else {
                Err(problem(BODY_FAILURE))
            }
        },
        |token, &id| {
            assert!(stage.replace(Stage::Authorize) == Stage::Read);
            assert!(token == TOKEN && id == request_id);
            if authorized {
                Ok(authorization)
            } else {
                Err(OAuthHttpError::new(
                    OAuthHttpErrorReason::InsufficientAuthorization,
                ))
            }
        },
        |grant, id| {
            assert!(stage.replace(Stage::Execute) == Stage::Authorize);
            assert!(grant == authorization && id == request_id);
            Ok(())
        },
    ));
    let result = dispatch
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    match security {
        Security::InvalidHeader | Security::InvalidDpop => {
            let status = if matches!(security, Security::InvalidHeader) {
                HEADER_FAILURE
            } else {
                DPOP_FAILURE
            };
            assert!(
                matches!(result, Poll::Ready(Err(ProtectedDispatchError::Security(HttpSecurityError::Policy(problem)))) if problem.status == status)
            );
            assert!(stage.get() == Stage::Security);
        }
        Security::InvalidToken => {
            assert!(matches!(
                result,
                Poll::Ready(Err(ProtectedDispatchError::Security(
                    HttpSecurityError::InvalidAccessToken
                )))
            ));
            assert!(stage.get() == Stage::Security);
        }
        Security::Accepted if !valid_body => {
            assert!(
                matches!(result, Poll::Ready(Err(ProtectedDispatchError::Request(problem))) if problem.status == BODY_FAILURE)
            );
            assert!(stage.get() == Stage::Read);
        }
        Security::Accepted if !authorized => {
            assert!(
                matches!(result, Poll::Ready(Err(ProtectedDispatchError::Authorization(error))) if error.reason == OAuthHttpErrorReason::InsufficientAuthorization)
            );
            assert!(stage.get() == Stage::Authorize);
        }
        Security::Accepted => {
            assert!(matches!(result, Poll::Ready(Ok(()))));
            assert!(stage.get() == Stage::Execute);
        }
    }
}
