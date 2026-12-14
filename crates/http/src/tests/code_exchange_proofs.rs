// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use super::validate_code_exchange::{
    dispatch_code_exchange, CodeBinding, CodeClient, CodeExchangeRequest,
};
use super::{OAuthHttpError, OAuthHttpErrorReason};

#[derive(Clone, Copy, kani::Arbitrary)]
enum DeclaredClient {
    Omitted,
    Matching,
    Different,
}

#[derive(Clone, Copy, kani::Arbitrary)]
enum Verifier {
    Missing,
    Blank,
    Malformed,
    WrongChallenge,
    MatchingChallenge,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Begin,
    Take,
    Verify,
    Issue,
}

const RECORD: u8 = 1;
const TOKEN: u8 = 2;

fn invalid_grant() -> OAuthHttpError {
    OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant)
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(
    zeroize::optimization_barrier,
    crate::proof_support::omit_assembly_optimization_barrier
)]
fn oauth_code_issuance_requires_live_code_bound_client_and_matching_pkce() {
    let available: bool = kani::any();
    let subject_matches: bool = kani::any();
    let instance_matches: bool = kani::any();
    let alternate_challenge: bool = kani::any();
    let declared: DeclaredClient = kani::any();
    let verifier: Verifier = kani::any();
    let stored_challenge = if alternate_challenge { "b" } else { "a" };
    let wrong_challenge = if alternate_challenge { "a" } else { "b" };
    let request = CodeExchangeRequest {
        verifier: match verifier {
            Verifier::Missing => None,
            Verifier::Blank => Some(" \t"),
            Verifier::Malformed => Some("!"),
            Verifier::WrongChallenge => Some("v"),
            Verifier::MatchingChallenge => Some("w"),
        },
        declared_id: match declared {
            DeclaredClient::Omitted => None,
            DeclaredClient::Matching => Some("c"),
            DeclaredClient::Different => Some("d"),
        },
        attested_client_id: if subject_matches { "s" } else { "t" },
        instance: if instance_matches { "i" } else { "j" },
    };
    let stage = Cell::new(Stage::Begin);
    let result = dispatch_code_exchange(
        request,
        || {
            assert!(stage.replace(Stage::Take) == Stage::Begin);
            if available {
                Ok(RECORD)
            } else {
                Err(invalid_grant())
            }
        },
        |record| {
            assert!(*record == RECORD);
            CodeBinding {
                client: CodeClient {
                    id: "c",
                    attested_client_id: "s",
                    instance: "i",
                },
                challenge: stored_challenge,
            }
        },
        |presented, challenge| {
            assert!(stage.replace(Stage::Verify) == Stage::Take);
            let derived = match presented {
                "w" => stored_challenge,
                "v" => wrong_challenge,
                _ => return Err(invalid_grant()),
            };
            if derived == challenge {
                Ok(())
            } else {
                Err(invalid_grant())
            }
        },
        |record| {
            assert!(stage.replace(Stage::Issue) == Stage::Verify);
            assert!(record == RECORD);
            Ok(TOKEN)
        },
    );

    let presented = !matches!(verifier, Verifier::Missing | Verifier::Blank);
    let bound =
        subject_matches && instance_matches && !matches!(declared, DeclaredClient::Different);
    let issued = presented && available && bound && matches!(verifier, Verifier::MatchingChallenge);
    let expected_stage = if issued {
        Stage::Issue
    } else if presented && available && bound {
        Stage::Verify
    } else if presented {
        Stage::Take
    } else {
        Stage::Begin
    };
    assert!(stage.get() == expected_stage);
    assert!(
        result
            == if issued {
                Ok(TOKEN)
            } else {
                Err(invalid_grant())
            }
    );
    kani::cover!(result == Ok(TOKEN));
    kani::cover!(stage.get() == Stage::Verify && matches!(verifier, Verifier::WrongChallenge));
}
