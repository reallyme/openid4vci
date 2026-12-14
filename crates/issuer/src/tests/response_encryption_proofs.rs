// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded checks for response-encryption validation and key propagation.

use std::cell::Cell;

use crate::endpoint::{
    dispatch_credential_issuance, dispatch_response_encryption, ResponseEncryptionPolicy,
};
use crate::{IssuerError, IssuerStatus};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Start,
    Validated,
    NonceConsumed,
    Responded,
    Encoded,
}

#[kani::proof]
fn transport_and_parameter_validation_precede_nonce_consumption() {
    let parameters = kani::any::<u8>();
    let supplied: bool = kani::any();
    let decrypted: bool = kani::any();
    let request_encryption_required: bool = kani::any();
    let response_encryption_required: bool = kani::any();
    let parameters_valid: bool = kani::any();
    let stage = Cell::new(Stage::Start);
    let result = dispatch_response_encryption(
        supplied.then_some(&parameters),
        ResponseEncryptionPolicy {
            request_encryption_required,
            request_was_decrypted: decrypted,
            response_encryption_required,
        },
        |current| {
            assert!(std::ptr::eq(current, &parameters));
            assert!(stage.replace(Stage::Validated) == Stage::Start);
            if !parameters_valid {
                return Err(IssuerError::new(IssuerStatus::InvalidEncryptionParameters));
            }
            Ok(())
        },
        || {
            dispatch_credential_issuance(
                Ok(()),
                |_| {
                    let expected = if supplied {
                        Stage::Validated
                    } else {
                        Stage::Start
                    };
                    assert!(stage.replace(Stage::NonceConsumed) == expected);
                    Ok(())
                },
                |_| {
                    assert!(stage.replace(Stage::Responded) == Stage::NonceConsumed);
                    Ok(())
                },
            )
        },
        |_, encryption| {
            assert!(stage.replace(Stage::Encoded) == Stage::Responded);
            assert!(encryption.is_some() == supplied);
            if let Some(encryption) = encryption {
                assert!(std::ptr::eq(encryption, &parameters));
            }
            Ok(())
        },
    );
    let transport_rejected = (request_encryption_required || supplied) && !decrypted;
    if transport_rejected || (response_encryption_required && !supplied) {
        assert!(stage.get() == Stage::Start);
        assert!(result.err().map(|error| error.status()) == Some(IssuerStatus::EncryptionRequired));
    } else if supplied && !parameters_valid {
        assert!(stage.get() == Stage::Validated);
        assert!(
            result.err().map(|error| error.status())
                == Some(IssuerStatus::InvalidEncryptionParameters)
        );
    } else {
        assert!(stage.get() == Stage::Encoded);
        assert!(result.is_ok());
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn deferred_responses_use_only_their_poll_key_after_validation() {
    let keys: [u8; 2] = kani::any();
    let parameters_valid: [bool; 2] = kani::any();
    let resolution_accepted: [bool; 2] = kani::any();
    let pending: [bool; 2] = kani::any();
    for (poll, key) in keys.iter().enumerate() {
        let stage = Cell::new(Stage::Start);
        let result = dispatch_response_encryption(
            Some(key),
            ResponseEncryptionPolicy {
                request_encryption_required: true,
                request_was_decrypted: true,
                response_encryption_required: true,
            },
            |parameters| {
                assert!(std::ptr::eq(parameters, key));
                assert!(stage.replace(Stage::Validated) == Stage::Start);
                if !parameters_valid[poll] {
                    return Err(IssuerError::new(IssuerStatus::InvalidEncryptionParameters));
                }
                Ok(())
            },
            || {
                assert!(stage.replace(Stage::Responded) == Stage::Validated);
                if !resolution_accepted[poll] {
                    return Err(IssuerError::new(IssuerStatus::InvalidTransaction));
                }
                Ok(pending[poll])
            },
            |pending_response, encryption| {
                assert!(stage.replace(Stage::Encoded) == Stage::Responded);
                assert!(encryption.is_some_and(|parameters| std::ptr::eq(parameters, key)));
                Ok((pending_response, encryption.copied()))
            },
        );
        if !parameters_valid[poll] {
            assert!(stage.get() == Stage::Validated);
            assert!(
                result.err().map(|error| error.status())
                    == Some(IssuerStatus::InvalidEncryptionParameters)
            );
        } else if !resolution_accepted[poll] {
            assert!(stage.get() == Stage::Responded);
            assert!(
                result.err().map(|error| error.status()) == Some(IssuerStatus::InvalidTransaction)
            );
        } else {
            assert!(stage.get() == Stage::Encoded);
            assert!(result == Ok((pending[poll], Some(*key))));
        }
    }
}
