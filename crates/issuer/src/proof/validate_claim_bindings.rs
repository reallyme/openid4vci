// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validates the request bindings carried by a parsed JWT key proof.

use crate::error::{IssuerError, IssuerResult, IssuerStatus};

use super::process::{MAX_PROOF_AGE_SECONDS, MAX_PROOF_FUTURE_SKEW_SECONDS};
use super::verify::ProofVerificationContext;

pub(super) fn validate_proof_claim_bindings(
    issued_at: i64,
    audience: Option<&str>,
    client: Option<&str>,
    nonce: Option<&str>,
    context: &ProofVerificationContext,
) -> IssuerResult<()> {
    let earliest = context
        .current_time
        .checked_sub(MAX_PROOF_AGE_SECONDS)
        .ok_or(IssuerError::new(IssuerStatus::InvalidProof))?;
    let latest = context
        .current_time
        .checked_add(MAX_PROOF_FUTURE_SKEW_SECONDS)
        .ok_or(IssuerError::new(IssuerStatus::InvalidProof))?;
    if issued_at < earliest || issued_at > latest {
        return Err(IssuerError::new(IssuerStatus::InvalidProof));
    }
    if context.nonce_required && nonce.is_none() {
        return Err(IssuerError::new(IssuerStatus::InvalidNonce));
    }
    if audience != Some(context.credential_issuer.as_str()) {
        return Err(IssuerError::new(IssuerStatus::InvalidProof));
    }
    if let Some(client) = client {
        if context.client_id.as_deref() != Some(client) {
            return Err(IssuerError::new(IssuerStatus::InvalidProof));
        }
    }
    Ok(())
}
