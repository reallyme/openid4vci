// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Parse bounded key-attestation resistance vocabulary.

use crate::error::AttestationResult;
use crate::model::AttackPotentialResistance;

pub(super) fn parse_resistance_values(
    values: Option<Vec<String>>,
) -> AttestationResult<Option<Vec<AttackPotentialResistance>>> {
    let Some(values) = values else {
        return Ok(None);
    };
    let mut parsed = Vec::with_capacity(values.len());
    for value in values {
        parsed.push(AttackPotentialResistance::parse(value)?);
    }
    Ok(Some(parsed))
}
