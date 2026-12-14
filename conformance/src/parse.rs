// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Conformance vector parsing.

use std::collections::BTreeSet;

use openid4vci_proto_codec::json_to_proto;

use crate::error::{ConformanceError, ConformanceResult};
use crate::vector::{
    ConformanceFixtureVersion, ConformanceTarget, ConformanceVectorSet, ExpectedResult,
};

/// Parses a versioned conformance vector catalog from bounded ProtoJSON.
pub fn parse_vectors(json: &str) -> ConformanceResult<ConformanceVectorSet> {
    let suite: ConformanceVectorSet =
        json_to_proto(json).map_err(|_| ConformanceError::InvalidJson)?;
    if suite.contract_version.as_known() != Some(ConformanceFixtureVersion::V1)
        || suite.cases.is_empty()
    {
        return Err(ConformanceError::InvalidFixtureContract);
    }
    let mut identifiers = BTreeSet::new();
    for case in &suite.cases {
        if case.id.is_empty()
            || case.spec_section.is_empty()
            || !identifiers.insert(case.id.as_str())
            || !matches!(
                case.expected.as_known(),
                Some(ExpectedResult::Accept | ExpectedResult::Reject)
            )
        {
            return Err(ConformanceError::InvalidFixtureContract);
        }
        if matches!(
            case.target.as_known(),
            None | Some(ConformanceTarget::Unspecified)
        ) {
            return Err(ConformanceError::UnknownTarget);
        }
    }
    Ok(suite)
}
