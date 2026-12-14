// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reads the code and token indexes at a quiescent replay boundary.

use openid4vci_http::OAuthHttpResult;
use serde::Deserialize;

use super::{opaque_token_digest, CodeState, TokenFamilyStore};

pub(in crate::example) struct CodeStoreSnapshot {
    pub(in crate::example) code_records: usize,
    pub(in crate::example) available_expiry: Option<u64>,
    pub(in crate::example) access_tokens: usize,
    pub(in crate::example) refresh_tokens: usize,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(in crate::example) enum CodeSlot {
    Absent,
    Available,
    Claimed,
    Published,
    Revoked,
}

pub(in crate::example) struct TokenFamilySnapshot {
    pub(in crate::example) slots: [CodeSlot; 2],
    pub(in crate::example) access_entries: usize,
    pub(in crate::example) refresh_entries: usize,
}

impl TokenFamilyStore {
    pub(in crate::example) fn code_store_snapshot(&self) -> OAuthHttpResult<CodeStoreSnapshot> {
        let records = self.lock()?;
        let available_expiry = records.codes.values().find_map(|state| match state {
            CodeState::Available(record) => Some(record.expires_at),
            _ => None,
        });
        Ok(CodeStoreSnapshot {
            code_records: records.codes.len(),
            available_expiry,
            access_tokens: records.access.len(),
            refresh_tokens: records.refresh.len(),
        })
    }

    pub(in crate::example) fn token_family_snapshot(
        &self,
        codes: [&str; 2],
    ) -> OAuthHttpResult<TokenFamilySnapshot> {
        let digests = codes.map(opaque_token_digest);
        let records = self.lock()?;
        Ok(TokenFamilySnapshot {
            slots: digests.map(|digest| match records.codes.get(&digest) {
                None => CodeSlot::Absent,
                Some(CodeState::Available(_)) => CodeSlot::Available,
                Some(CodeState::Claimed { .. }) => CodeSlot::Claimed,
                Some(CodeState::Published(_)) => CodeSlot::Published,
                Some(CodeState::Revoked { .. }) => CodeSlot::Revoked,
            }),
            access_entries: records.access.len(),
            refresh_entries: records.refresh.len(),
        })
    }
}
