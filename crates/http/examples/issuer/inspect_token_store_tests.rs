// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reads the code and token indexes at a quiescent replay boundary.

use openid4vci_http::OAuthHttpResult;

use super::{CodeState, TokenFamilyStore};

pub(in crate::example) struct CodeStoreSnapshot {
    pub(in crate::example) code_records: usize,
    pub(in crate::example) available_expiry: Option<u64>,
    pub(in crate::example) access_tokens: usize,
    pub(in crate::example) refresh_tokens: usize,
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
}
