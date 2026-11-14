// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serializes authorization-code claims, token publication, and family revocation.

use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use openid4vci_http::{OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult};

use super::store_authorization_state::{
    opaque_token_digest, AccessTokenRecord, CodeRecord, ExampleOAuthAuthorizationServer,
    RefreshTokenRecord,
};

type Digest = [u8; 32];

#[derive(Default)]
pub(super) struct TokenFamilyStore {
    records: Mutex<Records>,
}

#[derive(Default)]
struct Records {
    codes: HashMap<Digest, CodeState>,
    access: HashMap<Digest, AccessTokenRecord>,
    refresh: HashMap<Digest, RefreshGrant>,
}

enum CodeState {
    Available(Box<CodeRecord>),
    Claimed,
    Published(PublishedFamily),
    Revoked,
}

struct PublishedFamily {
    access: HashSet<Digest>,
    refresh: Digest,
}

pub(super) struct ClaimedCode {
    digest: Digest,
    pub(super) record: CodeRecord,
}

#[derive(Clone)]
pub(super) struct RefreshGrant {
    code: Digest,
    pub(super) record: RefreshTokenRecord,
}

impl TokenFamilyStore {
    pub(super) fn insert_code(&self, code: &str, record: CodeRecord) -> OAuthHttpResult<()> {
        let digest = opaque_token_digest(code);
        match self.lock()?.codes.entry(digest) {
            Entry::Vacant(entry) => {
                entry.insert(CodeState::Available(Box::new(record)));
                Ok(())
            }
            Entry::Occupied(_) => Err(store_error()),
        }
    }

    pub(super) fn take_code(&self, code: &str) -> OAuthHttpResult<ClaimedCode> {
        let digest = opaque_token_digest(code);
        let mut records = self.lock()?;
        let state = records.codes.get_mut(&digest).ok_or_else(invalid_grant)?;
        match std::mem::replace(state, CodeState::Revoked) {
            CodeState::Available(record) => {
                *state = CodeState::Claimed;
                Ok(ClaimedCode {
                    digest,
                    record: *record,
                })
            }
            CodeState::Published(family) => {
                // Take and revoke under the publication lock. Removing every
                // index entry also drops and clears the stored token context.
                records.refresh.remove(&family.refresh);
                for access in family.access {
                    records.access.remove(&access);
                }
                Err(invalid_grant())
            }
            // An unfinished exchange sees the tombstone at publication, even
            // when the replay arrives before there are any tokens to remove.
            CodeState::Claimed | CodeState::Revoked => Err(invalid_grant()),
        }
    }

    pub(super) fn publish_pair(
        &self,
        claim: &ClaimedCode,
        access_token: &str,
        access: AccessTokenRecord,
        refresh_token: &str,
        refresh: RefreshTokenRecord,
    ) -> OAuthHttpResult<()> {
        let code = claim.digest;
        let access_digest = opaque_token_digest(access_token);
        let refresh_digest = opaque_token_digest(refresh_token);
        let mut records = self.lock()?;
        let Records {
            codes,
            access: access_tokens,
            refresh: refresh_tokens,
        } = &mut *records;
        let state = codes.get_mut(&code).ok_or_else(invalid_grant)?;
        if !matches!(state, CodeState::Claimed) {
            return Err(invalid_grant());
        }
        if access_tokens.contains_key(&access_digest)
            || refresh_tokens.contains_key(&refresh_digest)
        {
            return Err(store_error());
        }
        access_tokens.insert(access_digest, access);
        refresh_tokens.insert(
            refresh_digest,
            RefreshGrant {
                code,
                record: refresh,
            },
        );
        *state = CodeState::Published(PublishedFamily {
            access: HashSet::from([access_digest]),
            refresh: refresh_digest,
        });
        Ok(())
    }

    pub(super) fn load_refresh(&self, refresh_token: &str) -> OAuthHttpResult<RefreshGrant> {
        let digest = opaque_token_digest(refresh_token);
        let records = self.lock()?;
        Ok(records.live_refresh(&digest)?.clone())
    }

    pub(super) fn publish_refresh(
        &self,
        presented: &str,
        grant: &RefreshGrant,
        access_token: &str,
        access: AccessTokenRecord,
    ) -> OAuthHttpResult<()> {
        let refresh_digest = opaque_token_digest(presented);
        let access_digest = opaque_token_digest(access_token);
        let mut records = self.lock()?;
        // The earlier refresh lookup only authorizes proof verification. A
        // concurrent replay or expiry can invalidate it before publication.
        let code = records.live_refresh(&refresh_digest)?.code;
        if code != grant.code {
            return Err(invalid_grant());
        }
        let Records {
            codes,
            access: access_tokens,
            ..
        } = &mut *records;
        let Some(CodeState::Published(family)) = codes.get_mut(&code) else {
            return Err(invalid_grant());
        };
        let Entry::Vacant(entry) = access_tokens.entry(access_digest) else {
            return Err(store_error());
        };
        family.access.insert(access_digest);
        entry.insert(access);
        Ok(())
    }

    pub(super) fn with_access<T>(
        &self,
        access_token: &str,
        use_record: impl FnOnce(&AccessTokenRecord) -> OAuthHttpResult<T>,
    ) -> OAuthHttpResult<T> {
        let digest = opaque_token_digest(access_token);
        let records = self.lock()?;
        let record = records.access.get(&digest).ok_or_else(invalid_access)?;
        if ExampleOAuthAuthorizationServer::now_unix_seconds()? >= record.expires_at {
            return Err(invalid_access());
        }
        use_record(record)
    }

    fn lock(&self) -> OAuthHttpResult<MutexGuard<'_, Records>> {
        self.records.lock().map_err(|_| store_error())
    }
}

impl Records {
    fn live_refresh(&self, digest: &Digest) -> OAuthHttpResult<&RefreshGrant> {
        let refresh = self.refresh.get(digest).ok_or_else(invalid_grant)?;
        if ExampleOAuthAuthorizationServer::now_unix_seconds()? >= refresh.record.expires_at {
            return Err(invalid_grant());
        }
        Ok(refresh)
    }
}

fn invalid_access() -> OAuthHttpError {
    OAuthHttpError::new(OAuthHttpErrorReason::InvalidDpopProof)
}

fn invalid_grant() -> OAuthHttpError {
    OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant)
}

fn store_error() -> OAuthHttpError {
    OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest)
}
