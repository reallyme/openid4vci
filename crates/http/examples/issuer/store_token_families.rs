// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serializes authorization-code claims, token publication, revocation, and cleanup.

use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use openid4vci_http::{Clock, OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult, SystemClock};

use super::store_authorization_state::{
    opaque_token_digest, AccessTokenRecord, CodeRecord, RefreshTokenRecord,
};

type Digest = [u8; 32];

pub(super) const CLAIM_PUBLICATION_WINDOW_SECONDS: u64 = 60;

pub(super) struct TokenFamilyStore {
    records: Mutex<Records>,
    clock: Arc<dyn Clock>,
}

#[derive(Default)]
struct Records {
    codes: HashMap<Digest, CodeState>,
    access: HashMap<Digest, AccessTokenRecord>,
    refresh: HashMap<Digest, RefreshGrant>,
    last_observed_time: u64,
}

enum CodeState {
    Available(Box<CodeRecord>),
    Claimed {
        owner: Weak<FamilyIdentity>,
        publish_before: u64,
    },
    Published(PublishedFamily),
    Revoked {
        retain_until: u64,
    },
}

// A fresh allocation identifies each claim even if the same digest is
// registered again after collection. Only the live claim can publish its pair.
struct FamilyIdentity;

struct PublishedFamily {
    access: HashSet<Digest>,
    refresh: Digest,
    retain_until: u64,
}

pub(super) struct ClaimedCode {
    digest: Digest,
    family: Arc<FamilyIdentity>,
    pub(super) record: CodeRecord,
}

#[derive(Clone)]
pub(super) struct RefreshGrant {
    code: Digest,
    family: Arc<FamilyIdentity>,
    pub(super) record: RefreshTokenRecord,
}

impl Default for TokenFamilyStore {
    fn default() -> Self {
        Self::new(Arc::new(SystemClock))
    }
}

impl TokenFamilyStore {
    pub(super) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            records: Mutex::new(Records::default()),
            clock,
        }
    }

    pub(super) fn now(&self) -> OAuthHttpResult<u64> {
        self.lock()?.observe_time(self.clock.as_ref())
    }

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
        let now = records.observe_time(self.clock.as_ref())?;
        let Records {
            codes,
            access,
            refresh,
            ..
        } = &mut *records;
        let state = codes.get_mut(&digest).ok_or_else(invalid_grant)?;
        match std::mem::replace(state, CodeState::Revoked { retain_until: 0 }) {
            CodeState::Available(record) if now < record.expires_at => {
                // A live code gets one fixed publication window at claim time.
                // Work performed outside the lock cannot extend that window.
                let publish_before = now
                    .checked_add(CLAIM_PUBLICATION_WINDOW_SECONDS)
                    .ok_or_else(store_error)?;
                let family = Arc::new(FamilyIdentity);
                *state = CodeState::Claimed {
                    owner: Arc::downgrade(&family),
                    publish_before,
                };
                Ok(ClaimedCode {
                    digest,
                    family,
                    record: *record,
                })
            }
            CodeState::Published(family) => {
                // Take and revoke under the publication lock. Removing every
                // index entry also drops and clears the stored token context.
                *state = CodeState::Revoked {
                    retain_until: family.retain_until,
                };
                family.remove_tokens(access, refresh);
                Err(invalid_grant())
            }
            CodeState::Revoked { retain_until } => {
                *state = CodeState::Revoked { retain_until };
                Err(invalid_grant())
            }
            // An unfinished exchange sees the tombstone at publication, even
            // when the replay arrives before there are any tokens to remove.
            CodeState::Available(_) | CodeState::Claimed { .. } => Err(invalid_grant()),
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
        let now = records.observe_time(self.clock.as_ref())?;
        let Records {
            codes,
            access: access_tokens,
            refresh: refresh_tokens,
            ..
        } = &mut *records;
        let state = codes.get_mut(&code).ok_or_else(invalid_grant)?;
        let CodeState::Claimed {
            owner,
            publish_before,
        } = state
        else {
            return Err(invalid_grant());
        };
        if !owner.ptr_eq(&Arc::downgrade(&claim.family))
            || now >= *publish_before
            || now >= access.expires_at
            || now >= refresh.expires_at
        {
            return Err(invalid_grant());
        }
        if access_tokens.contains_key(&access_digest)
            || refresh_tokens.contains_key(&refresh_digest)
        {
            return Err(store_error());
        }
        let retain_until = access.expires_at.max(refresh.expires_at);
        access_tokens.insert(access_digest, access);
        refresh_tokens.insert(
            refresh_digest,
            RefreshGrant {
                code,
                family: claim.family.clone(),
                record: refresh,
            },
        );
        *state = CodeState::Published(PublishedFamily {
            access: HashSet::from([access_digest]),
            refresh: refresh_digest,
            retain_until,
        });
        Ok(())
    }

    pub(super) fn load_refresh(&self, refresh_token: &str) -> OAuthHttpResult<RefreshGrant> {
        let digest = opaque_token_digest(refresh_token);
        let mut records = self.lock()?;
        let now = records.observe_time(self.clock.as_ref())?;
        Ok(records.live_refresh(&digest, now)?.clone())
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
        let now = records.observe_time(self.clock.as_ref())?;
        // The earlier refresh lookup only authorizes proof verification. A
        // concurrent replay or expiry can invalidate it before publication.
        let current = records.live_refresh(&refresh_digest, now)?;
        if !Arc::ptr_eq(&current.family, &grant.family) || now >= access.expires_at {
            return Err(invalid_grant());
        }
        let code = current.code;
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
        family.retain_until = family.retain_until.max(access.expires_at);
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
        let mut records = self.lock()?;
        let now = records.observe_time(self.clock.as_ref())?;
        let record = records.access.get(&digest).ok_or_else(invalid_access)?;
        if now >= record.expires_at {
            return Err(invalid_access());
        }
        use_record(record)
    }

    pub(super) fn collect_consumed_codes(&self) -> OAuthHttpResult<()> {
        let mut records = self.lock()?;
        let now = records.observe_time(self.clock.as_ref())?;
        let Records {
            codes,
            access,
            refresh,
            ..
        } = &mut *records;
        codes.retain(|_, state| match state {
            CodeState::Available(_) => true,
            // Once the deadline is reached, publication rejects this claim
            // even if the exchange still holds its handle.
            CodeState::Claimed {
                owner,
                publish_before,
            } => now < *publish_before && owner.strong_count() != 0,
            CodeState::Revoked { retain_until } => now < *retain_until,
            CodeState::Published(family) if now >= family.retain_until => {
                family.remove_tokens(access, refresh);
                false
            }
            CodeState::Published(_) => true,
        });
        Ok(())
    }

    fn lock(&self) -> OAuthHttpResult<MutexGuard<'_, Records>> {
        self.records.lock().map_err(|_| store_error())
    }
}

impl Records {
    fn observe_time(&mut self, clock: &dyn Clock) -> OAuthHttpResult<u64> {
        let now = u64::try_from(clock.now_unix()).map_err(|_| store_error())?;
        if now == 0 {
            return Err(store_error());
        }
        // A wall-clock correction cannot make an expired grant usable again.
        self.last_observed_time = self.last_observed_time.max(now);
        Ok(self.last_observed_time)
    }

    fn live_refresh(&self, digest: &Digest, now: u64) -> OAuthHttpResult<&RefreshGrant> {
        let refresh = self.refresh.get(digest).ok_or_else(invalid_grant)?;
        if now >= refresh.record.expires_at {
            return Err(invalid_grant());
        }
        Ok(refresh)
    }
}

impl PublishedFamily {
    fn remove_tokens(
        &self,
        access: &mut HashMap<Digest, AccessTokenRecord>,
        refresh: &mut HashMap<Digest, RefreshGrant>,
    ) {
        refresh.remove(&self.refresh);
        for digest in &self.access {
            access.remove(digest);
        }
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

#[cfg(test)]
#[path = "inspect_token_store_tests.rs"]
pub(super) mod inspect_token_store_tests;
