// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated nonce issuance and replay-resistance tests.

use openid4vci_issuer::{
    handle_nonce_request, AuthenticatedNonceManager, IssuerError, IssuerResult, IssuerStatus,
    NonceManager, MAX_NONCE_TTL_SECONDS,
};
use openid4vci_types::NonceResponse;
use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::hmac::HmacKey;

const TEST_KEY: [u8; 32] = [0x5a; 32];
const TEST_PARTITION: [u8; 32] = [0x6b; 32];

fn manager(max_consumed_nonces: usize) -> IssuerResult<AuthenticatedNonceManager> {
    let key = HmacKey::from_slice(&TEST_KEY)
        .map_err(|_| IssuerError::new(IssuerStatus::StorageUnavailable))?;
    AuthenticatedNonceManager::with_max_consumed_nonces(key, max_consumed_nonces)
}

fn manager_with_limits(
    max_consumed_nonces: usize,
    max_consumptions_per_partition: usize,
    max_rate_limit_partitions: usize,
) -> IssuerResult<AuthenticatedNonceManager> {
    let key = HmacKey::from_slice(&TEST_KEY)
        .map_err(|_| IssuerError::new(IssuerStatus::StorageUnavailable))?;
    AuthenticatedNonceManager::with_limits(
        key,
        max_consumed_nonces,
        max_consumptions_per_partition,
        max_rate_limit_partitions,
    )
}

#[test]
fn issued_nonce_is_accepted_once_before_expiry() -> IssuerResult<()> {
    let manager = manager(8)?;
    let nonce = manager.issue(100, 30)?;

    manager.consume(&nonce, &TEST_PARTITION, 129)?;
    assert_eq!(
        manager
            .consume(&nonce, &TEST_PARTITION, 129)
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::InvalidNonce)
    );
    Ok(())
}

#[test]
fn expired_nonce_is_rejected() -> IssuerResult<()> {
    let manager = manager(8)?;
    let nonce = manager.issue(100, 30)?;

    assert_eq!(
        manager
            .consume(&nonce, &TEST_PARTITION, 130)
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::InvalidNonce)
    );
    Ok(())
}

#[test]
fn nonce_issuance_enforces_ttl_and_timestamp_boundaries() -> IssuerResult<()> {
    let manager = manager(8)?;
    for (now, ttl) in [(0, 0), (0, MAX_NONCE_TTL_SECONDS + 1), (u64::MAX, 1)] {
        assert_eq!(
            manager.issue(now, ttl).err().map(|error| error.status()),
            Some(IssuerStatus::InvalidRequest)
        );
    }

    let now = u64::MAX - MAX_NONCE_TTL_SECONDS;
    let before_expiry = manager.issue(now, MAX_NONCE_TTL_SECONDS)?;
    let at_expiry = manager.issue(now, MAX_NONCE_TTL_SECONDS)?;
    manager.consume(&before_expiry, &TEST_PARTITION, u64::MAX - 1)?;
    assert_eq!(
        manager
            .consume(&at_expiry, &TEST_PARTITION, u64::MAX)
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::InvalidNonce)
    );
    assert_eq!(manager.capacity_snapshot(u64::MAX)?.consumed_nonces, 0);
    Ok(())
}

#[test]
fn tampered_nonce_is_rejected() -> IssuerResult<()> {
    let manager = manager(8)?;
    let nonce = manager.issue(100, 30)?;
    let mut bytes =
        base64url_to_bytes(&nonce).map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
    let first = bytes
        .first_mut()
        .ok_or_else(|| IssuerError::new(IssuerStatus::EncodingFailed))?;
    *first ^= 1;
    let tampered = bytes_to_base64url(&bytes);

    assert_eq!(
        manager
            .consume(&tampered, &TEST_PARTITION, 110)
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::InvalidNonce)
    );
    Ok(())
}

#[test]
fn malformed_and_oversized_nonces_are_rejected() -> IssuerResult<()> {
    let manager = manager(8)?;
    for malformed in ["", "%%%", &"a".repeat(16_384)] {
        assert_eq!(
            manager
                .consume(malformed, &TEST_PARTITION, 110)
                .err()
                .map(|error| error.status()),
            Some(IssuerStatus::InvalidNonce)
        );
    }
    Ok(())
}

#[test]
fn expired_replay_entries_are_pruned_before_capacity_check() -> IssuerResult<()> {
    let manager = manager(1)?;
    let first = manager.issue(100, 5)?;
    let second = manager.issue(101, 20)?;

    manager.consume(&first, &TEST_PARTITION, 101)?;
    assert_eq!(manager.capacity_snapshot(101)?.consumed_nonces, 1);
    manager.consume(&second, &TEST_PARTITION, 105)?;
    let snapshot = manager.capacity_snapshot(105)?;
    assert_eq!(snapshot.consumed_nonces, 1);
    assert_eq!(snapshot.consumed_nonce_limit, 1);
    Ok(())
}

#[test]
fn replay_pruning_cannot_make_an_expired_nonce_usable_again() -> IssuerResult<()> {
    let manager = manager(1)?;
    let expiring = manager.issue(100, 5)?;
    manager.consume(&expiring, &TEST_PARTITION, 104)?;
    assert_eq!(manager.capacity_snapshot(104)?.consumed_nonces, 1);
    assert_eq!(manager.capacity_snapshot(105)?.consumed_nonces, 0);

    // Once the replay record expires, the authenticated timestamp still
    // prevents the consumed nonce from becoming reusable.
    assert_eq!(
        manager
            .consume(&expiring, &TEST_PARTITION, 105)
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::InvalidNonce)
    );
    let fresh = manager.issue(105, 5)?;
    manager.consume(&fresh, &TEST_PARTITION, 105)?;
    assert_eq!(manager.capacity_snapshot(105)?.consumed_nonces, 1);
    Ok(())
}

#[test]
fn valid_consumption_fails_closed_when_replay_capacity_is_full() -> IssuerResult<()> {
    let manager = manager(1)?;
    let first = manager.issue(100, 20)?;
    let second = manager.issue(101, 20)?;

    manager.consume(&first, &TEST_PARTITION, 102)?;
    assert_eq!(
        manager
            .consume(&second, &TEST_PARTITION, 102)
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::StorageUnavailable)
    );
    let full = manager.capacity_snapshot(102)?;
    assert_eq!(full.consumed_nonces, full.consumed_nonce_limit);
    let recovered = manager.capacity_snapshot(120)?;
    assert_eq!(recovered.consumed_nonces, 0);
    Ok(())
}

#[test]
fn one_partition_cannot_exhaust_another_partition_rate_limit() -> IssuerResult<()> {
    let manager = manager_with_limits(8, 1, 8)?;
    let attacker_first = manager.issue(100, 20)?;
    let attacker_second = manager.issue(101, 20)?;
    let legitimate = manager.issue(102, 20)?;
    let legitimate_partition = [0x7c; 32];

    manager.consume(&attacker_first, &TEST_PARTITION, 103)?;
    assert_eq!(
        manager
            .consume(&attacker_second, &TEST_PARTITION, 103)
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::StorageUnavailable)
    );
    manager.consume(&legitimate, &legitimate_partition, 103)?;
    Ok(())
}

#[test]
fn nonce_reuse_is_rejected_across_partitions() -> IssuerResult<()> {
    let manager = manager_with_limits(8, 8, 8)?;
    let nonce = manager.issue(100, 20)?;
    let other_partition = [0x7c; 32];

    manager.consume(&nonce, &TEST_PARTITION, 101)?;
    assert_eq!(
        manager
            .consume(&nonce, &other_partition, 101)
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::InvalidNonce)
    );
    Ok(())
}

#[test]
fn rate_partition_capacity_cannot_lock_out_new_clients() -> IssuerResult<()> {
    let manager = manager_with_limits(64, 4, 2)?;
    for partition_number in 0_u8..40 {
        let nonce = manager.issue(100, 20)?;
        let partition = [partition_number; 32];
        manager.consume(&nonce, &partition, 101)?;
    }
    Ok(())
}

#[test]
fn nonce_endpoint_rejects_lifetimes_outside_the_issuance_window() -> IssuerResult<()> {
    let nonce_manager = manager(8)?;
    for ttl in [0, MAX_NONCE_TTL_SECONDS + 1] {
        let result = handle_nonce_request(&nonce_manager, 100, ttl);
        assert_eq!(
            result.err().map(|error| error.status()),
            Some(IssuerStatus::InvalidRequest)
        );
    }
    Ok(())
}

#[test]
fn nonce_endpoint_returns_a_serializable_challenge_accepted_by_the_issuer() -> IssuerResult<()> {
    let nonce_manager = manager(8)?;
    let response = handle_nonce_request(&nonce_manager, 100, 30)?;
    let encoded = response
        .to_json()
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
    let decoded = NonceResponse::parse_json(&encoded)
        .map_err(|_| IssuerError::new(IssuerStatus::InvalidRequest))?;
    assert_eq!(decoded, response);
    nonce_manager.consume(&decoded.c_nonce, &TEST_PARTITION, 129)?;
    Ok(())
}
