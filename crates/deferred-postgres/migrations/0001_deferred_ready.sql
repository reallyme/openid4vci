-- SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
-- SPDX-License-Identifier: MIT OR Apache-2.0

BEGIN;
CREATE SCHEMA openid4vci;
CREATE TABLE openid4vci.deferred_keys_v1 (
    singleton boolean PRIMARY KEY CHECK (singleton),
    key_check bytea NOT NULL CHECK (octet_length(key_check) = 32)
);
CREATE TABLE openid4vci.deferred_ready_v1 (
    transaction_hash bytea PRIMARY KEY CHECK (octet_length(transaction_hash) = 32),
    owner_hash bytea NOT NULL CHECK (octet_length(owner_hash) = 32),
    expires_at_ms bigint NOT NULL CHECK (expires_at_ms > 0),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 24),
    -- CredentialResponse JSON cap plus the Poly1305 tag.
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 17 AND 262160)
);
CREATE INDEX deferred_ready_v1_expiry_idx
    ON openid4vci.deferred_ready_v1 (expires_at_ms);
COMMIT;
