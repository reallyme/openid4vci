// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind generated field ownership to the shared codec's wiping allocation.

use buffa::bytes::Buf;
use buffa::json_helpers::ProtoBytesJson;
use buffa::{DecodeError, FieldPayload, ProtoBytes, WirePayload};
use reallyme_codec_proto::guarded::SecretBytes;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Wiping byte owner used by generated OpenID4VCI fields.
///
/// Clones own independent wiping allocations; Debug delegates to the redacted
/// shared owner. Binary and ProtoJSON decoding
/// delegate to Codec so malformed-input cleanup shares its implementation.
// Debug delegates to the shared redacted owner; Clone allocates independent
// storage that retains the same drop-time wiping guarantee.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuardedBytes(SecretBytes);

impl GuardedBytes {
    /// Borrow bytes without copying or transferring their allocation.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Transfer the allocation into a wiping transport owner.
    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.0.into_zeroizing()
    }
}

impl From<Vec<u8>> for GuardedBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value.into())
    }
}

impl AsRef<[u8]> for GuardedBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::ops::Deref for GuardedBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl Zeroize for GuardedBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for GuardedBytes {}

impl ProtoBytes for GuardedBytes {
    fn from_wire(payload: WirePayload<'_>) -> Result<Self, DecodeError> {
        SecretBytes::from_wire(payload).map(Self)
    }

    fn decode_length_delimited(payload: &mut FieldPayload<impl Buf>) -> Result<Self, DecodeError> {
        SecretBytes::decode_length_delimited(payload).map(Self)
    }
}

impl ProtoBytesJson for GuardedBytes {
    fn serialize_json<S: serde::Serializer>(
        value: &[u8],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        SecretBytes::serialize_json(value, serializer)
    }

    fn deserialize_json<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        SecretBytes::deserialize_json(deserializer).map(Self)
    }
}
