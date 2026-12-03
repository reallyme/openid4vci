// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind generated UTF-8 ownership to the shared codec's wiping allocation.

use buffa::bytes::Buf;
use buffa::json_helpers::ProtoStringJson;
use buffa::{DecodeError, FieldPayload, ProtoString, WirePayload};
use reallyme_codec_proto::guarded::SecretString;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Wiping UTF-8 owner used by generated OpenID4VCI fields.
///
/// Clones own independent wiping allocations and Debug remains redacted.
/// The owner supplies storage and encoding policy; domain validation still
/// admits issuer URLs, identifiers, and protocol values separately.
// Debug delegates to the shared redacted owner; Clone allocates independent
// storage that retains the same drop-time wiping guarantee.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuardedText(SecretString);

impl GuardedText {
    /// Borrow text without copying or transferring its allocation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Transfer the allocation into a wiping transport owner.
    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.0.into_zeroizing()
    }
}

impl From<String> for GuardedText {
    fn from(value: String) -> Self {
        Self(value.into())
    }
}

impl From<&str> for GuardedText {
    fn from(value: &str) -> Self {
        Self(value.into())
    }
}

impl AsRef<str> for GuardedText {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl core::ops::Deref for GuardedText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl Zeroize for GuardedText {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for GuardedText {}

impl ProtoString for GuardedText {
    fn from_wire(payload: WirePayload<'_>) -> Result<Self, DecodeError> {
        SecretString::from_wire(payload).map(Self)
    }

    fn decode_length_delimited(payload: &mut FieldPayload<impl Buf>) -> Result<Self, DecodeError> {
        SecretString::decode_length_delimited(payload).map(Self)
    }
}

impl ProtoStringJson for GuardedText {
    fn serialize_json<S: serde::Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
        SecretString::serialize_json(value, serializer)
    }

    fn deserialize_json<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        SecretString::deserialize_json(deserializer).map(Self)
    }
}
