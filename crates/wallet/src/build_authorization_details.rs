// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rich authorization details for OpenID4VCI Token Requests.

use std::collections::BTreeSet;
use std::io::{self, Write};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::error::{WalletError, WalletResult, WalletStatus};
use crate::resolve::ValidatedIssuance;

const MAX_AUTHORIZATION_DETAILS_BYTES: usize = 16_384;

#[derive(Serialize)]
struct AuthorizationDetail<'a> {
    #[serde(rename = "type")]
    kind: AuthorizationDetailType,
    credential_configuration_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    locations: Option<[&'a str; 1]>,
}

#[derive(Serialize)]
enum AuthorizationDetailType {
    #[serde(rename = "openid_credential")]
    Credential,
}

pub(crate) fn build_authorization_details(
    issuance: &ValidatedIssuance,
    configuration_ids: &[&str],
) -> WalletResult<Zeroizing<String>> {
    if configuration_ids.is_empty()
        || configuration_ids.len() > issuance.credential_configuration_ids().len()
        || configuration_ids.len() > MAX_AUTHORIZATION_DETAILS_BYTES
    {
        return Err(invalid_details());
    }
    let mut seen = BTreeSet::new();
    let mut details = Vec::new();
    let locations = issuance
        .authorization_detail_location()
        .map(|issuer| [issuer]);
    for &id in configuration_ids {
        if !issuance.allows_configuration(id) || !seen.insert(id) {
            return Err(invalid_details());
        }
        details.push(AuthorizationDetail {
            kind: AuthorizationDetailType::Credential,
            credential_configuration_id: id,
            locations,
        });
    }
    // OAuth carries the array as one form value. Bound the encoded value,
    // including escape sequences and repeated issuer identifiers.
    let mut output = AuthorizationDetailsBuffer(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut output, &details).map_err(|_| invalid_details())?;
    // A rejected write can leave a partial form value. Keep that buffer guarded
    // and transfer the allocation only after the complete array has been written.
    String::from_utf8(core::mem::take(&mut *output.0))
        .map(Zeroizing::new)
        .map_err(|error| {
            drop(Zeroizing::new(error.into_bytes()));
            invalid_details()
        })
}

struct AuthorizationDetailsBuffer(Zeroizing<Vec<u8>>);

impl Write for AuthorizationDetailsBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .0
            .len()
            .checked_add(bytes.len())
            .is_none_or(|length| length > MAX_AUTHORIZATION_DETAILS_BYTES)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const fn invalid_details() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}
