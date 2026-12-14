// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded ownership of request bodies that may carry credential material.

use axum::body::{to_bytes, Body};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, thiserror::Error)]
pub(crate) enum HttpBodyReadError {
    #[error("could not read bounded HTTP request body")]
    BodyReadFailed,
}

pub(crate) async fn read_http_body(
    body: Body,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, HttpBodyReadError> {
    let bytes = to_bytes(body, limit)
        .await
        .map_err(|_| HttpBodyReadError::BodyReadFailed)?;
    // Axum can share its backing allocation. Keep our copy in a wiping owner
    // regardless of whether we can also wipe the original transport buffer.
    let owned = Zeroizing::new(bytes.to_vec());
    if let Ok(mut mutable) = bytes.try_into_mut() {
        mutable.as_mut().zeroize();
    }
    Ok(owned)
}
