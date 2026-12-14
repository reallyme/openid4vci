// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Composed synthetic conformance issuer. Do not deploy this example.

mod authorize;
#[cfg(test)]
mod authorize_tests;
mod build_authorization_redirect;
mod configure;
#[cfg(test)]
mod configure_tests;
mod credential_authorization;
#[cfg(test)]
mod credential_authorization_tests;
mod exchange_token;
#[cfg(test)]
mod exchange_token_tests;
mod issue;
#[cfg(test)]
mod issue_tests;
mod mdoc;
#[cfg(test)]
mod mdoc_tests;
#[cfg(test)]
mod oauth_replay_tests;
mod run;
#[cfg(test)]
mod run_tests;
mod sign;
mod sign_metadata;
#[cfg(test)]
mod sign_metadata_tests;
mod store_authorization_state;
mod store_token_families;
#[cfg(test)]
mod token_family_replay_tests;
#[cfg(test)]
mod token_retention_tests;
mod verify;
#[cfg(test)]
mod verify_tests;

pub(crate) use run::{run, ExampleIssuerError};
