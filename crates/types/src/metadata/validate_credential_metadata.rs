// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validation of standardized members in the extensible Credential Metadata object.

use std::collections::BTreeMap;

use oxixml_langtag::LanguageTag;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::error::{OpenId4VciError, OpenId4VciResult, Reason};
use crate::CredentialFormat;

use super::CredentialConfiguration;

// Bound the depth of the path index independently of JSON nesting, because
// the on-wire path is a flat array.
const MAX_CLAIM_PATH_COMPONENTS: usize = 64;

#[derive(Clone, Copy)]
enum DisplayName {
    Required,
    Optional,
}

#[derive(Clone, Copy)]
pub(super) enum ClaimDescriptionUsage {
    IssuerMetadata,
    AuthorizationDetails,
}

/// Validated view of a claim description carried by OpenID4VCI.
pub struct ClaimDescription<'a> {
    path: &'a [Value],
    mandatory: bool,
    display: Option<&'a [Value]>,
}

impl<'a> ClaimDescription<'a> {
    /// Returns the native-format claims path pointer.
    #[must_use]
    pub const fn path(&self) -> &'a [Value] {
        self.path
    }

    /// Returns the effective requirement after applying Appendix B's default.
    #[must_use]
    pub const fn mandatory(&self) -> bool {
        self.mandatory
    }

    /// Returns validated localized display variants when advertised by the issuer.
    #[must_use]
    pub const fn display(&self) -> Option<&'a [Value]> {
        self.display
    }
}

impl CredentialConfiguration {
    /// Resolves the claim descriptions in the issuer's end-user display order.
    /// A profile may apply its own ordering after obtaining this sequence.
    pub fn claim_descriptions(&self) -> OpenId4VciResult<Vec<ClaimDescription<'_>>> {
        let Some(metadata) = &self.credential_metadata else {
            return Ok(Vec::new());
        };
        read_issuer_claim_descriptions(metadata, &self.format)
    }

    /// Requires all issuer-mandated claims in the claims selected for issuance.
    /// The format owner supplies the presence check over the exact data it is
    /// about to sign. Absence of any optional claim is permitted.
    pub fn validate_issued_claims(
        &self,
        has_claim: impl FnMut(&[Value]) -> OpenId4VciResult<bool>,
    ) -> OpenId4VciResult<()> {
        validate_claim_presence(&self.claim_descriptions()?, has_claim)
    }
}

pub(super) fn validate_claim_presence(
    descriptions: &[ClaimDescription<'_>],
    mut has_claim: impl FnMut(&[Value]) -> OpenId4VciResult<bool>,
) -> OpenId4VciResult<()> {
    for description in descriptions {
        if description.mandatory() && !has_claim(description.path())? {
            return Err(OpenId4VciError::new(Reason::MissingRequiredField));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PathStep<'a> {
    Member(&'a str),
    NegativeMapKey(i64),
    IndexOrMapKey(u64),
    AllElements,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChildSelection {
    Map,
    IndexedArray,
    AllArrayElements,
}

#[derive(Default)]
struct ClaimPathIndex<'a> {
    described: bool,
    selection: Option<ChildSelection>,
    has_nonnegative_key: bool,
    children: BTreeMap<PathStep<'a>, ClaimPathIndex<'a>>,
}

impl<'a> ClaimPathIndex<'a> {
    fn enter(&mut self, step: PathStep<'a>, mdoc: bool) -> OpenId4VciResult<&mut Self> {
        let next_selection = match step {
            PathStep::Member(_) | PathStep::NegativeMapKey(_) => Some(ChildSelection::Map),
            PathStep::AllElements => Some(ChildSelection::AllArrayElements),
            // Appendix C.2 permits integer map keys in mdoc. A non-negative
            // key alone does not establish whether the parent is a map or array.
            PathStep::IndexOrMapKey(_) if mdoc => None,
            PathStep::IndexOrMapKey(_) => Some(ChildSelection::IndexedArray),
        };
        if self
            .selection
            .zip(next_selection)
            .is_some_and(|(a, b)| a != b)
            || (step == PathStep::AllElements && self.has_nonnegative_key)
            || (matches!(step, PathStep::IndexOrMapKey(_))
                && self.selection == Some(ChildSelection::AllArrayElements))
        {
            return Err(invalid_metadata());
        }

        self.selection = self.selection.or(next_selection);
        self.has_nonnegative_key |= matches!(step, PathStep::IndexOrMapKey(_));
        Ok(self.children.entry(step).or_default())
    }

    fn insert(&mut self, path: &'a [Value], mdoc: bool) -> OpenId4VciResult<()> {
        let first_object_keys = if mdoc { 2 } else { 1 };
        if path.len() < first_object_keys
            || !path.iter().take(first_object_keys).all(Value::is_string)
        {
            return Err(invalid_metadata());
        }
        if path.len() > MAX_CLAIM_PATH_COMPONENTS {
            return Err(OpenId4VciError::new(Reason::PayloadTooLarge));
        }

        let mut node = self;
        for component in path {
            let step = match component {
                Value::String(key) => PathStep::Member(key),
                Value::Null => PathStep::AllElements,
                Value::Number(number) => {
                    if let Some(index) = number.as_u64() {
                        PathStep::IndexOrMapKey(index)
                    } else if mdoc {
                        PathStep::NegativeMapKey(number.as_i64().ok_or_else(invalid_metadata)?)
                    } else {
                        return Err(invalid_metadata());
                    }
                }
                _ => return Err(invalid_metadata()),
            };
            node = node.enter(step, mdoc)?;
        }
        if node.described {
            return Err(invalid_metadata());
        }
        node.described = true;
        Ok(())
    }
}

pub(super) fn deserialize_credential_metadata<'de, D>(
    deserializer: D,
) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    // The member is optional, but when present the standard requires an
    // object. Retain explicit null so validation can distinguish it from absence.
    Value::deserialize(deserializer).map(Some)
}

pub(super) fn validate_credential_metadata(
    metadata: Option<&Value>,
    format: &CredentialFormat,
) -> OpenId4VciResult<()> {
    let Some(metadata) = metadata else {
        return Ok(());
    };
    read_issuer_claim_descriptions(metadata, format).map(|_| ())
}

fn read_issuer_claim_descriptions<'a>(
    metadata: &'a Value,
    format: &CredentialFormat,
) -> OpenId4VciResult<Vec<ClaimDescription<'a>>> {
    let metadata = metadata.as_object().ok_or_else(invalid_metadata)?;

    if let Some(display) = metadata.get("display") {
        validate_display(display, DisplayName::Required)?;
    }
    match metadata.get("claims") {
        Some(claims) => {
            read_claim_descriptions(claims, format, ClaimDescriptionUsage::IssuerMetadata)
        }
        None => Ok(Vec::new()),
    }
}

pub(super) fn read_claim_descriptions<'a>(
    claims: &'a Value,
    format: &CredentialFormat,
    usage: ClaimDescriptionUsage,
) -> OpenId4VciResult<Vec<ClaimDescription<'a>>> {
    let mdoc = *format == CredentialFormat::MsoMdoc;
    let mut paths = ClaimPathIndex::default();
    let descriptions = nonempty_array(claims)?;
    let mut result = Vec::with_capacity(descriptions.len());
    for description in descriptions {
        let description = description.as_object().ok_or_else(invalid_metadata)?;
        let path = description
            .get("path")
            .ok_or_else(|| OpenId4VciError::new(Reason::MissingRequiredField))?;
        let path = nonempty_array(path)?;
        paths.insert(path, mdoc)?;
        let mandatory = match description.get("mandatory") {
            Some(value) => value.as_bool().ok_or_else(invalid_metadata)?,
            None => false,
        };
        let display = match (usage, description.get("display")) {
            (ClaimDescriptionUsage::IssuerMetadata, Some(value)) => {
                validate_display(value, DisplayName::Optional)?;
                Some(nonempty_array(value)?)
            }
            _ => None,
        };
        // Unlike the path index, this sequence preserves the advertised order.
        result.push(ClaimDescription {
            path,
            mandatory,
            display,
        });
    }
    Ok(result)
}

fn validate_display(display: &Value, name: DisplayName) -> OpenId4VciResult<()> {
    let mut languages = Vec::new();
    for localized in nonempty_array(display)? {
        let localized = localized.as_object().ok_or_else(invalid_metadata)?;
        match localized.get("name") {
            Some(value) if !value.is_string() => return Err(invalid_metadata()),
            None if matches!(name, DisplayName::Required) => {
                return Err(OpenId4VciError::new(Reason::MissingRequiredField));
            }
            _ => {}
        }
        if let Some(locale) = localized.get("locale") {
            let locale = locale.as_str().ok_or_else(invalid_metadata)?;
            LanguageTag::parse(locale).map_err(|_| invalid_metadata())?;
            languages.push(locale);
        }
    }
    // Sort borrowed identifiers for case-insensitive comparison without
    // changing the order or spelling of the advertised display entries.
    languages.sort_unstable_by(|left, right| {
        left.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase()))
    });
    if languages
        .windows(2)
        .any(|pair| matches!(pair, [first, second] if first.eq_ignore_ascii_case(second)))
    {
        return Err(invalid_metadata());
    }
    Ok(())
}

pub(super) fn nonempty_array(value: &Value) -> OpenId4VciResult<&[Value]> {
    let entries = value.as_array().ok_or_else(invalid_metadata)?;
    if entries.is_empty() {
        return Err(OpenId4VciError::new(Reason::MissingRequiredField));
    }
    Ok(entries)
}

const fn invalid_metadata() -> OpenId4VciError {
    OpenId4VciError::new(Reason::InvalidJson)
}
