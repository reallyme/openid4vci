// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Transfer generated wiping owners into the existing domain ownership model.

use std::mem;

use buffa::sensitive::List;
use openid4vci_proto::{GuardedBytes, GuardedText};
use zeroize::Zeroize;

pub(super) fn take_text(value: &mut GuardedText) -> String {
    // Transfer through the wiping transport owner without making an unguarded
    // copy. The domain type then applies its existing ownership policy.
    let mut owned = mem::take(value).into_zeroizing();
    mem::take(&mut *owned)
}

pub(super) fn take_bytes(value: &mut GuardedBytes) -> Vec<u8> {
    let mut owned = mem::take(value).into_zeroizing();
    mem::take(&mut *owned)
}

pub(super) fn take_texts(value: &mut List<GuardedText>) -> Vec<String> {
    value.iter_mut().map(take_text).collect()
}

pub(super) fn take_messages<T: Default + Zeroize>(value: &mut List<T>) -> Vec<T> {
    // Moving elements through their defaults keeps every vacated slot guarded
    // until the generated parent clears its list allocation on drop.
    value.iter_mut().map(mem::take).collect()
}

pub(super) fn guard_texts(value: &[String]) -> List<GuardedText> {
    value.iter().map(|text| text.as_str().into()).collect()
}
