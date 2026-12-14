// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

use axum::http::HeaderValue;

use super::single_text_header;

#[derive(Clone, Copy, kani::Arbitrary)]
enum HeaderCount {
    Missing,
    Single,
    Duplicate,
}

#[kani::proof]
#[kani::unwind(4)]
fn required_security_header_accepts_only_one_text_value() {
    let count: HeaderCount = kani::any();
    let text_first: bool = kani::any();
    let text_second: bool = kani::any();
    let text = HeaderValue::from_static("x");
    let Ok(opaque) = HeaderValue::from_bytes(&[0x80]) else {
        assert!(false, "opaque header fixture must construct");
        return;
    };
    let first = if text_first { &text } else { &opaque };
    let second = if text_second { &text } else { &opaque };
    let first = match count {
        HeaderCount::Missing => None,
        HeaderCount::Single | HeaderCount::Duplicate => Some(first),
    };
    let second = match count {
        HeaderCount::Missing | HeaderCount::Single => None,
        HeaderCount::Duplicate => Some(second),
    };
    let selected = single_text_header(first.into_iter().chain(second));
    if matches!(count, HeaderCount::Single) && text_first {
        assert!(selected == Some("x"));
    } else {
        assert!(selected.is_none());
    }
}
