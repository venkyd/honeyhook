//! Fuzzes `Matcher::scan` with every decoding pass on.
//!
//! Checks, for any input:
//! - the scan returns without panicking or overflowing the stack;
//! - a token present byte for byte is always denied, whatever the decoders do
//!   and however small the budget;
//! - the exact-only matcher agrees with a brute-force search.

#![no_main]

use std::sync::OnceLock;

use honeyhook_core::{Limits, Matcher, Passes, Registry};
use libfuzzer_sys::fuzz_target;

/// A plain token, one with characters the normalisers act on, and one of
/// minimum length so short runs are decoded too.
const TOKENS: [&str; 3] = [
    "hh9f2c61d07ab34e5c8a1f6b3d",
    "key=v'al+ue%41-0123456789",
    "abcdefgh",
];

struct Matchers {
    exact: Matcher,
    decoding: Matcher,
    tight: Matcher,
}

fn matchers() -> &'static Matchers {
    static MATCHERS: OnceLock<Matchers> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        let registry = Registry::from_token_list(&TOKENS.join("\n")).unwrap();
        let compile = || Matcher::for_registry(&registry).unwrap();
        Matchers {
            exact: compile(),
            decoding: compile().with_passes(Passes::ALL).with_limits(Limits {
                max_depth: 8,
                max_decoded_bytes: 1 << 20,
                max_time: None,
            }),
            tight: compile().with_passes(Passes::ALL).with_limits(Limits {
                max_depth: 2,
                max_decoded_bytes: 64,
                max_time: None,
            }),
        }
    })
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fuzz_target!(|body: &[u8]| {
    let matchers = matchers();
    let present = TOKENS.iter().any(|token| contains(body, token.as_bytes()));

    assert_eq!(matchers.exact.scan(body).is_deny(), present);

    let decoding = matchers.decoding.scan(body);
    let tight = matchers.tight.scan(body);
    if present {
        assert!(decoding.is_deny());
        assert!(tight.is_deny());
    }
});
