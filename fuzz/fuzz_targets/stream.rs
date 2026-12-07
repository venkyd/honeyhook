//! Fuzzes `StreamScanner` against `Matcher::scan`.
//!
//! The first bytes of the input choose where the rest is cut into pieces.
//! Checks, for any body and any cut:
//! - the exact-only stream gives the same verdict as a whole-body scan, with
//!   the same token and offset;
//! - with every decoding pass on, a token present byte for byte is denied;
//! - nothing panics.

#![no_main]

use std::sync::OnceLock;

use honeyhook_core::{Limits, Matcher, Passes, Registry};
use libfuzzer_sys::fuzz_target;

const TOKENS: [&str; 3] = [
    "hh9f2c61d07ab34e5c8a1f6b3d",
    "key=v'al+ue%41-0123456789",
    "abcdefgh",
];

fn matchers() -> &'static (Matcher, Matcher) {
    static MATCHERS: OnceLock<(Matcher, Matcher)> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        let registry = Registry::from_token_list(&TOKENS.join("\n")).unwrap();
        let compile = || Matcher::for_registry(&registry).unwrap();
        let decoding = compile().with_passes(Passes::ALL).with_limits(Limits {
            max_depth: 4,
            max_decoded_bytes: 1 << 20,
            max_time: None,
        });
        (compile(), decoding)
    })
}

fuzz_target!(|data: &[u8]| {
    // Up to eight piece lengths, then the body.
    let (lengths, body) = data.split_at(data.len().min(8));
    let (exact, decoding) = matchers();
    let whole = exact.scan(body);

    let mut exact_stream = exact.stream();
    let mut decoding_stream = decoding.stream();
    let mut rest = body;
    for (i, &length) in lengths.iter().cycle().enumerate() {
        if rest.is_empty() || i > 4096 {
            break;
        }
        let (piece, tail) = rest.split_at((usize::from(length) + 1).min(rest.len()));
        exact_stream.push(piece);
        decoding_stream.push(piece);
        rest = tail;
    }
    exact_stream.push(rest);
    decoding_stream.push(rest);

    assert_eq!(exact_stream.finish(), whole);
    if whole.is_deny() {
        assert!(decoding_stream.finish().is_deny());
    }
});
