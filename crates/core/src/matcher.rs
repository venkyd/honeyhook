//! The matcher: searches a body for every token at once.
//!
//! Only the exact pass exists so far. It looks for each token byte for byte in
//! the raw body, in a single scan, however many tokens there are.
//!
//! # Which token is reported
//!
//! When a body holds more than one token, the hit is the occurrence that *ends*
//! first. That is what upstream `anthropics/honeytokens` reports, so a deployment
//! that switches sees the same `reference_id` for the same request.

use std::fmt;

use aho_corasick::{AhoCorasick, AhoCorasickKind};

use crate::registry::{Entry, Registry};
use crate::verdict::{Hit, Pass, Verdict};

/// Up to this much token text, the matcher builds a full DFA, as upstream does.
/// A DFA is the fastest search and does not slow down on base64 or hex, but it
/// costs up to about 0.5 KB of memory per byte of token text. Above the limit
/// the matcher uses a compact automaton instead: same results, less memory,
/// lower speed.
const DFA_TOKEN_BYTES_LIMIT: usize = 64 * 1024;

/// A compiled search over a fixed set of tokens.
///
/// A matcher owns a snapshot of the entries it was compiled from. To pick up a
/// changed registry, compile a new matcher and swap it in.
pub struct Matcher {
    automaton: AhoCorasick,
    entries: Vec<Entry>,
}

impl Matcher {
    /// Compiles a matcher over every token in the registry, whatever its tenant.
    pub fn for_registry(registry: &Registry) -> Result<Self, MatcherError> {
        Self::compile(registry.entries().to_vec())
    }

    /// Compiles a matcher over one tenant's tokens only.
    pub fn for_tenant(registry: &Registry, tenant: &str) -> Result<Self, MatcherError> {
        let entries: Vec<Entry> = registry.entries_for(tenant).cloned().collect();
        if entries.is_empty() {
            return Err(MatcherError::NoTokens);
        }
        Self::compile(entries)
    }

    fn compile(entries: Vec<Entry>) -> Result<Self, MatcherError> {
        let token_bytes: usize = entries.iter().map(|e| e.token().as_bytes().len()).sum();
        let kind = if token_bytes <= DFA_TOKEN_BYTES_LIMIT {
            AhoCorasickKind::DFA
        } else {
            AhoCorasickKind::ContiguousNFA
        };
        // No prefilter: the library's quick pre-scan makes base64-like and
        // hex-like text several times slower, and transcripts are full of both.
        let automaton = AhoCorasick::builder()
            .kind(Some(kind))
            .prefilter(false)
            .build(entries.iter().map(|e| e.token().as_bytes()))
            .map_err(|_| MatcherError::TooLarge)?;
        Ok(Self { automaton, entries })
    }

    /// Scans a body. Returns [`Verdict::Deny`] for the token occurrence that ends
    /// first, or [`Verdict::Allow`] if no token is present.
    pub fn scan(&self, body: &[u8]) -> Verdict<'_> {
        match self.automaton.find(body) {
            Some(found) => Verdict::Deny(Hit {
                entry: &self.entries[found.pattern().as_usize()],
                pass: Pass::Exact,
                offset: found.start(),
            }),
            None => Verdict::Allow,
        }
    }

    /// How many tokens this matcher searches for.
    pub fn token_count(&self) -> usize {
        self.entries.len()
    }
}

impl fmt::Debug for Matcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Matcher")
            .field("tokens", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Why a matcher could not be compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatcherError {
    /// The tenant has no tokens in the registry.
    NoTokens,
    /// The token set is too large to compile into a search automaton.
    TooLarge,
}

impl fmt::Display for MatcherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTokens => write!(f, "the tenant has no tokens in the registry"),
            Self::TooLarge => write!(f, "the token set is too large to compile"),
        }
    }
}

impl std::error::Error for MatcherError {}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
    const TOKEN_B: &str = "hh0a7715e2c9d84f1b6e3a5c02";

    fn matcher(tokens: &[&str]) -> Matcher {
        let registry = Registry::from_token_list(&tokens.join("\n")).unwrap();
        Matcher::for_registry(&registry).unwrap()
    }

    #[test]
    fn allows_a_body_without_tokens() {
        let matcher = matcher(&[TOKEN_A, TOKEN_B]);
        assert_eq!(matcher.scan(b"{\"messages\":[\"hello\"]}"), Verdict::Allow);
        assert_eq!(matcher.scan(b""), Verdict::Allow);
    }

    #[test]
    fn finds_a_token_wherever_it_sits() {
        let matcher = matcher(&[TOKEN_A]);
        for (body, offset) in [
            (TOKEN_A.to_string(), 0),
            (format!("{{\"content\":\"KEY={TOKEN_A}\"}}"), 16),
            (format!("tail {TOKEN_A}"), 5),
        ] {
            let hit = matcher.scan(body.as_bytes()).hit().expect(&body);
            assert_eq!(hit.offset(), offset, "{body}");
            assert_eq!(hit.token_id(), "canary-1");
            assert_eq!(hit.tenant(), "default");
            assert_eq!(hit.token().as_str(), TOKEN_A);
            assert_eq!(hit.pass(), Pass::Exact);
        }
    }

    #[test]
    fn finds_a_token_among_bytes_that_are_not_text() {
        let matcher = matcher(&[TOKEN_A]);
        let mut body = vec![0xFF, 0x00, 0xFE];
        body.extend_from_slice(TOKEN_A.as_bytes());
        body.extend_from_slice(&[0x80, 0x00]);
        assert_eq!(matcher.scan(&body).hit().unwrap().offset(), 3);
    }

    #[test]
    fn matching_is_exact() {
        let matcher = matcher(&[TOKEN_A]);
        let upper = TOKEN_A.to_uppercase();
        let truncated = &TOKEN_A[..TOKEN_A.len() - 1];
        let split = format!("{} {}", &TOKEN_A[..10], &TOKEN_A[10..]);
        for body in [upper.as_str(), truncated, split.as_str()] {
            assert_eq!(matcher.scan(body.as_bytes()), Verdict::Allow, "{body}");
        }
    }

    #[test]
    fn names_the_token_that_was_found() {
        let matcher = matcher(&[TOKEN_A, TOKEN_B]);
        let hit = matcher.scan(TOKEN_B.as_bytes()).hit().unwrap();
        assert_eq!(hit.token_id(), "canary-2");
    }

    #[test]
    fn reports_the_occurrence_that_ends_first() {
        let matcher = matcher(&[TOKEN_A, TOKEN_B]);
        let body = format!("{TOKEN_B} then {TOKEN_A}");
        assert_eq!(
            matcher.scan(body.as_bytes()).hit().unwrap().token_id(),
            "canary-2"
        );

        // A short token inside a longer one ends first, although it starts later.
        let long = "0123456789abcdefghij";
        let inner = "456789abcdef";
        let matcher = self::matcher(&[long, inner]);
        let hit = matcher.scan(long.as_bytes()).hit().unwrap();
        assert_eq!((hit.token_id(), hit.offset()), ("canary-2", 4));
    }

    #[test]
    fn a_tenant_matcher_ignores_other_tenants() {
        let manifest = format!(
            r#"{{"version": 1, "tokens": [
                {{"id": "web-1", "tenant": "web", "token": "{TOKEN_A}"}},
                {{"id": "data-1", "tenant": "data", "token": "{TOKEN_B}"}}]}}"#
        );
        let registry = Registry::from_manifest(manifest.as_bytes()).unwrap();

        let web = Matcher::for_tenant(&registry, "web").unwrap();
        assert_eq!(web.token_count(), 1);
        assert_eq!(web.scan(TOKEN_B.as_bytes()), Verdict::Allow);
        assert_eq!(
            web.scan(TOKEN_A.as_bytes()).hit().unwrap().token_id(),
            "web-1"
        );

        let all = Matcher::for_registry(&registry).unwrap();
        assert_eq!(all.scan(TOKEN_B.as_bytes()).hit().unwrap().tenant(), "data");

        assert_eq!(
            Matcher::for_tenant(&registry, "nobody").unwrap_err(),
            MatcherError::NoTokens
        );
    }

    #[test]
    fn a_matcher_outlives_its_registry() {
        let registry = Registry::from_token_list(TOKEN_A).unwrap();
        let matcher = Matcher::for_registry(&registry).unwrap();
        drop(registry);
        assert!(matcher.scan(TOKEN_A.as_bytes()).is_deny());
    }

    #[test]
    fn a_large_token_set_gives_the_same_results() {
        // Enough token text to pass the DFA limit and take the compact path.
        let tokens: Vec<String> = (0..400)
            .map(|i| format!("{i:04}{}", "k".repeat(200)))
            .collect();
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        assert!(tokens.iter().map(String::len).sum::<usize>() > DFA_TOKEN_BYTES_LIMIT);
        let matcher = matcher(&refs);

        let body = format!("prefix {} suffix", tokens[317]);
        let hit = matcher.scan(body.as_bytes()).hit().unwrap();
        assert_eq!((hit.token_id(), hit.offset()), ("canary-318", 7));
        assert_eq!(matcher.scan(b"no tokens in here"), Verdict::Allow);
    }

    #[test]
    fn debug_output_never_shows_token_text() {
        let matcher = matcher(&[TOKEN_A]);
        let verdict = matcher.scan(TOKEN_A.as_bytes());
        assert!(!format!("{matcher:?} {verdict:?}").contains(TOKEN_A));
    }
}

/// Property tests: the matcher must agree with a naive search on any input.
#[cfg(test)]
mod properties {
    use proptest::prelude::*;

    use super::*;

    /// Tokens and bodies share a two-letter alphabet, so tokens turn up in
    /// bodies by chance, overlap each other, and sit inside one another.
    fn token() -> impl Strategy<Value = String> {
        "[ab]{8,12}"
    }

    fn body() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(prop::sample::select(b"ab".to_vec()), 0..96)
    }

    /// The end position of the token occurrence that ends first, by brute force.
    fn first_end(tokens: &[&[u8]], body: &[u8]) -> Option<usize> {
        tokens
            .iter()
            .filter_map(|token| {
                body.windows(token.len())
                    .position(|window| window == *token)
                    .map(|start| start + token.len())
            })
            .min()
    }

    proptest! {
        #[test]
        fn agrees_with_a_naive_search(
            tokens in prop::collection::vec(token(), 1..6),
            body in body(),
        ) {
            let registry = Registry::from_token_list(&tokens.join("\n")).unwrap();
            let matcher = Matcher::for_registry(&registry).unwrap();
            let token_bytes: Vec<&[u8]> = tokens.iter().map(String::as_bytes).collect();

            match (matcher.scan(&body).hit(), first_end(&token_bytes, &body)) {
                (None, None) => {}
                (Some(hit), Some(expected_end)) => {
                    let found = hit.token().as_bytes();
                    let end = hit.offset() + found.len();
                    prop_assert_eq!(&body[hit.offset()..end], found);
                    prop_assert_eq!(end, expected_end);
                }
                (hit, expected) => prop_assert!(
                    false,
                    "matcher found {:?}, naive search ends at {:?}",
                    hit.map(|h| h.offset()),
                    expected
                ),
            }
        }

        #[test]
        fn a_planted_token_is_always_found(
            tokens in prop::collection::vec("[a-z0-9]{16,40}", 1..8),
            pick in any::<prop::sample::Index>(),
            before in prop::collection::vec(any::<u8>(), 0..64),
            after in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let registry = Registry::from_token_list(&tokens.join("\n")).unwrap();
            let matcher = Matcher::for_registry(&registry).unwrap();
            let planted = &tokens[pick.index(tokens.len())];

            let mut body = before;
            body.extend_from_slice(planted.as_bytes());
            body.extend_from_slice(&after);

            prop_assert!(matcher.scan(&body).is_deny());
        }

        #[test]
        fn a_body_without_token_characters_is_allowed(
            tokens in prop::collection::vec("[a-z0-9]{16,40}", 1..8),
            body in prop::collection::vec(prop::sample::select(b"ABC XYZ{}:,\n".to_vec()), 0..256),
        ) {
            let registry = Registry::from_token_list(&tokens.join("\n")).unwrap();
            let matcher = Matcher::for_registry(&registry).unwrap();
            prop_assert_eq!(matcher.scan(&body), Verdict::Allow);
        }
    }
}
