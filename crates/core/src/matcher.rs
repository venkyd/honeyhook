//! The matcher: searches a body for every token at once.
//!
//! # The exact pass
//!
//! Always on. It looks for each token byte for byte in the raw body, in a single
//! scan, however many tokens there are. A matcher with no other pass enabled
//! does exactly what upstream `anthropics/honeytokens` does.
//!
//! When a body holds more than one token, the hit is the occurrence that *ends*
//! first. That is what upstream reports, so a deployment that switches sees the
//! same `reference_id` for the same request.
//!
//! # The decoding passes
//!
//! Each is optional ([`Passes`]). They exist because ordinary tools encode what
//! they return, not to out-run an agent that is deliberately hiding what it reads.
//!
//! - [`Passes::JSON`] and [`Passes::PERCENT`] are normalisers. They undo JSON
//!   string escapes and `%XX` escapes across the whole body, repeatedly, so
//!   JSON nested in JSON is peeled level by level. Every version of the body
//!   they produce is searched.
//! - [`Passes::BASE64`] and [`Passes::HEX`] are extractors. They find runs of
//!   base64 or hex in the normalised body, decode each run, and search the
//!   result. A run is decoded at every alignment, so a token is found even when
//!   the run's true start is ambiguous. Wrapped lines read as one run.
//!
//! Decoded runs are themselves normalised and, up to [`Limits::max_depth`],
//! extracted from again. That is how base64 inside base64 is found.
//!
//! # Limits
//!
//! Decoding is bounded by [`Limits`]. When a scan would go past a limit it stops
//! and returns [`Verdict::BudgetExceeded`], never a silent allow. The exact pass
//! over the raw body always completes first, so a token present byte for byte is
//! denied whatever the limits are.

use std::fmt;
use std::ops::{BitOr, BitOrAssign};
use std::time::{Duration, Instant};

use aho_corasick::{AhoCorasick, AhoCorasickKind};

use crate::decode;
use crate::hashed::{HashedSearch, Salt};
use crate::registry::{Entry, Registry};
use crate::verdict::{Hit, Pass, Verdict};

/// Up to this much token text, the matcher builds a full DFA, as upstream does.
/// A DFA is the fastest search and does not slow down on base64 or hex, but it
/// costs memory: measured at about 555 MiB for 100,000 tokens of 32 characters
/// (3.2 MB of token text). Above the limit the matcher uses a compact automaton
/// instead: same results and about half the memory. Which is faster at that
/// scale depends on the traffic (see `crates/core/benches/RESULTS.md`). The
/// limit keeps the matcher
/// identical to upstream up to 100,000 such tokens, and caps the DFA at
/// roughly 700 MiB.
const DFA_TOKEN_BYTES_LIMIT: usize = 4 * 1024 * 1024;

/// How many times the normalisers are applied in turn to one text. Each round
/// peels one level of nesting.
const NORMALISE_ROUNDS: usize = 4;

/// The largest [`Limits::max_depth`] honoured. Extraction recurses once per level.
const MAX_DEPTH: u8 = 8;

/// Which decoding passes a matcher runs. The exact pass is always on.
///
/// Combine with `|`: `Passes::JSON | Passes::BASE64`.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Passes(u8);

impl Passes {
    /// The exact pass alone: no decoding. The default, and upstream's behaviour.
    pub const EXACT: Self = Self(0);
    /// Undo JSON string escapes.
    pub const JSON: Self = Self(1);
    /// Undo percent-encoding.
    pub const PERCENT: Self = Self(1 << 1);
    /// Decode base64 runs, standard and URL-safe.
    pub const BASE64: Self = Self(1 << 2);
    /// Decode hex runs.
    pub const HEX: Self = Self(1 << 3);
    /// Every pass.
    pub const ALL: Self = Self(0b1111);

    /// Whether every pass in `other` is enabled in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for Passes {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOrAssign for Passes {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl fmt::Debug for Passes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EXACT")?;
        for (pass, name) in [
            (Self::JSON, "JSON"),
            (Self::PERCENT, "PERCENT"),
            (Self::BASE64, "BASE64"),
            (Self::HEX, "HEX"),
        ] {
            if self.contains(pass) {
                write!(f, " | {name}")?;
            }
        }
        Ok(())
    }
}

/// Bounds on the work one scan may do in its decoding passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How many layers of base64 or hex are decoded. 1 finds a base64 token;
    /// 2 also finds base64 inside base64. Values above 8 are treated as 8.
    pub max_depth: u8,
    /// The most bytes one scan may produce by decoding, over all passes and layers.
    pub max_decoded_bytes: usize,
    /// The most time one scan may spend, checked between decoding steps.
    /// `None` means no time limit. Needs a clock, so leave it `None` on targets
    /// without one, such as bare WebAssembly.
    pub max_time: Option<Duration>,
}

impl Default for Limits {
    /// Two layers, 256 MiB decoded, no time limit. 256 MiB is about four times
    /// the largest body upstream accepts, which covers a body that is one large
    /// base64 attachment.
    fn default() -> Self {
        Self {
            max_depth: 2,
            max_decoded_bytes: 256 * 1024 * 1024,
            max_time: None,
        }
    }
}

/// How tokens are found in a text: an automaton over the tokens themselves,
/// or a rolling hash when the registry holds only their hashes.
#[derive(Clone)]
enum Search {
    Plain(AhoCorasick),
    Hashed(HashedSearch),
}

/// A compiled search over a fixed set of tokens.
///
/// A matcher owns a snapshot of the entries it was compiled from. To pick up a
/// changed registry, compile a new matcher and swap it in.
#[derive(Clone)]
pub struct Matcher {
    search: Search,
    entries: Vec<Entry>,
    passes: Passes,
    limits: Limits,
    /// Length of the shortest token. A run too short to hold it is not decoded.
    min_token_len: usize,
    /// Length of the longest token. Sets how much a streaming scan carries over.
    max_token_len: usize,
}

impl Matcher {
    /// Compiles a matcher over every token in the registry, whatever its tenant.
    /// It runs the exact pass only until [`Matcher::with_passes`] says otherwise.
    pub fn for_registry(registry: &Registry) -> Result<Self, MatcherError> {
        Self::compile(registry.entries().to_vec(), registry.salt())
    }

    /// Compiles a matcher over one tenant's tokens only.
    pub fn for_tenant(registry: &Registry, tenant: &str) -> Result<Self, MatcherError> {
        let entries: Vec<Entry> = registry.entries_for(tenant).cloned().collect();
        if entries.is_empty() {
            return Err(MatcherError::NoTokens);
        }
        Self::compile(entries, registry.salt())
    }

    fn compile(entries: Vec<Entry>, salt: Option<&Salt>) -> Result<Self, MatcherError> {
        let lengths = || entries.iter().map(Entry::token_len);
        let token_bytes: usize = lengths().sum();
        let min_token_len = lengths().min().unwrap_or(crate::token::MIN_LEN);
        let max_token_len = lengths().max().unwrap_or(crate::token::MIN_LEN);
        let search = match salt {
            Some(salt) => {
                let hashed = entries
                    .iter()
                    .enumerate()
                    .filter_map(|(index, entry)| Some((index, entry.hashed()?)));
                Search::Hashed(HashedSearch::new(salt, hashed).ok_or(MatcherError::TooLarge)?)
            }
            None => {
                let kind = if token_bytes <= DFA_TOKEN_BYTES_LIMIT {
                    AhoCorasickKind::DFA
                } else {
                    AhoCorasickKind::ContiguousNFA
                };
                // No prefilter: the library's quick pre-scan makes base64-like and
                // hex-like text several times slower, and transcripts are full of both.
                let tokens = entries
                    .iter()
                    .filter_map(|entry| Some(entry.token()?.as_bytes()));
                Search::Plain(
                    AhoCorasick::builder()
                        .kind(Some(kind))
                        .prefilter(false)
                        .build(tokens)
                        .map_err(|_| MatcherError::TooLarge)?,
                )
            }
        };
        Ok(Self {
            search,
            entries,
            passes: Passes::EXACT,
            limits: Limits::default(),
            min_token_len,
            max_token_len,
        })
    }

    /// Sets which decoding passes run.
    pub fn with_passes(mut self, passes: Passes) -> Self {
        self.passes = passes;
        self
    }

    /// Sets the bounds on decoding work.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The decoding passes this matcher runs.
    pub fn passes(&self) -> Passes {
        self.passes
    }

    /// The bounds on decoding work.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// How many tokens this matcher searches for.
    pub fn token_count(&self) -> usize {
        self.entries.len()
    }

    /// Whether this matcher was compiled from a hashed manifest. If so it
    /// holds no token text, and its hits cannot give the token.
    pub fn is_hashed(&self) -> bool {
        matches!(self.search, Search::Hashed(_))
    }

    /// Length in bytes of the longest token this matcher searches for.
    pub fn longest_token(&self) -> usize {
        self.max_token_len
    }

    /// Scans a body.
    ///
    /// Returns [`Verdict::Deny`] for the first token found, [`Verdict::Allow`]
    /// if there is none, or [`Verdict::BudgetExceeded`] if the decoding passes
    /// hit a limit before finishing.
    pub fn scan(&self, body: &[u8]) -> Verdict<'_> {
        self.scan_inner(body, None)
    }

    /// Scans with a caller's deadline as well as the configured decoding limits.
    /// The clock is checked between stages. A match already found still denies;
    /// an expired deadline with no match is reported as incomplete screening.
    pub fn scan_before(&self, body: &[u8], deadline: Instant) -> Verdict<'_> {
        self.scan_inner(body, Some(deadline))
    }

    fn scan_inner(&self, body: &[u8], deadline: Option<Instant>) -> Verdict<'_> {
        let expired = || deadline.is_some_and(|limit| Instant::now() >= limit);
        if expired() {
            return Verdict::BudgetExceeded;
        }
        let mut scan = Scan {
            matcher: self,
            decoded: 0,
            deadline,
        };
        let outcome = match scan.exact(body, Pass::Exact, true) {
            Ok(()) if self.passes == Passes::EXACT => Ok(()),
            Ok(()) if expired() => Err(Stop::Budget),
            Ok(()) => {
                if let Some(decode_deadline) = self
                    .limits
                    .max_time
                    .and_then(|limit| Instant::now().checked_add(limit))
                {
                    scan.deadline =
                        Some(deadline.map_or(decode_deadline, |d| d.min(decode_deadline)));
                }
                scan.decode(body, 0)
            }
            Err(stop) => Err(stop),
        };
        match outcome {
            Ok(()) if expired() => Verdict::BudgetExceeded,
            Ok(()) => Verdict::Allow,
            Err(Stop::Hit(hit)) => Verdict::Deny(hit),
            Err(Stop::Budget) => Verdict::BudgetExceeded,
        }
    }
}

/// A whole-text decoder that returns `None` when it has nothing to decode.
type Normaliser = fn(&[u8]) -> Option<Vec<u8>>;

/// Why a scan ended early.
enum Stop<'m> {
    Hit(Hit<'m>),
    Budget,
}

/// The state of one scan.
struct Scan<'m> {
    matcher: &'m Matcher,
    /// Bytes produced by decoding so far.
    decoded: usize,
    deadline: Option<Instant>,
}

impl<'m> Scan<'m> {
    /// The exact pass over one text. `pass` is what produced the text, and
    /// `raw` says whether it is the request body itself.
    fn exact(&self, text: &[u8], pass: Pass, raw: bool) -> Result<(), Stop<'m>> {
        let found = match &self.matcher.search {
            Search::Plain(automaton) => automaton
                .find(text)
                .map(|found| (found.pattern().as_usize(), found.start())),
            // Text built to make the hashed search expensive was not searched
            // to its end: that is a scan that did not finish.
            Search::Hashed(search) => search.search(text).map_err(|_| Stop::Budget)?,
        };
        match found {
            Some((index, start)) => Err(Stop::Hit(Hit {
                entry: &self.matcher.entries[index],
                pass,
                offset: raw.then_some(start),
            })),
            None => Ok(()),
        }
    }

    /// Accounts for `bytes` of decoded output and checks both limits.
    fn charge(&mut self, bytes: usize) -> Result<(), Stop<'m>> {
        self.decoded = self.decoded.saturating_add(bytes);
        if self.decoded > self.matcher.limits.max_decoded_bytes {
            return Err(Stop::Budget);
        }
        match self.deadline {
            Some(deadline) if Instant::now() >= deadline => Err(Stop::Budget),
            _ => Ok(()),
        }
    }

    /// Runs the decoding passes over a text the exact pass has already cleared.
    /// `depth` is how many extraction layers lie between the text and the body.
    fn decode(&mut self, text: &[u8], depth: u8) -> Result<(), Stop<'m>> {
        let passes = self.matcher.passes;

        // Normalise. Every version is searched, because a normaliser can
        // destroy a token as well as reveal one: a token that itself contains
        // `%41` is gone once percent-decoding has run.
        let mut normalised: Option<Vec<u8>> = None;
        for _ in 0..NORMALISE_ROUNDS {
            let mut changed = false;
            let steps: [(Passes, Pass, Normaliser); 2] = [
                (Passes::JSON, Pass::Json, decode::json_unescape),
                (Passes::PERCENT, Pass::Percent, decode::percent_decode),
            ];
            for (flag, pass, normalise) in steps {
                if !passes.contains(flag) {
                    continue;
                }
                let current = normalised.as_deref().unwrap_or(text);
                // A normaliser never grows its input, so this bounds the work
                // before it is done.
                if self.decoded.saturating_add(current.len())
                    > self.matcher.limits.max_decoded_bytes
                    && needs(flag, current)
                {
                    return Err(Stop::Budget);
                }
                if let Some(next) = normalise(current) {
                    self.charge(next.len())?;
                    self.exact(&next, pass, false)?;
                    normalised = Some(next);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        // Extract. Only the fully normalised text is searched for runs: a
        // normaliser leaves base64 and hex digits alone, so every run in an
        // earlier version is still there, at worst joined to a neighbour, and
        // decoding at every alignment absorbs that.
        if depth >= self.matcher.limits.max_depth.min(MAX_DEPTH) {
            return Ok(());
        }
        let text = normalised.as_deref().unwrap_or(text);
        let min_len = self.matcher.min_token_len;
        let mut digits = Vec::new();
        let mut decoded = Vec::new();

        if passes.contains(Passes::BASE64) {
            // Four base64 digits make three bytes, so a run has four alignments.
            let min_sextets = (min_len * 8).div_ceil(6);
            let mut pos = 0;
            while decode::next_base64_run(text, &mut pos, min_sextets, &mut digits) {
                for phase in 0..4 {
                    let run = &digits[phase..];
                    if run.len() < min_sextets {
                        break;
                    }
                    self.charge(decode::sextets_decoded_len(run.len()))?;
                    decode::decode_sextets(run, &mut decoded);
                    self.exact(&decoded, Pass::Base64, false)?;
                    self.decode(&decoded, depth + 1)?;
                }
            }
        }

        if passes.contains(Passes::HEX) {
            // Two hex digits make one byte, so a run has two alignments.
            let min_nibbles = min_len * 2;
            let mut pos = 0;
            while decode::next_hex_run(text, &mut pos, min_nibbles, &mut digits) {
                for phase in 0..2 {
                    let run = &digits[phase..];
                    if run.len() < min_nibbles {
                        break;
                    }
                    self.charge(run.len() / 2)?;
                    decode::decode_nibbles(run, &mut decoded);
                    self.exact(&decoded, Pass::Hex, false)?;
                    self.decode(&decoded, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}

/// Whether a normaliser could have anything to do on this text. Used so that a
/// text with nothing to decode never trips the byte budget.
fn needs(flag: Passes, text: &[u8]) -> bool {
    let marker = if flag == Passes::JSON { b'\\' } else { b'%' };
    text.contains(&marker)
}

impl fmt::Debug for Matcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Matcher")
            .field("tokens", &self.entries.len())
            .field("passes", &self.passes)
            .field("limits", &self.limits)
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

/// Encoders for building test bodies. The crate itself only decodes.
#[cfg(test)]
pub(crate) mod encode {
    const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    fn base64_with(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let bits = chunk
                .iter()
                .fold(0u32, |acc, &byte| (acc << 8) | u32::from(byte))
                << (8 * (3 - chunk.len()));
            for i in 0..=chunk.len() {
                out.push(alphabet[((bits >> (18 - 6 * i)) & 63) as usize] as char);
            }
            if pad {
                out.push_str(&"=".repeat(3 - chunk.len()));
            }
        }
        out
    }

    pub fn base64(data: &[u8]) -> String {
        base64_with(data, STANDARD, true)
    }

    pub fn base64_url(data: &[u8]) -> String {
        base64_with(data, URL_SAFE, false)
    }

    /// Breaks text into lines of `width` characters, as `base64` and `xxd -p` do.
    pub fn wrap(text: &str, width: usize, line_end: &str) -> String {
        text.as_bytes()
            .chunks(width)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join(line_end)
    }

    pub fn hex(data: &[u8]) -> String {
        use std::fmt::Write;
        data.iter().fold(String::new(), |mut out, byte| {
            write!(out, "{byte:02x}").unwrap();
            out
        })
    }

    /// Escapes text for a JSON string the way most encoders do.
    pub fn json(text: &str) -> String {
        let mut out = String::new();
        for character in text.chars() {
            match character {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                other => out.push(other),
            }
        }
        out
    }

    /// Escapes text the way an HTML-safe JSON encoder does: `=`, `'`, `+`, `<`,
    /// `>` and `&` become `\uXXXX` as well.
    pub fn json_html_safe(text: &str) -> String {
        json(text)
            .chars()
            .map(|character| match character {
                '=' | '\'' | '+' | '<' | '>' | '&' => format!("\\u{:04x}", character as u32),
                other => other.to_string(),
            })
            .collect()
    }

    /// Percent-encodes everything outside the unreserved set.
    pub fn percent(text: &str) -> String {
        text.bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                    (byte as char).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect()
    }

    #[test]
    fn the_test_encoders_are_right() {
        assert_eq!(base64(b"hello world"), "aGVsbG8gd29ybGQ=");
        assert_eq!(base64(b"hello worl"), "aGVsbG8gd29ybA==");
        assert_eq!(base64_url(&[0xFB, 0xFF, 0xBF, 0xFB]), "-_-_-w");
        assert_eq!(hex(b"hi!"), "686921");
        assert_eq!(wrap("abcdefg", 3, "\n"), "abc\ndef\ng");
        assert_eq!(json("a\"b\nc"), "a\\\"b\\nc");
        assert_eq!(json_html_safe("k=v"), "k\\u003dv");
        assert_eq!(percent("a=b c"), "a%3Db%20c");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
    const TOKEN_B: &str = "hh0a7715e2c9d84f1b6e3a5c02";
    /// A token with characters that encoders like to escape.
    const TOKEN_SPECIAL: &str = "key=v'al+ue%41-0123456789";

    fn matcher(tokens: &[&str]) -> Matcher {
        let registry = Registry::from_token_list(&tokens.join("\n")).unwrap();
        Matcher::for_registry(&registry).unwrap()
    }

    /// A matcher for [`TOKEN_A`] and [`TOKEN_SPECIAL`] with the given passes.
    fn decoding(passes: Passes) -> Matcher {
        matcher(&[TOKEN_A, TOKEN_SPECIAL]).with_passes(passes)
    }

    /// A request body with `content` as a JSON string value.
    fn body(content: &str) -> Vec<u8> {
        format!(
            r#"{{"messages":[{{"role":"user","content":"{}"}}]}}"#,
            encode::json(content)
        )
        .into_bytes()
    }

    // The exact pass.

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
            assert_eq!(hit.offset(), Some(offset), "{body}");
            assert_eq!(hit.token_id(), "canary-1");
            assert_eq!(hit.tenant(), "default");
            assert_eq!(hit.token().unwrap().as_str(), TOKEN_A);
            assert_eq!(hit.pass(), Pass::Exact);
        }
    }

    #[test]
    fn finds_a_token_among_bytes_that_are_not_text() {
        let matcher = matcher(&[TOKEN_A]);
        let mut body = vec![0xFF, 0x00, 0xFE];
        body.extend_from_slice(TOKEN_A.as_bytes());
        body.extend_from_slice(&[0x80, 0x00]);
        assert_eq!(matcher.scan(&body).hit().unwrap().offset(), Some(3));
    }

    #[test]
    fn the_exact_pass_alone_does_not_decode() {
        let matcher = matcher(&[TOKEN_A]);
        assert_eq!(matcher.passes(), Passes::EXACT);
        let upper = TOKEN_A.to_uppercase();
        let truncated = &TOKEN_A[..TOKEN_A.len() - 1];
        let split = format!("{} {}", &TOKEN_A[..10], &TOKEN_A[10..]);
        let base64 = encode::base64(TOKEN_A.as_bytes());
        let hex = encode::hex(TOKEN_A.as_bytes());
        for body in [upper.as_str(), truncated, split.as_str(), &base64, &hex] {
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
        assert_eq!((hit.token_id(), hit.offset()), ("canary-2", Some(4)));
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
        let tokens: Vec<String> = (0..21_000)
            .map(|i| format!("{i:05}{}", "k".repeat(200)))
            .collect();
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        assert!(tokens.iter().map(String::len).sum::<usize>() > DFA_TOKEN_BYTES_LIMIT);
        let matcher = matcher(&refs);

        let body = format!("prefix {} suffix", tokens[317]);
        let hit = matcher.scan(body.as_bytes()).hit().unwrap();
        assert_eq!((hit.token_id(), hit.offset()), ("canary-318", Some(7)));
        assert_eq!(matcher.scan(b"no tokens in here"), Verdict::Allow);
    }

    #[test]
    fn debug_output_never_shows_token_text() {
        let matcher = matcher(&[TOKEN_A]).with_passes(Passes::ALL);
        let verdict = matcher.scan(TOKEN_A.as_bytes());
        let shown = format!("{matcher:?} {verdict:?}");
        assert!(!shown.contains(TOKEN_A));
        assert!(shown.contains("EXACT | JSON | PERCENT | BASE64 | HEX"));
    }

    // The decoding passes.

    fn assert_found(matcher: &Matcher, body: &[u8], pass: Pass) {
        let hit = matcher
            .scan(body)
            .hit()
            .unwrap_or_else(|| panic!("not found in: {}", String::from_utf8_lossy(body)));
        assert_eq!(hit.pass(), pass);
        assert_eq!(hit.offset(), None);
    }

    #[test]
    fn finds_base64_at_every_alignment() {
        let matcher = decoding(Passes::BASE64);
        for lead in ["", "x", "xy", "xyz"] {
            let encoded = encode::base64(format!("{lead}SECRET={TOKEN_A}\n").as_bytes());
            assert_found(&matcher, &body(&encoded), Pass::Base64);
        }
    }

    #[test]
    fn finds_base64_when_the_run_start_is_ambiguous() {
        // Text that is itself base64 digits runs straight into the encoded
        // data, so the run starts 1, 2 or 3 digits early.
        let matcher = decoding(Passes::BASE64);
        let encoded = encode::base64(TOKEN_A.as_bytes());
        for lead in ["v", "id", "key", "data-", "path/to/"] {
            assert_found(&matcher, &body(&format!("{lead}{encoded}")), Pass::Base64);
        }
    }

    #[test]
    fn finds_url_safe_and_unpadded_base64() {
        let matcher = decoding(Passes::BASE64);
        let mut data = vec![0xFB, 0xFF, 0xBF];
        data.extend_from_slice(TOKEN_A.as_bytes());
        let encoded = encode::base64_url(&data);
        assert!(encoded.starts_with("-_-_"));
        assert_found(&matcher, &body(&encoded), Pass::Base64);
    }

    #[test]
    fn finds_wrapped_base64_inside_a_json_string() {
        // What `base64` or a PEM block looks like once it is in a request:
        // the line breaks are JSON escapes, two characters each.
        let matcher = decoding(Passes::JSON | Passes::BASE64);
        let encoded = encode::base64(format!("user=admin\npass={TOKEN_A}\nhost=db\n").as_bytes());
        for (width, line_end) in [(76, "\n"), (64, "\r\n"), (20, "\n")] {
            let wrapped = encode::wrap(&encoded, width, line_end);
            assert_found(&matcher, &body(&wrapped), Pass::Base64);
        }

        // Without the JSON pass the escaped line breaks split the run.
        let wrapped = encode::wrap(&encoded, 20, "\n");
        assert_eq!(
            decoding(Passes::BASE64).scan(&body(&wrapped)),
            Verdict::Allow
        );
    }

    #[test]
    fn finds_base64_in_json_nested_in_json() {
        let matcher = decoding(Passes::JSON | Passes::BASE64);
        let encoded = encode::wrap(&encode::base64(TOKEN_A.as_bytes()), 16, "\n");
        let inner = format!(r#"{{"stdout":"{}"}}"#, encode::json(&encoded));
        let innermost = format!(r#"{{"result":"{}"}}"#, encode::json(&inner));
        assert_found(&matcher, &body(&innermost), Pass::Base64);
    }

    #[test]
    fn finds_hex_in_its_common_layouts() {
        let matcher = decoding(Passes::JSON | Passes::HEX);
        let plain = encode::hex(format!("KEY={TOKEN_A};").as_bytes());
        let spaced = encode::wrap(&plain, 2, " ");
        let colons = encode::wrap(&plain, 2, ":");
        let wrapped = encode::wrap(&plain, 60, "\n");
        let odd_start = format!("f{plain}");
        for layout in [
            plain.clone(),
            plain.to_uppercase(),
            spaced,
            colons,
            wrapped,
            odd_start,
        ] {
            assert_found(&matcher, &body(&layout), Pass::Hex);
        }
    }

    #[test]
    fn finds_a_token_behind_json_escapes() {
        let matcher = decoding(Passes::JSON);
        let escaped = encode::json_html_safe(TOKEN_SPECIAL);
        assert_ne!(escaped, TOKEN_SPECIAL);

        let once = format!(r#"{{"content":"{escaped}"}}"#);
        assert_found(&matcher, once.as_bytes(), Pass::Json);

        let twice = format!(r#"{{"content":"{}"}}"#, encode::json(&once));
        assert_found(&matcher, twice.as_bytes(), Pass::Json);

        assert_eq!(
            decoding(Passes::EXACT).scan(once.as_bytes()),
            Verdict::Allow
        );
    }

    #[test]
    fn finds_a_token_behind_percent_encoding() {
        let matcher = decoding(Passes::PERCENT);
        let encoded = encode::percent(TOKEN_SPECIAL);
        assert_ne!(encoded, TOKEN_SPECIAL);
        assert_found(
            &matcher,
            format!("GET /?q={encoded} HTTP/1.1").as_bytes(),
            Pass::Percent,
        );

        let twice = encode::percent(&encoded);
        assert_found(&matcher, twice.as_bytes(), Pass::Percent);
    }

    #[test]
    fn finds_percent_encoded_base64() {
        let mut data = vec![0xFB, 0xFF, 0xBF];
        data.extend_from_slice(TOKEN_A.as_bytes());
        let encoded = encode::percent(&encode::base64(&data));
        assert!(encoded.contains("%2B") && encoded.contains("%2F") && encoded.contains("%3D"));

        assert_found(
            &decoding(Passes::PERCENT | Passes::BASE64),
            encoded.as_bytes(),
            Pass::Base64,
        );
    }

    #[test]
    fn a_normaliser_does_not_hide_a_token_it_would_destroy() {
        // TOKEN_SPECIAL contains `%41`. It appears after JSON unescaping and
        // would vanish after percent-decoding, so both versions are searched.
        let escaped = encode::json_html_safe(TOKEN_SPECIAL);
        assert_found(&decoding(Passes::ALL), escaped.as_bytes(), Pass::Json);
    }

    #[test]
    fn finds_double_encoding_up_to_the_depth_limit() {
        let base64 = |data: &str| encode::base64(data.as_bytes());
        let hex = |data: &str| encode::hex(data.as_bytes());
        let depth = |max_depth| {
            decoding(Passes::ALL).with_limits(Limits {
                max_depth,
                ..Limits::default()
            })
        };
        for double in [
            base64(&base64(TOKEN_A)),
            hex(&base64(TOKEN_A)),
            base64(&hex(TOKEN_A)),
            base64(&encode::wrap(&base64(TOKEN_A), 12, "\n")),
        ] {
            assert!(depth(2).scan(&body(&double)).is_deny(), "{double}");
            assert_eq!(depth(1).scan(&body(&double)), Verdict::Allow, "{double}");
            assert_eq!(depth(0).scan(&body(&double)), Verdict::Allow, "{double}");
        }
        let triple = base64(&base64(&base64(TOKEN_A)));
        assert!(depth(3).scan(&body(&triple)).is_deny());
        assert_eq!(depth(2).scan(&body(&triple)), Verdict::Allow);
    }

    #[test]
    fn allows_lookalikes() {
        let matcher = decoding(Passes::ALL);
        let lookalikes = [
            encode::base64(b"just an ordinary attachment, nothing planted in here at all"),
            encode::hex(b"sha256 of something harmless, twice over"),
            "550e8400-e29b-41d4-a716-446655440000".to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            "/usr/local/lib/python3.12/site-packages/urllib3/util/ssl_match_hostname.py"
                .to_string(),
            "100% done; 50%2 off; C:\\new\\table\\u00zz".to_string(),
            encode::base64(TOKEN_B.as_bytes()),
            TOKEN_A[..TOKEN_A.len() - 1].to_string(),
        ];
        for lookalike in &lookalikes {
            assert_eq!(
                matcher.scan(&body(lookalike)),
                Verdict::Allow,
                "{lookalike}"
            );
        }
        assert_eq!(matcher.scan(&body(&lookalikes.join("\n"))), Verdict::Allow);
    }

    // Limits.

    fn limited(max_decoded_bytes: usize) -> Matcher {
        decoding(Passes::ALL).with_limits(Limits {
            max_decoded_bytes,
            ..Limits::default()
        })
    }

    #[test]
    fn an_exceeded_byte_budget_is_its_own_verdict() {
        let encoded = encode::base64(format!("{}{TOKEN_A}", "padding ".repeat(64)).as_bytes());
        assert!(limited(usize::MAX).scan(encoded.as_bytes()).is_deny());
        assert_eq!(
            limited(100).scan(encoded.as_bytes()),
            Verdict::BudgetExceeded
        );
        assert_eq!(limited(0).scan(encoded.as_bytes()), Verdict::BudgetExceeded);
    }

    #[test]
    fn junk_padding_cannot_turn_a_hit_into_an_allow() {
        // Padding ahead of an encoded token uses up the budget. The answer
        // must then be "budget exceeded", never "allow".
        let junk = encode::base64(&[0x55; 3000]);
        let token = encode::base64(TOKEN_A.as_bytes());
        let padded = format!("{junk} {token}");
        assert_eq!(
            limited(1000).scan(padded.as_bytes()),
            Verdict::BudgetExceeded
        );
    }

    #[test]
    fn a_raw_token_is_denied_whatever_the_budget() {
        let encoded = encode::base64(&[0x55; 3000]);
        let padded = format!("{encoded} {TOKEN_A}");
        assert!(limited(0).scan(padded.as_bytes()).is_deny());
    }

    #[test]
    fn a_body_with_nothing_to_decode_never_trips_the_budget() {
        assert_eq!(limited(0).scan(b"plain words, no escapes."), Verdict::Allow);
    }

    #[test]
    fn the_normalisers_respect_the_byte_budget() {
        let escaped = body(&format!("line one\nline two {}", "x".repeat(200)));
        let matcher = decoding(Passes::JSON).with_limits(Limits {
            max_decoded_bytes: 50,
            ..Limits::default()
        });
        assert_eq!(matcher.scan(&escaped), Verdict::BudgetExceeded);
    }

    #[test]
    fn an_exceeded_time_budget_is_its_own_verdict() {
        let matcher = decoding(Passes::ALL).with_limits(Limits {
            max_time: Some(Duration::ZERO),
            ..Limits::default()
        });
        let encoded = encode::base64(TOKEN_A.as_bytes());
        assert_eq!(matcher.scan(encoded.as_bytes()), Verdict::BudgetExceeded);
        // The exact pass does not consult the clock.
        assert!(matcher.scan(TOKEN_A.as_bytes()).is_deny());
    }

    #[test]
    fn the_depth_limit_is_capped() {
        let matcher = decoding(Passes::ALL).with_limits(Limits {
            max_depth: u8::MAX,
            ..Limits::default()
        });
        let mut nested = TOKEN_A.to_string();
        for _ in 0..MAX_DEPTH {
            nested = encode::base64(nested.as_bytes());
        }
        assert!(matcher.scan(nested.as_bytes()).is_deny());
        let deeper = encode::base64(nested.as_bytes());
        assert_eq!(matcher.scan(deeper.as_bytes()), Verdict::Allow);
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

    /// One layer of encoding a tool might apply to its output.
    #[derive(Debug, Clone, Copy)]
    enum Layer {
        Base64,
        Base64Url,
        Base64Wrapped,
        Hex,
        HexSpaced,
    }

    impl Layer {
        fn apply(self, data: &[u8]) -> String {
            match self {
                Self::Base64 => encode::base64(data),
                Self::Base64Url => encode::base64_url(data),
                Self::Base64Wrapped => encode::wrap(&encode::base64(data), 76, "\n"),
                Self::Hex => encode::hex(data),
                Self::HexSpaced => encode::wrap(&encode::hex(data), 2, " "),
            }
        }
    }

    fn layer() -> impl Strategy<Value = Layer> {
        prop::sample::select(vec![
            Layer::Base64,
            Layer::Base64Url,
            Layer::Base64Wrapped,
            Layer::Hex,
            Layer::HexSpaced,
        ])
    }

    // Hashed manifests.

    /// The same tokens loaded twice: as plaintext, and through a hashed manifest.
    fn plain_and_hashed(tokens: &[&str]) -> (Matcher, Matcher) {
        let entries: Vec<String> = tokens
            .iter()
            .enumerate()
            .map(|(i, token)| format!(r#"{{"id":"t{i}","token":"{token}"}}"#))
            .collect();
        let manifest = format!(r#"{{"version":1,"tokens":[{}]}}"#, entries.join(","));
        let plain = Registry::from_manifest(manifest.as_bytes()).unwrap();
        let salt = crate::hashed::Salt::new([42; 32]);
        let hashed_manifest = plain.to_hashed_manifest(&salt).unwrap();
        for token in tokens {
            assert!(
                !hashed_manifest.contains(token),
                "a hashed manifest holds no token text"
            );
        }
        let hashed = Registry::from_manifest(hashed_manifest.as_bytes()).unwrap();
        assert!(hashed.is_hashed() && !plain.is_hashed());
        (
            Matcher::for_registry(&plain).unwrap(),
            Matcher::for_registry(&hashed).unwrap(),
        )
    }

    const LONG_A: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
    const LONG_B: &str = "sk_live_aB3dE6gH9jK2mN5pQ8sT1vW4";

    #[test]
    fn a_hashed_matcher_finds_what_the_plain_one_finds() {
        let (plain, hashed) = plain_and_hashed(&[LONG_A, LONG_B]);
        for body in [
            format!("export KEY={LONG_A}"),
            LONG_B.to_string(),
            format!("a {LONG_B} b {LONG_A} c"),
            "nothing here".to_string(),
            LONG_A[1..].to_string(),
        ] {
            let (p, h) = (plain.scan(body.as_bytes()), hashed.scan(body.as_bytes()));
            assert_eq!(p.is_deny(), h.is_deny(), "{}", body.len());
            if let (Some(p), Some(h)) = (p.hit(), h.hit()) {
                assert_eq!(
                    (p.token_id(), p.offset(), p.pass()),
                    (h.token_id(), h.offset(), h.pass())
                );
                assert!(p.token().is_some());
                assert!(h.token().is_none(), "a hashed matcher has no token to give");
            }
        }
        assert_eq!(hashed.token_count(), 2);
        assert_eq!(hashed.longest_token(), LONG_B.len());
    }

    #[test]
    fn a_hashed_matcher_decodes_and_streams_like_the_plain_one() {
        let (plain, hashed) = plain_and_hashed(&[LONG_A, LONG_B]);
        let (plain, hashed) = (
            plain.with_passes(Passes::ALL),
            hashed.with_passes(Passes::ALL),
        );
        let line = format!("KEY={LONG_A}\n");
        for body in [
            encode::base64(line.as_bytes()),
            encode::hex(line.as_bytes()),
            encode::base64(encode::hex(line.as_bytes()).as_bytes()),
            encode::json_html_safe(&line),
        ] {
            let (p, h) = (plain.scan(body.as_bytes()), hashed.scan(body.as_bytes()));
            assert!(p.is_deny());
            assert_eq!(p.hit().unwrap().pass(), h.hit().unwrap().pass());
            for size in [1, 9, 100] {
                let mut stream = hashed.stream();
                for piece in body.as_bytes().chunks(size) {
                    stream.push(piece);
                }
                assert!(stream.finish().is_deny());
            }
        }
    }

    #[test]
    fn a_hashed_matcher_can_be_limited_to_a_tenant() {
        let manifest = format!(
            r#"{{"version":1,"tokens":[{{"id":"a","tenant":"one","token":"{LONG_A}"}},{{"id":"b","tenant":"two","token":"{LONG_B}"}}]}}"#
        );
        let plain = Registry::from_manifest(manifest.as_bytes()).unwrap();
        let hashed = plain
            .to_hashed_manifest(&crate::hashed::Salt::new([1; 32]))
            .unwrap();
        let hashed = Registry::from_manifest(hashed.as_bytes()).unwrap();
        let one = Matcher::for_tenant(&hashed, "one").unwrap();
        assert!(one.scan(LONG_A.as_bytes()).is_deny());
        assert!(!one.scan(LONG_B.as_bytes()).is_deny());
    }

    proptest! {
        #[test]
        fn hashed_and_plain_matchers_agree(
            before in "[ -~\n]{0,200}",
            after in "[ -~\n]{0,200}",
            planted in prop::option::of(prop::sample::select(vec![LONG_A, LONG_B])),
            cut in 0..40usize,
        ) {
            let (plain, hashed) = plain_and_hashed(&[LONG_A, LONG_B]);
            // Sometimes a token with its end cut off, which must not match.
            let token = planted.map(|t| &t[..t.len() - cut.min(3) % 2]).unwrap_or("");
            let body = format!("{before}{token}{after}");
            let (p, h) = (plain.scan(body.as_bytes()), hashed.scan(body.as_bytes()));
            prop_assert_eq!(p.is_deny(), h.is_deny());
            if let (Some(p), Some(h)) = (p.hit(), h.hit()) {
                prop_assert_eq!((p.token_id(), p.offset()), (h.token_id(), h.offset()));
            }
        }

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
                    let found = hit.token().unwrap().as_bytes();
                    let start = hit.offset().unwrap();
                    prop_assert_eq!(&body[start..start + found.len()], found);
                    prop_assert_eq!(start + found.len(), expected_end);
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
            passes in 0u8..16,
        ) {
            let registry = Registry::from_token_list(&tokens.join("\n")).unwrap();
            let matcher = Matcher::for_registry(&registry).unwrap().with_passes(Passes(passes));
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

        /// A token under one or two layers of encoding, surrounded by other
        /// data inside the encoding, placed in a JSON string that is itself
        /// escaped once or twice.
        #[test]
        fn an_encoded_token_is_always_found(
            token in "[!-~&&[^\"\\\\/<>&]]{16,40}",
            before in prop::collection::vec(any::<u8>(), 0..48),
            after in prop::collection::vec(any::<u8>(), 0..48),
            layers in prop::collection::vec(layer(), 1..=2),
            nested_json in any::<bool>(),
        ) {
            // Through the manifest, not the token list: there a leading `#`
            // would make the line a comment.
            let manifest = format!(r#"{{"version":1,"tokens":[{{"id":"t","token":"{token}"}}]}}"#);
            let registry = Registry::from_manifest(manifest.as_bytes()).unwrap();
            let matcher = Matcher::for_registry(&registry).unwrap().with_passes(Passes::ALL);

            let mut data = before;
            data.extend_from_slice(token.as_bytes());
            data.extend_from_slice(&after);
            let mut encoded = String::new();
            for layer in &layers {
                encoded = layer.apply(&data);
                data = encoded.clone().into_bytes();
            }

            let mut content = encode::json(&encoded);
            if nested_json {
                content = encode::json(&format!(r#"{{"stdout":"{content}"}}"#));
            }
            let body = format!(r#"{{"role":"tool","content":"{content}"}}"#);

            prop_assert!(matcher.scan(body.as_bytes()).is_deny(), "{}", body);
        }

        /// Any bytes at all, under any passes and tight limits: the scan
        /// returns, and returns the same thing twice.
        #[test]
        fn any_input_gets_a_stable_verdict(
            body in prop::collection::vec(any::<u8>(), 0..512),
            passes in 0u8..16,
            max_depth in 0u8..4,
            max_decoded_bytes in prop::sample::select(vec![0usize, 64, 4096, usize::MAX]),
        ) {
            let registry = Registry::from_token_list("hh9f2c61d07ab34e5c8a1f6b3d").unwrap();
            let matcher = Matcher::for_registry(&registry)
                .unwrap()
                .with_passes(Passes(passes))
                .with_limits(Limits { max_depth, max_decoded_bytes, max_time: None });
            prop_assert_eq!(matcher.scan(&body), matcher.scan(&body));
        }

        /// Text made only of base64 and hex digits is the worst case for the
        /// extractors. It must never be denied when no token is in it.
        #[test]
        fn digits_alone_are_never_denied(
            body in "[A-Za-z0-9+/=\\n -]{0,400}",
        ) {
            let registry = Registry::from_token_list("hh9f2c61d07ab34e5c8a1f6b3d!").unwrap();
            let matcher = Matcher::for_registry(&registry).unwrap().with_passes(Passes::ALL);
            prop_assert!(!matcher.scan(body.as_bytes()).is_deny());
        }
    }
}
