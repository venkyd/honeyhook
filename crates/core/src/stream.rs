//! Scanning a body that arrives in pieces.
//!
//! A gateway or proxy sees a request as a series of network reads, and a token
//! can be split across two of them. A [`StreamScanner`] takes the pieces in
//! order and finds such a token.
//!
//! # How it works
//!
//! The scanner keeps the last part of what it has seen, called the window.
//! When a new chunk arrives it scans the window joined to the start of the
//! chunk, then the chunk itself. Both scans are ordinary [`Matcher::scan`]
//! calls, so a streamed scan and a whole-body scan cannot drift apart.
//!
//! # What is guaranteed
//!
//! - **Exact pass.** The result is the same as scanning the whole body at
//!   once, however the body is split: the same token and the same offset.
//! - **Decoding passes.** An encoded token that lies inside one chunk is
//!   found. One that straddles a chunk boundary is found if its encoded form
//!   is no longer than the window. The default window is 36 times the longest
//!   token plus 64 bytes, which covers two nested layers of the most verbose
//!   encoding (`\uXXXX`, six characters per byte). Use
//!   [`StreamScanner::with_window`] for more.
//!
//! # What the host must do
//!
//! - **Bound the stream.** [`Limits`](crate::Limits) apply to each chunk on
//!   its own, not to the stream as a whole.
//! - **Hold the bytes back until the verdict.** The scanner only reports; a
//!   chunk that has already been forwarded cannot be recalled.
//!
//! ```
//! use honeyhook_core::{Matcher, Registry};
//!
//! let registry = Registry::from_token_list("hh9f2c61d07ab34e5c8a1f6b3d")?;
//! let matcher = Matcher::for_registry(&registry)?;
//!
//! let mut stream = matcher.stream();
//! assert!(!stream.push(b"export KEY=hh9f2c61d0").is_deny());
//! assert!(stream.push(b"7ab34e5c8a1f6b3d\n").is_deny());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;

use crate::matcher::{Matcher, Passes};
use crate::verdict::{Hit, Verdict};

/// With decoding on, the default window is this many times the longest token,
/// plus [`WINDOW_SLACK`].
const WINDOW_FACTOR: usize = 36;

/// Room for line breaks and padding around an encoded token.
const WINDOW_SLACK: usize = 64;

impl Matcher {
    /// Starts a scan of a body that will arrive in pieces. See the
    /// [`stream`](crate::stream) module for what is guaranteed.
    pub fn stream(&self) -> StreamScanner<'_> {
        let exact_window = self.longest_token().saturating_sub(1);
        let window = if self.passes() == Passes::EXACT {
            exact_window
        } else {
            self.longest_token()
                .saturating_mul(WINDOW_FACTOR)
                .saturating_add(WINDOW_SLACK)
        };
        StreamScanner {
            matcher: self,
            window,
            tail: Vec::new(),
            seam: Vec::new(),
            seen: 0,
            hit: None,
            budget_exceeded: false,
        }
    }
}

/// A scan in progress over a body that arrives in pieces.
///
/// Made by [`Matcher::stream`]. Hand it each piece with
/// [`push`](Self::push), in order. Use one scanner per body.
pub struct StreamScanner<'m> {
    matcher: &'m Matcher,
    /// How many bytes are carried over from one chunk to the next.
    window: usize,
    /// The last `window` bytes seen, or fewer near the start.
    tail: Vec<u8>,
    /// Scratch space: the tail joined to the start of the current chunk.
    seam: Vec<u8>,
    /// Bytes pushed so far.
    seen: usize,
    hit: Option<Hit<'m>>,
    budget_exceeded: bool,
}

impl<'m> StreamScanner<'m> {
    /// Sets how many bytes are carried over from one chunk to the next. A
    /// larger window finds longer encoded tokens across a chunk boundary, and
    /// costs a second scan of that many bytes per chunk. It is never set below
    /// what the exact pass needs. Call this before the first `push`.
    pub fn with_window(mut self, bytes: usize) -> Self {
        self.window = bytes.max(self.matcher.longest_token().saturating_sub(1));
        self
    }

    /// How many bytes are carried over from one chunk to the next.
    pub fn window(&self) -> usize {
        self.window
    }

    /// How many bytes have been pushed.
    pub fn bytes_seen(&self) -> usize {
        self.seen
    }

    /// Scans the next piece of the body and returns the verdict for
    /// everything pushed so far.
    ///
    /// Once a token has been found the answer stays [`Verdict::Deny`] and
    /// later pieces are not scanned. [`Verdict::BudgetExceeded`] also stays,
    /// unless a later piece holds a token.
    pub fn push(&mut self, chunk: &[u8]) -> Verdict<'m> {
        if self.hit.is_none() && !chunk.is_empty() {
            self.scan(chunk);
            self.keep_tail(chunk);
            self.seen = self.seen.saturating_add(chunk.len());
        }
        self.verdict()
    }

    /// The verdict for everything pushed so far.
    pub fn verdict(&self) -> Verdict<'m> {
        match self.hit {
            Some(hit) => Verdict::Deny(hit),
            None if self.budget_exceeded => Verdict::BudgetExceeded,
            None => Verdict::Allow,
        }
    }

    /// Ends the scan and returns the verdict for the whole body.
    pub fn finish(self) -> Verdict<'m> {
        self.verdict()
    }

    fn scan(&mut self, chunk: &[u8]) {
        let matcher = self.matcher;
        if self.tail.is_empty() {
            self.record(matcher.scan(chunk), self.seen);
            return;
        }
        // The seam first: anything in it ends before anything found only in
        // the rest of the chunk, which keeps the first token to end the one
        // reported, as in a whole-body scan.
        let tail_start = self.seen - self.tail.len();
        self.seam.clear();
        self.seam.extend_from_slice(&self.tail);
        self.seam
            .extend_from_slice(&chunk[..chunk.len().min(self.window)]);
        let verdict = matcher.scan(&self.seam);
        self.record(verdict, tail_start);
        // A chunk no longer than the window was wholly inside the seam.
        if self.hit.is_none() && chunk.len() > self.window {
            self.record(matcher.scan(chunk), self.seen);
        }
    }

    /// Notes the result of one scan. `base` is where the scanned text starts
    /// in the stream.
    fn record(&mut self, verdict: Verdict<'m>, base: usize) {
        match verdict {
            Verdict::Deny(mut hit) => {
                hit.offset = hit.offset.map(|offset| base.saturating_add(offset));
                self.hit = Some(hit);
            }
            Verdict::BudgetExceeded => self.budget_exceeded = true,
            Verdict::Allow => {}
        }
    }

    /// Keeps the last `window` bytes of everything seen, `chunk` included.
    fn keep_tail(&mut self, chunk: &[u8]) {
        if chunk.len() >= self.window {
            self.tail.clear();
            self.tail
                .extend_from_slice(&chunk[chunk.len() - self.window..]);
        } else {
            let excess = (self.tail.len() + chunk.len()).saturating_sub(self.window);
            self.tail.drain(..excess);
            self.tail.extend_from_slice(chunk);
        }
    }
}

/// Shows the scanner's progress. The bytes it carries over are left out,
/// because they can hold part of a token.
impl fmt::Debug for StreamScanner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamScanner")
            .field("window", &self.window)
            .field("bytes_seen", &self.seen)
            .field("verdict", &self.verdict())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::matcher::{Limits, encode};
    use crate::registry::Registry;
    use crate::verdict::Pass;

    const TOKEN_A: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
    const TOKEN_B: &str = "zz-second-token-0123456789-with-a-longer-body";

    fn matcher(passes: Passes) -> Matcher {
        let registry = Registry::from_token_list(&format!("{TOKEN_A}\n{TOKEN_B}")).unwrap();
        Matcher::for_registry(&registry)
            .unwrap()
            .with_passes(passes)
    }

    /// Feeds `body` to a new scanner in pieces of `size` bytes.
    fn in_pieces<'m>(matcher: &'m Matcher, body: &[u8], size: usize) -> Verdict<'m> {
        let mut stream = matcher.stream();
        for piece in body.chunks(size) {
            stream.push(piece);
        }
        stream.finish()
    }

    #[test]
    fn a_token_split_at_any_point_is_found_at_the_right_offset() {
        let matcher = matcher(Passes::EXACT);
        let body = format!("export KEY={TOKEN_A} # and more text after it");
        let whole = matcher.scan(body.as_bytes());
        assert_eq!(whole.hit().unwrap().offset(), Some(11));

        for split in 0..=body.len() {
            let mut stream = matcher.stream();
            stream.push(&body.as_bytes()[..split]);
            let verdict = stream.push(&body.as_bytes()[split..]);
            assert_eq!(verdict, whole, "split at {split}");
        }
    }

    #[test]
    fn any_piece_size_gives_the_whole_body_result() {
        let matcher = matcher(Passes::EXACT);
        let body = format!("{} {TOKEN_B} {}", "x".repeat(700), "y".repeat(300));
        let whole = matcher.scan(body.as_bytes());
        assert!(whole.is_deny());
        for size in [1, 2, 3, 7, 44, 45, 46, 100, 699, 700, 701, 5000] {
            assert_eq!(in_pieces(&matcher, body.as_bytes(), size), whole, "{size}");
        }
    }

    #[test]
    fn a_clean_stream_is_allowed() {
        for passes in [Passes::EXACT, Passes::ALL] {
            let matcher = matcher(passes);
            let body = "nothing to see here, only ordinary log lines\n".repeat(200);
            for size in [1, 13, 4096] {
                assert_eq!(in_pieces(&matcher, body.as_bytes(), size), Verdict::Allow);
            }
        }
    }

    #[test]
    fn the_two_halves_of_a_token_in_the_wrong_order_are_not_a_token() {
        let matcher = matcher(Passes::EXACT);
        let (first, second) = TOKEN_A.split_at(10);
        let mut stream = matcher.stream();
        stream.push(second.as_bytes());
        assert_eq!(stream.push(first.as_bytes()), Verdict::Allow);
    }

    #[test]
    fn empty_pieces_change_nothing() {
        let matcher = matcher(Passes::EXACT);
        let mut stream = matcher.stream();
        assert_eq!(stream.push(b""), Verdict::Allow);
        stream.push(&TOKEN_A.as_bytes()[..5]);
        stream.push(b"");
        let verdict = stream.push(&TOKEN_A.as_bytes()[5..]);
        assert_eq!(verdict.hit().unwrap().offset(), Some(0));
        assert_eq!(stream.bytes_seen(), TOKEN_A.len());
    }

    #[test]
    fn a_deny_stays_and_names_the_first_token() {
        let matcher = matcher(Passes::EXACT);
        let mut stream = matcher.stream();
        let first = stream.push(format!("a {TOKEN_B} b").as_bytes());
        assert_eq!(first.hit().unwrap().token_id(), "canary-2");
        let later = stream.push(format!("c {TOKEN_A} d").as_bytes());
        assert_eq!(later, first);
        assert_eq!(stream.finish(), first);
    }

    #[test]
    fn an_encoded_token_split_at_any_point_is_found() {
        let matcher = matcher(Passes::ALL);
        let line = format!("export KEY={TOKEN_A}\n");
        let bodies = [
            (encode::base64(line.as_bytes()), Pass::Base64),
            (
                encode::wrap(&encode::base64(line.as_bytes()), 16, "\n"),
                Pass::Base64,
            ),
            (encode::hex(line.as_bytes()), Pass::Hex),
            (encode::percent(&format!("{TOKEN_A}!")), Pass::Exact),
            (
                TOKEN_A.chars().fold(String::new(), |mut out, c| {
                    use std::fmt::Write;
                    write!(out, "\\u{:04x}", c as u32).unwrap();
                    out
                }),
                Pass::Json,
            ),
        ];
        for (encoded, pass) in bodies {
            let body = format!("{} {encoded} {}", "p".repeat(40), "s".repeat(40));
            for split in 0..=body.len() {
                let mut stream = matcher.stream();
                stream.push(&body.as_bytes()[..split]);
                let verdict = stream.push(&body.as_bytes()[split..]);
                let hit = verdict
                    .hit()
                    .unwrap_or_else(|| panic!("{pass:?} split {split}"));
                assert_eq!(hit.token_id(), "canary-1");
            }
            for size in [1, 5, 64] {
                assert!(in_pieces(&matcher, body.as_bytes(), size).is_deny());
            }
        }
    }

    #[test]
    fn an_encoded_token_between_two_large_pieces_is_found() {
        let matcher = matcher(Passes::ALL);
        let window = matcher.stream().window();
        let encoded = encode::base64(format!("KEY={TOKEN_B}").as_bytes());
        let body = format!(
            "{} {encoded} {}",
            "p".repeat(3 * window),
            "s".repeat(3 * window)
        );
        let middle = 3 * window + encoded.len() / 2;
        let mut stream = matcher.stream();
        assert_eq!(stream.push(&body.as_bytes()[..middle]), Verdict::Allow);
        assert!(stream.push(&body.as_bytes()[middle..]).is_deny());
    }

    #[test]
    fn the_default_window_follows_the_passes() {
        let longest = TOKEN_B.len();
        assert_eq!(matcher(Passes::EXACT).stream().window(), longest - 1);
        assert_eq!(matcher(Passes::HEX).stream().window(), longest * 36 + 64);
    }

    #[test]
    fn the_window_is_never_below_what_the_exact_pass_needs() {
        let matcher = matcher(Passes::EXACT);
        let stream = matcher.stream().with_window(0);
        assert_eq!(stream.window(), TOKEN_B.len() - 1);
        assert_eq!(matcher.stream().with_window(9000).window(), 9000);
    }

    #[test]
    fn an_exceeded_budget_stays_until_a_token_is_found() {
        let matcher = matcher(Passes::ALL).with_limits(Limits {
            max_depth: 2,
            max_decoded_bytes: 16,
            max_time: None,
        });
        let mut stream = matcher.stream();
        let run = encode::base64(&[7u8; 300]);
        assert_eq!(stream.push(run.as_bytes()), Verdict::BudgetExceeded);
        assert_eq!(stream.push(b" plain text "), Verdict::BudgetExceeded);
        assert!(stream.push(TOKEN_A.as_bytes()).is_deny());
    }

    #[test]
    fn debug_output_never_shows_what_is_carried_over() {
        let matcher = matcher(Passes::EXACT);
        let mut stream = matcher.stream();
        stream.push(&TOKEN_A.as_bytes()[..20]);
        let shown = format!("{stream:?}");
        assert!(!shown.contains(&TOKEN_A[..20]));
        assert!(shown.contains("bytes_seen: 20"));
    }

    /// Cuts `body` at the given points, which need not be sorted or in range.
    fn cut<'b>(body: &'b [u8], points: &[usize]) -> Vec<&'b [u8]> {
        let mut points: Vec<usize> = points.iter().map(|p| p % (body.len() + 1)).collect();
        points.sort_unstable();
        let mut pieces = Vec::new();
        let mut start = 0;
        for point in points {
            pieces.push(&body[start..point]);
            start = point;
        }
        pieces.push(&body[start..]);
        pieces
    }

    proptest! {
        #[test]
        fn the_exact_pass_agrees_with_a_whole_body_scan(
            before in "[ -~\n]{0,300}",
            after in "[ -~\n]{0,300}",
            planted in prop::option::of(prop::sample::select(vec![TOKEN_A, TOKEN_B])),
            points in prop::collection::vec(any::<usize>(), 0..12),
        ) {
            let matcher = matcher(Passes::EXACT);
            let body = format!("{before}{}{after}", planted.unwrap_or(""));
            let whole = matcher.scan(body.as_bytes());
            prop_assert_eq!(whole.is_deny(), planted.is_some());

            let mut stream = matcher.stream();
            for piece in cut(body.as_bytes(), &points) {
                stream.push(piece);
            }
            prop_assert_eq!(stream.finish(), whole);
        }

        #[test]
        fn an_encoded_token_is_found_however_the_body_is_cut(
            before in "[ -~\n]{0,200}",
            after in "[ -~\n]{0,200}",
            encoding in 0..4usize,
            points in prop::collection::vec(any::<usize>(), 0..12),
        ) {
            let matcher = matcher(Passes::ALL);
            let line = format!("KEY={TOKEN_A}\n");
            let encoded = match encoding {
                0 => encode::base64(line.as_bytes()),
                1 => encode::hex(line.as_bytes()),
                2 => encode::percent(&line),
                _ => encode::base64(encode::hex(line.as_bytes()).as_bytes()),
            };
            // A separator on each side keeps the surroundings from joining the run.
            let body = format!("{before}\"{encoded}\"{after}");
            let mut stream = matcher.stream();
            for piece in cut(body.as_bytes(), &points) {
                stream.push(piece);
            }
            prop_assert!(stream.finish().is_deny());
        }

        #[test]
        fn a_clean_body_is_never_denied(
            body in "[ -~\n]{0,600}",
            points in prop::collection::vec(any::<usize>(), 0..12),
        ) {
            let matcher = matcher(Passes::ALL);
            prop_assume!(!matcher.scan(body.as_bytes()).is_deny());
            let mut stream = matcher.stream();
            for piece in cut(body.as_bytes(), &points) {
                stream.push(piece);
            }
            prop_assert!(!stream.finish().is_deny());
        }
    }
}
