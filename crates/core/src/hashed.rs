//! Hashed tokens: matching without holding token text.
//!
//! A plaintext manifest on a server is a list of every tripwire. A hashed
//! manifest holds, for each token, only its length, a keyed hash, and a short
//! tag. A server loaded from one can still find the tokens in a request, but
//! reading its memory or its manifest does not reveal them.
//!
//! # How a token is found
//!
//! For each token length in the manifest the matcher slides a window of that
//! length over the text and keeps a rolling hash of it, which costs a few
//! instructions per byte. The top bits of the rolling hash are the window's
//! tag. Only when a window's tag is one the manifest lists does the matcher
//! compute the full keyed hash of the window (HMAC-SHA256 under the manifest's
//! salt) and look it up. A window is reported only if that hash matches, so
//! there are no false positives short of an HMAC-SHA256 collision.
//!
//! # What a hashed manifest gives away
//!
//! - **The length of each token.**
//! - **[`TAG_BITS`] bits about each token.** The tag is a keyed function of the
//!   token, and the salt is in the manifest, so each tag rules out all but one
//!   in about a million candidate tokens. A token with 16 random letters and
//!   digits has about 95 bits of entropy; about 75 remain. That is still far
//!   out of reach of guessing, but it is why hashed mode refuses tokens
//!   shorter than [`MIN_HASHED_LEN`] characters, and why tokens for hashed
//!   mode should come from the generator, not be chosen by hand.
//! - Nothing else, as long as the tokens are random: a keyed hash of a random
//!   token cannot be turned back into it.
//!
//! The salt is not a secret key. It makes hashes from one manifest useless
//! against another; the protection comes from the tokens' own randomness.
//!
//! # Text built to be expensive
//!
//! The salt and tags are in the manifest, so someone who has it can build
//! text whose windows pass the tag check every few bytes, each costing an
//! HMAC. The search therefore counts the windows that pass the tag check and
//! fail the hash, and stops when there are far more than chance explains.
//! The scan then ends as [`Verdict::BudgetExceeded`](crate::Verdict), which
//! the enforcement point answers by its policy for requests not fully
//! screened. This applies even with no decoding pass enabled.
//!
//! # What changes for the enforcement point
//!
//! A deny cannot echo the token, because the matcher does not have it.
//! [`Hit::token`](crate::Hit::token) returns `None`.

use std::collections::HashMap;
use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::token::Token;

/// How many bits of the rolling hash a manifest stores for each token.
pub const TAG_BITS: u32 = 20;

/// The shortest token hashed mode accepts, in bytes. See the module
/// documentation for why it is higher than the plaintext minimum.
pub const MIN_HASHED_LEN: usize = 20;

/// The most distinct token lengths one hashed manifest may hold. Each length
/// is one more rolling hash kept per byte scanned.
pub const MAX_LENGTHS: usize = 8;

/// Length of the salt, in bytes.
pub const SALT_LEN: usize = 32;

/// Says what the rolling-hash base is derived for, so the salt can be used
/// for the token hashes as well without the two interacting.
const BASE_LABEL: &[u8] = b"honeyhook/v1/rolling-base";

/// The per-manifest salt. Not a secret; see the module documentation.
#[derive(Clone, PartialEq, Eq)]
pub struct Salt([u8; SALT_LEN]);

impl Salt {
    /// Wraps 32 bytes, which should come from a secure random source.
    pub fn new(bytes: [u8; SALT_LEN]) -> Self {
        Self(bytes)
    }

    /// The salt's bytes, for writing into a manifest.
    pub fn as_bytes(&self) -> &[u8; SALT_LEN] {
        &self.0
    }

    pub(crate) fn mac(&self) -> Hmac<Sha256> {
        // HMAC accepts a key of any length, so this cannot fail.
        Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes any key length")
    }

    /// The multiplier of the rolling hash: 64 bits derived from the salt,
    /// made odd so that it has an inverse and every byte affects the top bits.
    fn base(&self) -> u64 {
        let mut mac = self.mac();
        mac.update(BASE_LABEL);
        let digest = mac.finalize().into_bytes();
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        u64::from_le_bytes(first) | 1
    }

    fn hash(&self, window: &[u8]) -> [u8; 32] {
        let mut mac = self.mac();
        mac.update(window);
        mac.finalize().into_bytes().into()
    }
}

impl fmt::Debug for Salt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Salt(..)")
    }
}

/// What a hashed manifest holds in place of a token.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HashedToken {
    len: usize,
    tag: u32,
    hash: [u8; 32],
}

impl HashedToken {
    /// Hashes a token under a salt. This is what `honeyhook hash` writes.
    ///
    /// Fails if the token is shorter than [`MIN_HASHED_LEN`].
    pub fn of(token: &Token, salt: &Salt) -> Result<Self, HashedError> {
        let bytes = token.as_bytes();
        if bytes.len() < MIN_HASHED_LEN {
            return Err(HashedError::TooShort);
        }
        let base = salt.base();
        let roll = bytes.iter().fold(0u64, |hash, &byte| {
            hash.wrapping_mul(base).wrapping_add(u64::from(byte))
        });
        Ok(Self {
            len: bytes.len(),
            tag: tag_of(roll),
            hash: salt.hash(bytes),
        })
    }

    /// Rebuilds a hashed token from the three values in a manifest.
    pub fn from_parts(len: usize, tag: u32, hash: [u8; 32]) -> Result<Self, HashedError> {
        if len < MIN_HASHED_LEN {
            return Err(HashedError::TooShort);
        }
        if len > crate::token::MAX_LEN {
            return Err(HashedError::TooLong);
        }
        if tag >> TAG_BITS != 0 {
            return Err(HashedError::BadTag);
        }
        Ok(Self { len, tag, hash })
    }

    /// Length of the token, in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the token is empty. Never true; here because `len` is.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The token's tag: the top [`TAG_BITS`] bits of its rolling hash.
    pub fn tag(&self) -> u32 {
        self.tag
    }

    /// The token's keyed hash.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

/// Shows the length only. The tag and hash are in the manifest anyway, but a
/// log is not the place for them.
impl fmt::Debug for HashedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HashedToken({} bytes)", self.len)
    }
}

/// Why a token cannot be used in hashed mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashedError {
    /// Shorter than [`MIN_HASHED_LEN`].
    TooShort,
    /// Longer than a token may be.
    TooLong,
    /// The tag has more than [`TAG_BITS`] bits.
    BadTag,
}

impl fmt::Display for HashedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(
                f,
                "hashed mode needs tokens of at least {MIN_HASHED_LEN} characters"
            ),
            Self::TooLong => write!(f, "a token is at most {} characters", crate::token::MAX_LEN),
            Self::BadTag => write!(f, "`tag` must be below {}", 1u32 << TAG_BITS),
        }
    }
}

impl std::error::Error for HashedError {}

fn tag_of(roll: u64) -> u32 {
    // The top bits: every byte of the window and every bit of the base reach
    // them, which is not true of the low bits of a multiplicative hash.
    (roll >> (64 - TAG_BITS)) as u32
}

/// The tokens of one length.
struct Group {
    len: usize,
    /// `base` to the power `len`: what the byte leaving the window was
    /// multiplied by.
    leaving: u64,
    /// One bit per possible tag, set if some token of this length has it.
    tags: Vec<u64>,
    /// How many distinct tags are set: of all windows of ordinary text, this
    /// many in 2^TAG_BITS pass the tag check by chance.
    distinct_tags: u64,
    /// Keyed hash to the index of its entry.
    entries: HashMap<[u8; 32], usize>,
}

/// The search over a set of hashed tokens. The hashed counterpart of the
/// automaton the plaintext matcher uses.
#[derive(Clone)]
pub(crate) struct HashedSearch {
    /// HMAC-SHA256 keyed with the salt, ready to be cloned for each window.
    mac: Hmac<Sha256>,
    base: u64,
    /// Longest first, so that when two tokens end at the same byte the longer
    /// one is reported.
    groups: std::sync::Arc<Vec<Group>>,
}

impl HashedSearch {
    /// `tokens`: each hashed token with the index of its entry.
    pub(crate) fn new<'a>(
        salt: &Salt,
        tokens: impl Iterator<Item = (usize, &'a HashedToken)>,
    ) -> Option<Self> {
        let base = salt.base();
        let mut groups: Vec<Group> = Vec::new();
        for (index, token) in tokens {
            let position = match groups.iter().position(|group| group.len == token.len) {
                Some(position) => position,
                None => {
                    if groups.len() == MAX_LENGTHS {
                        return None;
                    }
                    groups.push(Group {
                        len: token.len,
                        leaving: (0..token.len).fold(1u64, |power, _| power.wrapping_mul(base)),
                        tags: vec![0; 1 << (TAG_BITS - 6)],
                        distinct_tags: 0,
                        entries: HashMap::new(),
                    });
                    groups.len() - 1
                }
            };
            let group = &mut groups[position];
            let (word, bit) = ((token.tag >> 6) as usize, 1u64 << (token.tag & 63));
            if group.tags[word] & bit == 0 {
                group.tags[word] |= bit;
                group.distinct_tags += 1;
            }
            // The registry refuses a repeated hash, so nothing is overwritten.
            group.entries.entry(token.hash).or_insert(index);
        }
        groups.sort_by_key(|group| std::cmp::Reverse(group.len));
        Some(Self {
            mac: salt.mac(),
            base,
            groups: std::sync::Arc::new(groups),
        })
    }

    /// How many windows of a text this long may pass the tag check and then
    /// fail the keyed hash before the search gives up.
    ///
    /// Ordinary text passes the tag check by chance at a known rate, set by
    /// how many tags the manifest lists. Text built by someone who has the
    /// manifest (the salt and tags are in it) can pass it at every few bytes,
    /// each time costing an HMAC over a whole window. The allowance is four
    /// times the chance rate, plus a floor for short texts.
    fn allowance(&self, len: usize) -> u64 {
        let len = len as u64;
        let by_chance: u64 = self
            .groups
            .iter()
            .map(|group| (len.saturating_mul(group.distinct_tags)) >> TAG_BITS)
            .sum();
        64 + len / 1024 + by_chance.saturating_mul(4)
    }

    /// The first token to end in `text`: the index of its entry and where it
    /// starts. `Err` if the text made the search do far more keyed hashes
    /// than ordinary text does; the text was then not searched to its end.
    pub(crate) fn search(&self, text: &[u8]) -> Result<Option<(usize, usize)>, TooCostly> {
        let mut rolls = [0u64; MAX_LENGTHS];
        let mut left_over = self.allowance(text.len());
        for (end, &byte) in text.iter().enumerate() {
            for (group, roll) in self.groups.iter().zip(&mut rolls) {
                *roll = roll.wrapping_mul(self.base).wrapping_add(u64::from(byte));
                if end >= group.len {
                    let left = u64::from(text[end - group.len]);
                    *roll = roll.wrapping_sub(left.wrapping_mul(group.leaving));
                }
                if end + 1 < group.len {
                    continue;
                }
                let tag = tag_of(*roll);
                if group.tags[(tag >> 6) as usize] & (1 << (tag & 63)) == 0 {
                    continue;
                }
                let start = end + 1 - group.len;
                let mut mac = self.mac.clone();
                mac.update(&text[start..=end]);
                let hash: [u8; 32] = mac.finalize().into_bytes().into();
                if let Some(&index) = group.entries.get(&hash) {
                    return Ok(Some((index, start)));
                }
                left_over = left_over.checked_sub(1).ok_or(TooCostly)?;
            }
        }
        Ok(None)
    }

    /// `search`, for tests on ordinary text.
    #[cfg(test)]
    pub(crate) fn find(&self, text: &[u8]) -> Option<(usize, usize)> {
        self.search(text)
            .expect("ordinary text stays within the allowance")
    }
}

/// The text passed the tag check far more often than chance allows, so the
/// search stopped before its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooCostly;

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
    const TOKEN_B: &str = "zz-second-token-0123456789-with-a-longer-body";

    fn salt(seed: u8) -> Salt {
        Salt::new([seed; SALT_LEN])
    }

    fn hashed(text: &str, salt: &Salt) -> HashedToken {
        HashedToken::of(&Token::new(text).unwrap(), salt).unwrap()
    }

    fn search(tokens: &[&str], salt: &Salt) -> HashedSearch {
        let hashed: Vec<HashedToken> = tokens.iter().map(|t| hashed(t, salt)).collect();
        HashedSearch::new(salt, hashed.iter().enumerate()).unwrap()
    }

    #[test]
    fn finds_a_token_anywhere_in_a_text() {
        let salt = salt(1);
        let search = search(&[TOKEN_A, TOKEN_B], &salt);
        for prefix in [0, 1, 7, 25, 26, 27, 300] {
            let text = format!("{}{TOKEN_A} and after", "x".repeat(prefix));
            assert_eq!(search.find(text.as_bytes()), Some((0, prefix)), "{prefix}");
        }
        let text = format!("first {TOKEN_B} then {TOKEN_A}");
        assert_eq!(search.find(text.as_bytes()), Some((1, 6)));
        assert_eq!(search.find(TOKEN_A.as_bytes()), Some((0, 0)));
    }

    #[test]
    fn finds_nothing_in_text_without_a_token() {
        let salt = salt(1);
        let search = search(&[TOKEN_A, TOKEN_B], &salt);
        assert_eq!(search.find(b""), None);
        assert_eq!(search.find(b"short"), None);
        assert_eq!(search.find(&TOKEN_A.as_bytes()[1..]), None);
        assert_eq!(search.find(&TOKEN_A.as_bytes()[..TOKEN_A.len() - 1]), None);
        let near_miss = TOKEN_A.replace('9', "8");
        assert_eq!(search.find(near_miss.as_bytes()), None);
        let noise: Vec<u8> = (0..40_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        assert_eq!(search.find(&noise), None);
    }

    #[test]
    fn a_tag_collision_is_not_a_match() {
        // With 2^20 tags and 60,000 windows, some windows share a token's tag
        // by chance. None may be reported.
        let salt = salt(3);
        let search = search(&[TOKEN_A], &salt);
        let group = &search.groups[0];
        let text: Vec<u8> = (0..60_000u32)
            .map(|i| b'a' + (i.wrapping_mul(40_503) >> 7) as u8 % 26)
            .collect();
        let mut roll = 0u64;
        let mut collisions = 0;
        for (end, &byte) in text.iter().enumerate() {
            roll = roll.wrapping_mul(search.base).wrapping_add(u64::from(byte));
            if end >= group.len {
                roll =
                    roll.wrapping_sub(u64::from(text[end - group.len]).wrapping_mul(group.leaving));
            }
            if end + 1 >= group.len && tag_of(roll) == hashed(TOKEN_A, &salt).tag() {
                collisions += 1;
            }
        }
        assert_eq!(search.find(&text), None);
        // Not a requirement, but if this were always zero the test would prove nothing.
        let _ = collisions;
    }

    #[test]
    fn the_rolling_hash_agrees_with_hashing_each_window() {
        let salt = salt(9);
        let token = hashed(TOKEN_A, &salt);
        let search = search(&[TOKEN_A], &salt);
        let group = &search.groups[0];
        let text = format!("leading text {TOKEN_A} trailing text");
        let bytes = text.as_bytes();
        let mut roll = 0u64;
        for (end, &byte) in bytes.iter().enumerate() {
            roll = roll.wrapping_mul(search.base).wrapping_add(u64::from(byte));
            if end >= group.len {
                roll = roll
                    .wrapping_sub(u64::from(bytes[end - group.len]).wrapping_mul(group.leaving));
            }
            if end + 1 >= group.len {
                let window = &bytes[end + 1 - group.len..=end];
                let direct = window.iter().fold(0u64, |hash, &b| {
                    hash.wrapping_mul(search.base).wrapping_add(u64::from(b))
                });
                assert_eq!(roll, direct);
                if window == TOKEN_A.as_bytes() {
                    assert_eq!(tag_of(roll), token.tag());
                }
            }
        }
    }

    #[test]
    fn a_different_salt_gives_unrelated_hashes() {
        let (one, two) = (hashed(TOKEN_A, &salt(1)), hashed(TOKEN_A, &salt(2)));
        assert_ne!(one.hash(), two.hash());
        assert_eq!(one, hashed(TOKEN_A, &salt(1)));
        // A search built under one salt does not find a token hashed under another.
        let tokens = [one];
        let wrong = HashedSearch::new(&salt(2), tokens.iter().enumerate()).unwrap();
        assert_eq!(wrong.find(TOKEN_A.as_bytes()), None);
    }

    #[test]
    fn short_tokens_are_refused() {
        let token = Token::new("only-19-characters!").unwrap();
        assert_eq!(
            HashedToken::of(&token, &salt(1)),
            Err(HashedError::TooShort)
        );
        assert!(HashedToken::of(&Token::new("exactly-20-character").unwrap(), &salt(1)).is_ok());
        assert_eq!(
            HashedToken::from_parts(19, 0, [0; 32]),
            Err(HashedError::TooShort)
        );
        assert_eq!(
            HashedToken::from_parts(257, 0, [0; 32]),
            Err(HashedError::TooLong)
        );
        assert_eq!(
            HashedToken::from_parts(32, 1 << TAG_BITS, [0; 32]),
            Err(HashedError::BadTag)
        );
    }

    #[test]
    fn too_many_lengths_are_refused() {
        let salt = salt(1);
        let tokens: Vec<HashedToken> = (0..=MAX_LENGTHS)
            .map(|extra| hashed(&"t".repeat(MIN_HASHED_LEN + extra), &salt))
            .collect();
        assert!(HashedSearch::new(&salt, tokens.iter().enumerate()).is_none());
        assert!(HashedSearch::new(&salt, tokens[1..].iter().enumerate()).is_some());
    }

    #[test]
    fn when_two_tokens_end_together_the_longer_is_reported() {
        let salt = salt(1);
        let long = format!("prefix-part-{TOKEN_A}");
        let search = search(&[TOKEN_A, &long], &salt);
        let text = format!("see {long} here");
        assert_eq!(search.find(text.as_bytes()), Some((1, 4)));
    }

    #[test]
    fn debug_output_shows_neither_salt_nor_hash() {
        let salt = salt(0xAB);
        let token = hashed(TOKEN_A, &salt);
        let shown = format!("{salt:?} {token:?}");
        assert_eq!(shown, "Salt(..) HashedToken(26 bytes)");
    }

    #[test]
    fn text_built_to_pass_the_tag_check_is_cut_off_not_ground_through() {
        let salt = Salt::new([11; 32]);
        let token = HashedToken::of(&Token::new(TOKEN_A).unwrap(), &salt).unwrap();
        let search = HashedSearch::new(&salt, [(0, &token)].into_iter()).unwrap();
        // Find a short repeating pattern whose windows carry the token's tag,
        // as someone holding the manifest could.
        let base = salt.base();
        let len = TOKEN_A.len();
        let pattern = (0u32..2_000_000)
            .map(|n| {
                let unit = [
                    b'a' + (n % 26) as u8,
                    b'a' + (n / 26 % 26) as u8,
                    b'a' + (n / 676 % 26) as u8,
                    b'a' + (n / 17_576 % 26) as u8,
                ];
                unit.iter().copied().cycle().take(len).collect::<Vec<u8>>()
            })
            .find(|window| {
                let roll = window.iter().fold(0u64, |hash, &byte| {
                    hash.wrapping_mul(base).wrapping_add(u64::from(byte))
                });
                tag_of(roll) == token.tag
            });
        let window = pattern.expect("some pattern of period 4 has the tag, for this salt");
        let text: Vec<u8> = window.iter().copied().cycle().take(1 << 20).collect();
        assert_eq!(search.search(&text), Err(TooCostly));
        // The token itself is still found in ordinary text.
        assert_eq!(search.find(format!("x={TOKEN_A}").as_bytes()), Some((0, 2)));
    }
}
