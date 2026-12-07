//! The token generator.
//!
//! This crate has no source of randomness of its own, so the caller supplies
//! one: a function that fills a buffer with random bytes. Give it the operating
//! system's generator. A weak source makes guessable tokens.

use std::fmt;

use crate::token::{MAX_LEN, RECOMMENDED_MIN_LEN, Token, TokenError};

/// The fewest random characters a generated token may have: about 95 bits.
pub const MIN_RANDOM_CHARS: usize = RECOMMENDED_MIN_LEN;

/// The characters the random part is drawn from. Letters and digits only, so a
/// token survives JSON, URLs, shells and file names without escaping.
const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Bytes at or above this are thrown away, so that every character is equally
/// likely. 248 is the largest multiple of 62 that fits in a byte.
const UNBIASED_BELOW: u8 = 248;

/// Generates a token: `prefix` followed by `random_chars` random letters and digits.
///
/// The prefix lets a decoy look like what belongs where it is planted, an API
/// key for example. It adds no secrecy, so it does not count towards
/// [`MIN_RANDOM_CHARS`].
///
/// `fill` must fill the whole buffer it is given with random bytes.
pub fn generate(
    prefix: &str,
    random_chars: usize,
    fill: &mut dyn FnMut(&mut [u8]),
) -> Result<Token, GenerateError> {
    if random_chars < MIN_RANDOM_CHARS {
        return Err(GenerateError::TooFewRandomChars {
            asked: random_chars,
        });
    }
    // Checked before any randomness is drawn, so an impossible request is cheap.
    if prefix.len().saturating_add(random_chars) > MAX_LEN {
        return Err(GenerateError::Token(TokenError::TooLong {
            len: prefix.len().saturating_add(random_chars),
        }));
    }
    let mut text = String::with_capacity(prefix.len() + random_chars);
    text.push_str(prefix);
    let mut buffer = [0u8; 64];
    let mut drawn = 0;
    while drawn < random_chars {
        fill(&mut buffer);
        for &byte in &buffer {
            if byte < UNBIASED_BELOW && drawn < random_chars {
                text.push(ALPHABET[usize::from(byte % 62)] as char);
                drawn += 1;
            }
        }
    }
    Token::new(&text).map_err(GenerateError::Token)
}

/// Why a token could not be generated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerateError {
    /// Fewer than [`MIN_RANDOM_CHARS`] random characters were asked for.
    TooFewRandomChars {
        /// How many were asked for.
        asked: usize,
    },
    /// The prefix has a character a token may not hold, or the whole token
    /// would be too long.
    Token(TokenError),
}

impl fmt::Display for GenerateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooFewRandomChars { asked } => write!(
                f,
                "{asked} random characters is too few; the minimum is {MIN_RANDOM_CHARS}"
            ),
            Self::Token(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for GenerateError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A repeatable stand-in for a random source: a counter with a large odd step.
    fn counter(seed: u8) -> impl FnMut(&mut [u8]) {
        let mut state = seed;
        move |buffer: &mut [u8]| {
            for byte in buffer {
                state = state.wrapping_mul(141).wrapping_add(71);
                *byte = state;
            }
        }
    }

    #[test]
    fn makes_a_valid_token_of_the_length_asked_for() {
        for length in [MIN_RANDOM_CHARS, 32, 200, MAX_LEN] {
            let token = generate("", length, &mut counter(1)).unwrap();
            assert_eq!(token.as_str().len(), length);
            assert!(token.as_str().bytes().all(|b| b.is_ascii_alphanumeric()));
            assert!(!token.is_short());
        }
    }

    #[test]
    fn puts_the_prefix_first() {
        let token = generate("sk_live_", 24, &mut counter(2)).unwrap();
        assert!(token.as_str().starts_with("sk_live_"));
        assert_eq!(token.as_str().len(), 32);
    }

    #[test]
    fn different_randomness_gives_different_tokens() {
        let first = generate("", 32, &mut counter(1)).unwrap();
        let second = generate("", 32, &mut counter(2)).unwrap();
        assert_ne!(first, second);
        assert_eq!(first, generate("", 32, &mut counter(1)).unwrap());
    }

    #[test]
    fn enforces_the_entropy_floor() {
        assert_eq!(
            generate("", MIN_RANDOM_CHARS - 1, &mut counter(1)),
            Err(GenerateError::TooFewRandomChars {
                asked: MIN_RANDOM_CHARS - 1
            })
        );
        // A long prefix does not make up for a short random part.
        assert!(generate("a-very-long-prefix-", 8, &mut counter(1)).is_err());
    }

    #[test]
    fn rejects_a_bad_prefix_or_an_overlong_token() {
        assert_eq!(
            generate("has space", 16, &mut counter(1)),
            Err(GenerateError::Token(TokenError::ForbiddenCharacter {
                position: 3
            }))
        );
        assert_eq!(
            generate("p", MAX_LEN, &mut counter(1)),
            Err(GenerateError::Token(TokenError::TooLong {
                len: MAX_LEN + 1
            }))
        );
    }

    #[test]
    fn every_character_is_equally_likely() {
        // The counter visits all 256 byte values equally often, so after the
        // biased ones are dropped each of the 62 characters must appear the
        // same number of times.
        let length = 248;
        let token = generate("", length, &mut counter(0)).unwrap();
        let mut counts = [0usize; 128];
        for byte in token.as_str().bytes() {
            counts[usize::from(byte)] += 1;
        }
        for &character in ALPHABET {
            assert_eq!(counts[usize::from(character)], 4, "{}", character as char);
        }
    }

    #[test]
    fn a_source_that_only_returns_rejected_bytes_is_not_used_for_a_token() {
        // 250 is thrown away; 3 is kept. The token must be built from the 3s.
        let mut calls = 0;
        let mut fill = |buffer: &mut [u8]| {
            calls += 1;
            buffer.fill(if calls < 3 { 250 } else { 3 });
        };
        let token = generate("", 16, &mut fill).unwrap();
        assert_eq!(token.as_str(), "D".repeat(16));
    }
}
