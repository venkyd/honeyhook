//! The honeytoken value type and its validation rules.

use std::fmt;

/// Shortest token accepted, in bytes. Same as upstream `anthropics/honeytokens`.
pub const MIN_LEN: usize = 8;

/// Longest token accepted, in bytes. Same as upstream, which keeps tokens short
/// enough that a deny reason always carries the whole token.
pub const MAX_LEN: usize = 256;

/// Tokens shorter than this are accepted with a warning. Short tokens produce
/// false positives once the token set and the scanned bodies are large.
pub const RECOMMENDED_MIN_LEN: usize = 16;

/// Printable ASCII characters a token may not contain: the ones a JSON encoder
/// might escape. A token is searched for exactly as written, so one containing
/// these could be present in a request and still be missed.
pub const EXCLUDED: &[u8] = b"\"\\/<>&";

/// A validated honeytoken.
///
/// The rules are upstream's: [`MIN_LEN`] to [`MAX_LEN`] bytes, every byte
/// printable ASCII (no spaces), and none of [`EXCLUDED`].
///
/// `Debug` never prints the token text, so a token cannot reach a log by accident.
/// Use [`Token::as_str`] where the text is really needed.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Token(Box<str>);

impl Token {
    /// Validates `text` as a token. The text is taken as given: it is not trimmed.
    pub fn new(text: &str) -> Result<Self, TokenError> {
        let len = text.len();
        if len < MIN_LEN {
            return Err(TokenError::TooShort { len });
        }
        if len > MAX_LEN {
            return Err(TokenError::TooLong { len });
        }
        if let Some(position) = text.bytes().position(|b| !allowed(b)) {
            return Err(TokenError::ForbiddenCharacter { position });
        }
        Ok(Self(text.into()))
    }

    /// The token text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The token text as bytes, which is what a matcher searches for.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Whether the token appears byte for byte in `content`. For checking one
    /// token against one file; to search a body for many tokens at once, use
    /// a [`Matcher`](crate::Matcher).
    pub fn occurs_in(&self, content: &[u8]) -> bool {
        memchr::memmem::find(content, self.as_bytes()).is_some()
    }

    /// Whether the token is shorter than [`RECOMMENDED_MIN_LEN`].
    pub fn is_short(&self) -> bool {
        self.0.len() < RECOMMENDED_MIN_LEN
    }
}

/// Whether a byte may appear in a token.
fn allowed(byte: u8) -> bool {
    byte.is_ascii_graphic() && !EXCLUDED.contains(&byte)
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Token(<redacted, {} bytes>)", self.0.len())
    }
}

/// Why a string is not a valid token. Never contains the string itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// Fewer than [`MIN_LEN`] bytes.
    TooShort {
        /// Length of the rejected string, in bytes.
        len: usize,
    },
    /// More than [`MAX_LEN`] bytes.
    TooLong {
        /// Length of the rejected string, in bytes.
        len: usize,
    },
    /// A byte that is not printable ASCII, is a space, or is one of [`EXCLUDED`].
    ForbiddenCharacter {
        /// Byte offset of the first such byte.
        position: usize,
    },
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => {
                write!(f, "token is {len} characters; the minimum is {MIN_LEN}")
            }
            Self::TooLong { len } => {
                write!(f, "token is {len} characters; the maximum is {MAX_LEN}")
            }
            Self::ForbiddenCharacter { position } => write!(
                f,
                "token has a forbidden character at position {position}: \
                 a token must be printable ASCII with no spaces and none of \" \\ / < > &"
            ),
        }
    }
}

impl std::error::Error for TokenError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_length_bounds() {
        assert!(Token::new(&"a".repeat(MIN_LEN)).is_ok());
        assert!(Token::new(&"a".repeat(MAX_LEN)).is_ok());
    }

    #[test]
    fn rejects_lengths_outside_the_bounds() {
        assert_eq!(
            Token::new(&"a".repeat(MIN_LEN - 1)),
            Err(TokenError::TooShort { len: MIN_LEN - 1 })
        );
        assert_eq!(
            Token::new(&"a".repeat(MAX_LEN + 1)),
            Err(TokenError::TooLong { len: MAX_LEN + 1 })
        );
        assert_eq!(Token::new(""), Err(TokenError::TooShort { len: 0 }));
    }

    /// Every byte value, checked against upstream's rule as upstream writes it:
    /// `b.is_ascii_graphic() && !b"\"\\/<>&".contains(&b)`.
    #[test]
    fn every_byte_matches_upstreams_rule() {
        for byte in 0..=u8::MAX {
            let upstream_allows = byte.is_ascii_graphic() && !b"\"\\/<>&".contains(&byte);
            let mut bytes = b"abcdefgh".to_vec();
            bytes[3] = byte;
            // Bytes above 0x7F are not valid UTF-8 alone, so they cannot reach
            // `Token::new` as a `&str` at all; that is a rejection too.
            let accepted = std::str::from_utf8(&bytes).is_ok_and(|text| Token::new(text).is_ok());
            assert_eq!(accepted, upstream_allows, "byte {byte:#04x}");
        }
    }

    #[test]
    fn reports_where_the_forbidden_character_is() {
        assert_eq!(
            Token::new("abcd efgh"),
            Err(TokenError::ForbiddenCharacter { position: 4 })
        );
        assert_eq!(
            Token::new("abcdefg/"),
            Err(TokenError::ForbiddenCharacter { position: 7 })
        );
    }

    #[test]
    fn rejects_non_ascii_text() {
        assert_eq!(
            Token::new("abcdéfgh"),
            Err(TokenError::ForbiddenCharacter { position: 4 })
        );
    }

    #[test]
    fn does_not_trim() {
        assert!(Token::new(" abcdefgh").is_err());
        assert!(Token::new("abcdefgh\n").is_err());
    }

    #[test]
    fn debug_and_errors_never_show_the_text() {
        let token = Token::new("s3cr3t-decoy-value").unwrap();
        assert_eq!(format!("{token:?}"), "Token(<redacted, 18 bytes>)");

        let error = Token::new("s3cr3t decoy").unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("s3cr3t"));
    }

    #[test]
    fn finds_itself_in_content() {
        let token = Token::new("s3cr3t-decoy-value").unwrap();
        assert!(token.occurs_in(b"KEY=s3cr3t-decoy-value\n"));
        assert!(!token.occurs_in(b"KEY=s3cr3t-decoy-valu"));
        assert!(!token.occurs_in(b""));
    }

    #[test]
    fn flags_short_tokens() {
        assert!(Token::new("abcdefgh").unwrap().is_short());
        assert!(
            !Token::new(&"a".repeat(RECOMMENDED_MIN_LEN))
                .unwrap()
                .is_short()
        );
    }
}
