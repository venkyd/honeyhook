//! What a scan returns.

use crate::registry::Entry;
use crate::token::Token;

/// The result of scanning one body.
///
/// More outcomes may be added, so a `match` on this needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict<'m> {
    /// No token was found.
    Allow,
    /// A token was found.
    Deny(Hit<'m>),
    /// The decoding passes reached a limit before they finished, so the body
    /// was not fully checked. No token was found in the part that was. The
    /// enforcement point decides, by its fail-open or fail-closed setting,
    /// whether the request goes ahead, and raises an alert either way.
    BudgetExceeded,
}

impl<'m> Verdict<'m> {
    /// Whether a token was found.
    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny(_))
    }

    /// The hit, if a token was found.
    pub fn hit(&self) -> Option<Hit<'m>> {
        match self {
            Self::Deny(hit) => Some(*hit),
            _ => None,
        }
    }
}

/// Which pass found a token: the last decoding step applied before the token
/// appeared byte for byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Pass {
    /// The token appeared byte for byte in the body. No decoding was needed.
    Exact,
    /// The token appeared after JSON string escapes were undone.
    Json,
    /// The token appeared after percent-encoding was undone.
    Percent,
    /// The token appeared inside decoded base64.
    Base64,
    /// The token appeared inside decoded hex.
    Hex,
}

impl Pass {
    /// A short lower-case name for logs and alerts: `exact`, `json`,
    /// `percent`, `base64` or `hex`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Json => "json",
            Self::Percent => "percent",
            Self::Base64 => "base64",
            Self::Hex => "hex",
        }
    }
}

/// A token found in a body. Borrows from the matcher that found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit<'m> {
    pub(crate) entry: &'m Entry,
    pub(crate) pass: Pass,
    pub(crate) offset: Option<usize>,
}

impl<'m> Hit<'m> {
    /// Id of the token found. Safe to log and to put in alerts.
    pub fn token_id(&self) -> &'m str {
        self.entry.id()
    }

    /// Tenant the token belongs to.
    pub fn tenant(&self) -> &'m str {
        self.entry.tenant()
    }

    /// The token itself, for a deny reason that echoes it. Keep it out of
    /// logs. `None` if the matcher was compiled from a hashed manifest, which
    /// holds no token text.
    pub fn token(&self) -> Option<&'m Token> {
        self.entry.token()
    }

    /// The pass that found the token.
    pub fn pass(&self) -> Pass {
        self.pass
    }

    /// Byte offset in the body where the token starts. Known only for
    /// [`Pass::Exact`]: after decoding, positions no longer map onto the body.
    pub fn offset(&self) -> Option<usize> {
        self.offset
    }
}
