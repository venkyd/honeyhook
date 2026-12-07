//! What a scan returns.

use crate::registry::Entry;
use crate::token::Token;

/// The result of scanning one body.
///
/// More outcomes will be added (an exceeded decode budget arrives with the
/// decoding passes), so a `match` on this needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict<'m> {
    /// No token was found.
    Allow,
    /// A token was found.
    Deny(Hit<'m>),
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

/// Which matching pass found a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Pass {
    /// The token appeared byte for byte in the body.
    Exact,
}

/// A token found in a body. Borrows from the matcher that found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit<'m> {
    pub(crate) entry: &'m Entry,
    pub(crate) pass: Pass,
    pub(crate) offset: usize,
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

    /// The token itself, for a deny reason that echoes it. Keep it out of logs.
    pub fn token(&self) -> &'m Token {
        self.entry.token()
    }

    /// The pass that found the token.
    pub fn pass(&self) -> Pass {
        self.pass
    }

    /// Byte offset in the body where the token starts.
    pub fn offset(&self) -> usize {
        self.offset
    }
}
