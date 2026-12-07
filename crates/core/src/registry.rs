//! The registry: the set of tokens an enforcement point checks requests against.
//!
//! A registry is built from bytes the host hands over. This module never reads
//! a file. Two inputs are accepted:
//!
//! - A registry manifest, in JSON ([`Registry::from_manifest`]).
//! - Upstream's plain token list, one token per line ([`Registry::from_token_list`]),
//!   so an existing `anthropics/honeytokens` deployment can switch without
//!   rewriting its configuration.
//!
//! # Manifest format, version 1
//!
//! ```json
//! {
//!   "version": 1,
//!   "tokens": [
//!     {
//!       "id": "env-prod-01",
//!       "tenant": "payments",
//!       "state": "active",
//!       "created": "2026-12-07",
//!       "expires": "2027-12-07",
//!       "token": "hh9f2c61d07ab34e5c8a1f6b3d"
//!     }
//!   ]
//! }
//! ```
//!
//! `id` and `token` are required. `tenant` defaults to `"default"`, `state` to
//! `"active"`, and the dates may be left out. Unknown fields are an error, so a
//! misspelt field cannot silently drop a token. The manifest holds no placements;
//! those live in a separate, restricted file.
//!
//! # Hashed manifests
//!
//! A manifest with a top-level `hashed` object holds no token text. Each entry
//! has `length`, `tag` and `hash` in place of `token`:
//!
//! ```json
//! {
//!   "version": 1,
//!   "hashed": { "algorithm": "hmac-sha256", "salt": "<base64, 32 bytes>", "tag_bits": 20 },
//!   "tokens": [
//!     { "id": "env-prod-01", "length": 26, "tag": 482113, "hash": "<64 hex digits>" }
//!   ]
//! }
//! ```
//!
//! [`Registry::to_hashed_manifest`] writes one from a plaintext registry. See
//! the [`hashed`](crate::hashed) module for how matching works without the
//! tokens and what such a manifest still gives away.
//!
//! # Signed manifests
//!
//! [`Registry::from_signed_manifest`] checks a detached signature before it
//! reads the manifest. See the [`signature`](crate::signature) module.
//!
//! Errors and warnings name entries by position or id. They never contain token
//! text, and never echo other input, because a manifest is a file full of secrets.

use std::collections::HashMap;
use std::fmt;

use serde_json::{Map, Value};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use crate::hashed::{HashedToken, SALT_LEN, Salt, TAG_BITS};
use crate::signature::{PublicKey, SignatureError};
use crate::token::{Token, TokenError};

/// The manifest version this build reads.
pub const MANIFEST_VERSION: u64 = 1;

/// The tenant given to entries that name none, and to every token in a plain token list.
pub const DEFAULT_TENANT: &str = "default";

/// Longest id or tenant name accepted, in bytes.
pub const MAX_NAME_LEN: usize = 64;

/// Where a token is in its lifecycle. Tokens in either state are matched.
///
/// A revoked token has no state: it is removed from the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Planted and in use.
    Active,
    /// Its placement was removed, but copies may persist in history and backups,
    /// so it still matches.
    Retired,
}

/// A calendar date, as written in a manifest (`YYYY-MM-DD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

impl Date {
    /// Parses `YYYY-MM-DD`. Returns `None` for any other shape or an impossible date.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return None;
        }
        let number = |range: std::ops::Range<usize>| -> Option<u16> {
            let digits = &text[range];
            if digits.bytes().all(|b| b.is_ascii_digit()) {
                digits.parse().ok()
            } else {
                None
            }
        };
        let year = number(0..4)?;
        let month = number(5..7)?;
        let day = number(8..10)?;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        if day == 0 || day > days_in_month {
            return None;
        }
        Some(Self {
            year,
            month: month as u8,
            day: day as u8,
        })
    }

    /// The date `days` days after 1 January 1970 (before it, when negative).
    /// Returns `None` for a date outside the years 0000 to 9999, which
    /// cannot be written as `YYYY-MM-DD`.
    pub fn from_days(days: i64) -> Option<Self> {
        // Days-to-civil conversion over 400-year eras that start on 1 March.
        let z = days.checked_add(719_468)?;
        let era = z.div_euclid(146_097);
        let day_of_era = z.rem_euclid(146_097);
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_index = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * month_index + 2) / 5 + 1;
        let month = if month_index < 10 {
            month_index + 3
        } else {
            month_index - 9
        };
        let year = era
            .checked_mul(400)?
            .checked_add(year_of_era + i64::from(month <= 2))?;
        if !(0..=9999).contains(&year) {
            return None;
        }
        Some(Self {
            year: year as u16,
            month: month as u8,
            day: day as u8,
        })
    }

    /// The date in UTC at `seconds` seconds after the start of 1 January 1970
    /// UTC, which is how a system clock tells the time. The core does not read
    /// the clock: the host does, and hands the result to this.
    pub fn from_unix_seconds(seconds: u64) -> Option<Self> {
        Self::from_days(i64::try_from(seconds / 86_400).ok()?)
    }

    /// The number of days from 1 January 1970 to this date; negative before
    /// it. The inverse of [`Date::from_days`].
    pub fn days_from_epoch(self) -> i64 {
        let (year, month, day) = (
            i64::from(self.year),
            i64::from(self.month),
            i64::from(self.day),
        );
        // Years start on 1 March, so a leap day is the last day of its year.
        let year = if month <= 2 { year - 1 } else { year };
        let era = year.div_euclid(400);
        let year_of_era = year.rem_euclid(400);
        let month_index = (month + 9) % 12;
        let day_of_year = (153 * month_index + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
    }

    /// How many days after this date `later` is; negative when it is earlier.
    pub fn days_until(self, later: Date) -> i64 {
        later.days_from_epoch() - self.days_from_epoch()
    }

    /// This date moved by `days`, or `None` when the result cannot be written
    /// as a date.
    pub fn plus_days(self, days: i64) -> Option<Self> {
        Self::from_days(self.days_from_epoch().checked_add(days)?)
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// An expiry date that is worth a warning: it has passed, or it comes within
/// the warning window.
///
/// An expiry date is a record, not a switch: a token is matched whatever its
/// dates say. This is what lets a program tell a person that the date has
/// come or is coming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expiry {
    date: Date,
    days_left: i64,
}

impl Expiry {
    /// Whether a token that expires on `expires` is worth a warning on
    /// `today`, with a warning window of `within_days` days: `None` when the
    /// date is more than that many days ahead. A token that expires today has
    /// 0 days left and is not yet expired; it is expired from the day after.
    pub fn of(expires: Date, today: Date, within_days: u32) -> Option<Self> {
        let days_left = today.days_until(expires);
        (days_left <= i64::from(within_days)).then_some(Self {
            date: expires,
            days_left,
        })
    }

    /// The expiry date.
    pub fn date(&self) -> Date {
        self.date
    }

    /// Days from today to the expiry date: 0 on the date itself, negative
    /// once it has passed.
    pub fn days_left(&self) -> i64 {
        self.days_left
    }

    /// Whether the date has passed.
    pub fn is_expired(&self) -> bool {
        self.days_left < 0
    }
}

/// One token in a registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    id: String,
    tenant: String,
    state: State,
    created: Option<Date>,
    expires: Option<Date>,
    secret: Secret,
}

/// What an entry holds of its token: the token, or only its hash.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Secret {
    Plain(Token),
    Hashed(HashedToken),
}

impl Entry {
    /// The token's id. Safe to log and to put in alerts.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The tenant the token belongs to.
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The token's lifecycle state.
    pub fn state(&self) -> State {
        self.state
    }

    /// When the token was created, if the manifest says.
    pub fn created(&self) -> Option<Date> {
        self.created
    }

    /// When the token expires, if the manifest says.
    pub fn expires(&self) -> Option<Date> {
        self.expires
    }

    /// The expiry date there is still something to say about: an active
    /// token's. A retired token's date has nothing left to warn about.
    pub fn expiry_due(&self) -> Option<Date> {
        self.expires.filter(|_| self.state == State::Active)
    }

    /// Whether this token is worth an expiry warning on `today`, with a
    /// warning window of `within_days` days. `None` for a token without an
    /// expiry date, a retired token, and a date further ahead than the window.
    pub fn expiry(&self, today: Date, within_days: u32) -> Option<Expiry> {
        Expiry::of(self.expiry_due()?, today, within_days)
    }

    /// The token itself, or `None` if the registry came from a hashed
    /// manifest and so never held it.
    pub fn token(&self) -> Option<&Token> {
        match &self.secret {
            Secret::Plain(token) => Some(token),
            Secret::Hashed(_) => None,
        }
    }

    /// The token's hash, if the registry came from a hashed manifest.
    pub fn hashed(&self) -> Option<&HashedToken> {
        match &self.secret {
            Secret::Plain(_) => None,
            Secret::Hashed(hashed) => Some(hashed),
        }
    }

    /// Length of the token in bytes, which is known in either mode.
    pub fn token_len(&self) -> usize {
        match &self.secret {
            Secret::Plain(token) => token.as_bytes().len(),
            Secret::Hashed(hashed) => hashed.len(),
        }
    }
}

/// Something worth telling the operator about a registry that still loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// The token is shorter than [`crate::token::RECOMMENDED_MIN_LEN`] and may
    /// cause false positives.
    ShortToken {
        /// Id of the short token.
        id: String,
    },
    /// A plain token list held the same token twice. The later one was skipped.
    DuplicateToken {
        /// Id the skipped token would have had.
        id: String,
        /// Id of the earlier, kept token.
        duplicate_of: String,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortToken { id } => write!(
                f,
                "token {id} is shorter than {} characters and may match by accident",
                crate::token::RECOMMENDED_MIN_LEN
            ),
            Self::DuplicateToken { id, duplicate_of } => {
                write!(f, "token {id} repeats {duplicate_of} and was skipped")
            }
        }
    }
}

/// Why a manifest or token list did not load. Never contains token text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// The input is not well-formed JSON.
    Syntax {
        /// Line of the problem, counted from 1.
        line: usize,
        /// Column of the problem, counted from 1.
        column: usize,
    },
    /// The input is well-formed but breaks a rule of the format.
    Invalid {
        /// Where: `tokens[2]`, `version`, and so on.
        at: String,
        /// What is wrong.
        problem: String,
    },
    /// A token breaks the token rules.
    Token {
        /// Where: `tokens[2]` in a manifest, `line 5` in a token list.
        at: String,
        /// Which rule.
        error: TokenError,
    },
    /// There are no tokens. A registry that matches nothing protects nothing.
    Empty,
    /// The manifest's signature did not check out. Nothing was loaded.
    Signature(SignatureError),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line, column } => {
                write!(f, "not valid JSON at line {line}, column {column}")
            }
            Self::Invalid { at, problem } => write!(f, "{at}: {problem}"),
            Self::Token { at, error } => write!(f, "{at}: {error}"),
            Self::Empty => write!(f, "no tokens: a registry needs at least one"),
            Self::Signature(error) => write!(f, "signature: {error}"),
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Token { error, .. } => Some(error),
            Self::Signature(error) => Some(error),
            _ => None,
        }
    }
}

fn invalid(at: impl Into<String>, problem: impl Into<String>) -> ManifestError {
    ManifestError::Invalid {
        at: at.into(),
        problem: problem.into(),
    }
}

/// The tokens an enforcement point checks against, grouped by tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    entries: Vec<Entry>,
    warnings: Vec<Warning>,
    /// The salt, if the registry came from a hashed manifest.
    salt: Option<Salt>,
}

impl Registry {
    /// Builds a registry from the bytes of a version 1 JSON manifest,
    /// plaintext or hashed.
    ///
    /// See the [module documentation](self) for the format.
    pub fn from_manifest(bytes: &[u8]) -> Result<Self, ManifestError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|e| ManifestError::Syntax {
            line: e.line(),
            column: e.column(),
        })?;
        let top = value
            .as_object()
            .ok_or_else(|| invalid("manifest", "must be a JSON object"))?;
        check_fields("manifest", top, &["version", "hashed", "tokens"])?;

        if top.get("version").and_then(Value::as_u64) != Some(MANIFEST_VERSION) {
            return Err(invalid(
                "version",
                format!("must be {MANIFEST_VERSION}, the only manifest version this build reads"),
            ));
        }
        let salt = top.get("hashed").map(parse_hashed).transpose()?;
        let tokens = top
            .get("tokens")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("tokens", "must be an array of token entries"))?;

        let mut entries: Vec<Entry> = Vec::with_capacity(tokens.len());
        let mut ids: HashMap<String, usize> = HashMap::new();
        // Keyed on the token, or on its keyed hash alone: two hashed entries
        // with the same hash are the same token whatever their tags say.
        let mut secrets: HashMap<Vec<u8>, usize> = HashMap::new();
        for (index, value) in tokens.iter().enumerate() {
            let at = format!("tokens[{index}]");
            let entry = parse_entry(&at, value, salt.is_some())?;
            if let Some(first) = ids.insert(entry.id.clone(), index) {
                return Err(invalid(
                    at,
                    format!("id `{}` is already used by tokens[{first}]", entry.id),
                ));
            }
            let key = match &entry.secret {
                Secret::Plain(token) => token.as_bytes().to_vec(),
                Secret::Hashed(hashed) => hashed.hash().to_vec(),
            };
            if let Some(first) = secrets.insert(key, index) {
                return Err(invalid(
                    at,
                    format!("holds the same token as tokens[{first}]"),
                ));
            }
            entries.push(entry);
        }
        Self::finish(entries, Vec::new(), salt)
    }

    /// As [`Registry::from_manifest`], after checking that `signature` (the
    /// bytes of the manifest's `.sig` file) was made over exactly these
    /// manifest bytes by the holder of `key`. If it was not, nothing is read.
    pub fn from_signed_manifest(
        bytes: &[u8],
        signature: &[u8],
        key: &PublicKey,
    ) -> Result<Self, ManifestError> {
        key.verify(bytes, signature)
            .map_err(ManifestError::Signature)?;
        Self::from_manifest(bytes)
    }

    /// Writes this registry as a hashed manifest under `salt`: the same ids,
    /// tenants, states and dates, with each token replaced by its length, tag
    /// and hash. The result holds no token text.
    ///
    /// Fails if a token is too short for hashed mode, or if the registry is
    /// already hashed.
    pub fn to_hashed_manifest(&self, salt: &Salt) -> Result<String, ManifestError> {
        // Checked here so that the manifest written is one that will load.
        let mut lengths: Vec<usize> = self.entries.iter().map(Entry::token_len).collect();
        lengths.sort_unstable();
        lengths.dedup();
        if lengths.len() > crate::hashed::MAX_LENGTHS {
            return Err(invalid(
                "tokens",
                format!(
                    "a hashed manifest may hold tokens of at most {} different lengths; these have {}",
                    crate::hashed::MAX_LENGTHS,
                    lengths.len()
                ),
            ));
        }
        let mut tokens = Vec::with_capacity(self.entries.len());
        for (index, entry) in self.entries.iter().enumerate() {
            let at = format!("tokens[{index}]");
            let token = entry
                .token()
                .ok_or_else(|| invalid(&at, "is already hashed"))?;
            let hashed =
                HashedToken::of(token, salt).map_err(|error| invalid(&at, error.to_string()))?;
            let mut object = Map::new();
            object.insert("id".into(), entry.id.clone().into());
            object.insert("tenant".into(), entry.tenant.clone().into());
            let state = match entry.state {
                State::Active => "active",
                State::Retired => "retired",
            };
            object.insert("state".into(), state.into());
            if let Some(created) = entry.created {
                object.insert("created".into(), created.to_string().into());
            }
            if let Some(expires) = entry.expires {
                object.insert("expires".into(), expires.to_string().into());
            }
            object.insert("length".into(), hashed.len().into());
            object.insert("tag".into(), hashed.tag().into());
            let hex = hashed.hash().iter().fold(String::new(), |mut out, byte| {
                use fmt::Write;
                let _ = write!(out, "{byte:02x}");
                out
            });
            object.insert("hash".into(), hex.into());
            tokens.push(Value::Object(object));
        }
        let manifest = serde_json::json!({
            "version": MANIFEST_VERSION,
            "hashed": {
                "algorithm": "hmac-sha256",
                "salt": B64.encode(salt.as_bytes()),
                "tag_bits": TAG_BITS,
            },
            "tokens": tokens,
        });
        // Pretty-printing a value built here cannot fail.
        Ok(serde_json::to_string_pretty(&manifest).unwrap_or_default() + "\n")
    }

    /// Builds a registry from upstream's token list format: one token per line,
    /// surrounding whitespace trimmed, blank lines and lines starting with `#` ignored.
    ///
    /// Every token joins the default tenant as active. Ids are `canary-1`,
    /// `canary-2`, and so on in file order, which is what upstream reports as
    /// `reference_id`. Upstream tolerates a repeated token, so a repeat is
    /// skipped with a warning; it keeps its number so later ids do not shift.
    pub fn from_token_list(text: &str) -> Result<Self, ManifestError> {
        let mut entries: Vec<Entry> = Vec::new();
        let mut warnings = Vec::new();
        let mut seen: HashMap<Token, String> = HashMap::new();
        let mut count = 0usize;
        for (index, line) in text.lines().map(str::trim).enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let token = Token::new(line).map_err(|error| ManifestError::Token {
                at: format!("line {}", index + 1),
                error,
            })?;
            count += 1;
            let id = format!("canary-{count}");
            if let Some(first) = seen.get(&token) {
                warnings.push(Warning::DuplicateToken {
                    id,
                    duplicate_of: first.clone(),
                });
                continue;
            }
            seen.insert(token.clone(), id.clone());
            entries.push(Entry {
                id,
                tenant: DEFAULT_TENANT.to_string(),
                state: State::Active,
                created: None,
                expires: None,
                secret: Secret::Plain(token),
            });
        }
        Self::finish(entries, warnings, None)
    }

    fn finish(
        entries: Vec<Entry>,
        mut warnings: Vec<Warning>,
        salt: Option<Salt>,
    ) -> Result<Self, ManifestError> {
        if entries.is_empty() {
            return Err(ManifestError::Empty);
        }
        warnings.extend(
            entries
                .iter()
                .filter(|entry| entry.token().is_some_and(Token::is_short))
                .map(|entry| Warning::ShortToken {
                    id: entry.id.clone(),
                }),
        );
        if salt.is_some() {
            let mut lengths: Vec<usize> = entries.iter().map(Entry::token_len).collect();
            lengths.sort_unstable();
            lengths.dedup();
            if lengths.len() > crate::hashed::MAX_LENGTHS {
                return Err(invalid(
                    "tokens",
                    format!(
                        "a hashed manifest may hold tokens of at most {} different lengths",
                        crate::hashed::MAX_LENGTHS
                    ),
                ));
            }
        }
        Ok(Self {
            entries,
            warnings,
            salt,
        })
    }

    /// The salt, if this registry came from a hashed manifest and so holds no
    /// token text.
    pub fn salt(&self) -> Option<&Salt> {
        self.salt.as_ref()
    }

    /// Whether this registry came from a hashed manifest.
    pub fn is_hashed(&self) -> bool {
        self.salt.is_some()
    }

    /// Every entry, in manifest order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entries of one tenant, in manifest order.
    pub fn entries_for<'a>(&'a self, tenant: &'a str) -> impl Iterator<Item = &'a Entry> {
        self.entries
            .iter()
            .filter(move |entry| entry.tenant == tenant)
    }

    /// The entry with this id, if there is one.
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// The tenant names in the registry, sorted, each once.
    pub fn tenants(&self) -> Vec<&str> {
        let mut tenants: Vec<&str> = self.entries.iter().map(Entry::tenant).collect();
        tenants.sort_unstable();
        tenants.dedup();
        tenants
    }

    /// The tokens worth an expiry warning on `today`, in manifest order:
    /// active tokens whose expiry date has passed or comes within
    /// `within_days` days. The registry does not read the clock; the host
    /// says what day it is. Every one of them is still matched.
    pub fn expiring(&self, today: Date, within_days: u32) -> Vec<(&Entry, Expiry)> {
        self.entries
            .iter()
            .filter_map(|entry| Some((entry, entry.expiry(today, within_days)?)))
            .collect()
    }

    /// How many tokens the registry holds. Never zero.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Problems that did not stop the registry loading. The host should log these.
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }
}

const ENTRY_FIELDS: &[&str] = &["id", "tenant", "state", "created", "expires", "token"];
const HASHED_ENTRY_FIELDS: &[&str] = &[
    "id", "tenant", "state", "created", "expires", "length", "tag", "hash",
];

/// Reads the top-level `hashed` object and returns its salt.
fn parse_hashed(value: &Value) -> Result<Salt, ManifestError> {
    let at = "hashed";
    let object = value
        .as_object()
        .ok_or_else(|| invalid(at, "must be a JSON object"))?;
    check_fields(at, object, &["algorithm", "salt", "tag_bits"])?;
    if object.get("algorithm").and_then(Value::as_str) != Some("hmac-sha256") {
        return Err(invalid(at, "`algorithm` must be \"hmac-sha256\""));
    }
    if object.get("tag_bits").and_then(Value::as_u64) != Some(u64::from(TAG_BITS)) {
        return Err(invalid(at, format!("`tag_bits` must be {TAG_BITS}")));
    }
    let salt = object
        .get("salt")
        .and_then(Value::as_str)
        .and_then(|text| B64.decode(text).ok())
        .and_then(|bytes| <[u8; SALT_LEN]>::try_from(bytes).ok())
        .ok_or_else(|| invalid(at, format!("`salt` must be {SALT_LEN} bytes in base64")))?;
    Ok(Salt::new(salt))
}

fn parse_entry(at: &str, value: &Value, hashed: bool) -> Result<Entry, ManifestError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid(at, "must be a JSON object"))?;
    if hashed && object.contains_key("token") {
        return Err(invalid(
            at,
            "has a `token` field, but this is a hashed manifest, which holds no token text",
        ));
    }
    if !hashed && object.contains_key("hash") {
        return Err(invalid(
            at,
            "has a `hash` field, but the manifest has no top-level `hashed` object",
        ));
    }
    check_fields(
        at,
        object,
        if hashed {
            HASHED_ENTRY_FIELDS
        } else {
            ENTRY_FIELDS
        },
    )?;

    let id = required_name(at, object, "id")?;
    let tenant = match object.get("tenant") {
        None => DEFAULT_TENANT.to_string(),
        Some(_) => required_name(at, object, "tenant")?,
    };
    let state = match object.get("state") {
        None => State::Active,
        Some(value) => match value.as_str() {
            Some("active") => State::Active,
            Some("retired") => State::Retired,
            _ => return Err(invalid(at, "`state` must be \"active\" or \"retired\"")),
        },
    };
    let created = optional_date(at, object, "created")?;
    let expires = optional_date(at, object, "expires")?;
    if let (Some(created), Some(expires)) = (created, expires) {
        if expires < created {
            return Err(invalid(at, "`expires` is earlier than `created`"));
        }
    }
    let secret = if hashed {
        Secret::Hashed(parse_hashed_token(at, object)?)
    } else {
        let text = object
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(at, "`token` is required and must be a string"))?;
        Secret::Plain(Token::new(text).map_err(|error| ManifestError::Token {
            at: at.to_string(),
            error,
        })?)
    };

    Ok(Entry {
        id,
        tenant,
        state,
        created,
        expires,
        secret,
    })
}

fn parse_hashed_token(at: &str, object: &Map<String, Value>) -> Result<HashedToken, ManifestError> {
    let number = |field: &str| {
        object.get(field).and_then(Value::as_u64).ok_or_else(|| {
            invalid(
                at,
                format!("`{field}` is required and must be a whole number"),
            )
        })
    };
    let length = usize::try_from(number("length")?).unwrap_or(usize::MAX);
    let tag = u32::try_from(number("tag")?).unwrap_or(u32::MAX);
    let hex = object
        .get("hash")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut hash = [0u8; 32];
    let well_formed = hex.len() == 64
        && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && hash
            .iter_mut()
            .zip(hex.as_bytes().chunks(2))
            .all(|(byte, pair)| {
                std::str::from_utf8(pair)
                    .ok()
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                    .map(|value| *byte = value)
                    .is_some()
            });
    if !well_formed {
        return Err(invalid(at, "`hash` is required and must be 64 hex digits"));
    }
    HashedToken::from_parts(length, tag, hash).map_err(|error| invalid(at, error.to_string()))
}

/// Rejects any field not in `allowed`, without echoing its name: a token pasted
/// into the wrong place must not end up in an error message.
fn check_fields(
    at: &str,
    object: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), ManifestError> {
    if object.keys().all(|key| allowed.contains(&key.as_str())) {
        Ok(())
    } else {
        Err(invalid(
            at,
            format!(
                "has an unknown field; the fields are: {}",
                allowed.join(", ")
            ),
        ))
    }
}

/// An id or tenant name: 1 to [`MAX_NAME_LEN`] characters from `A-Z a-z 0-9 . _ -`.
/// The narrow alphabet lets names go into JSON replies and logs without escaping.
fn required_name(
    at: &str,
    object: &Map<String, Value>,
    field: &str,
) -> Result<String, ManifestError> {
    let name = object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(at, format!("`{field}` is required and must be a string")))?;
    let well_formed = (1..=MAX_NAME_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if well_formed {
        Ok(name.to_string())
    } else {
        Err(invalid(
            at,
            format!("`{field}` must be 1 to {MAX_NAME_LEN} characters from A-Z a-z 0-9 . _ -"),
        ))
    }
}

fn optional_date(
    at: &str,
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<Date>, ManifestError> {
    match object.get(field) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .and_then(Date::parse)
            .map(Some)
            .ok_or_else(|| invalid(at, format!("`{field}` must be a date written YYYY-MM-DD"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
    const TOKEN_B: &str = "hh0a7715e2c9d84f1b6e3a5c02";

    fn manifest(tokens: &str) -> Vec<u8> {
        format!(r#"{{"version": 1, "tokens": [{tokens}]}}"#).into_bytes()
    }

    fn load(tokens: &str) -> Result<Registry, ManifestError> {
        Registry::from_manifest(&manifest(tokens))
    }

    fn problem(result: Result<Registry, ManifestError>) -> (String, String) {
        match result {
            Err(ManifestError::Invalid { at, problem }) => (at, problem),
            other => panic!("expected an Invalid error, got {other:?}"),
        }
    }

    #[test]
    fn loads_a_full_entry() {
        let registry = load(&format!(
            r#"{{"id": "env-prod-01", "tenant": "payments", "state": "retired",
                 "created": "2026-12-07", "expires": "2027-12-07", "token": "{TOKEN_A}"}}"#
        ))
        .unwrap();

        assert_eq!(registry.len(), 1);
        let entry = &registry.entries()[0];
        assert_eq!(entry.id(), "env-prod-01");
        assert_eq!(entry.tenant(), "payments");
        assert_eq!(entry.state(), State::Retired);
        assert_eq!(entry.created().unwrap().to_string(), "2026-12-07");
        assert_eq!(entry.expires().unwrap().to_string(), "2027-12-07");
        assert_eq!(entry.token().unwrap().as_str(), TOKEN_A);
        assert!(registry.warnings().is_empty());
    }

    #[test]
    fn fills_in_defaults() {
        let registry = load(&format!(r#"{{"id": "t1", "token": "{TOKEN_A}"}}"#)).unwrap();
        let entry = registry.get("t1").unwrap();
        assert_eq!(entry.tenant(), DEFAULT_TENANT);
        assert_eq!(entry.state(), State::Active);
        assert_eq!(entry.created(), None);
        assert_eq!(entry.expires(), None);
    }

    #[test]
    fn groups_entries_by_tenant() {
        let registry = load(&format!(
            r#"{{"id": "a", "tenant": "web", "token": "{TOKEN_A}"}},
               {{"id": "b", "tenant": "data", "token": "{TOKEN_B}"}}"#
        ))
        .unwrap();

        assert_eq!(registry.tenants(), ["data", "web"]);
        let web: Vec<&str> = registry.entries_for("web").map(Entry::id).collect();
        assert_eq!(web, ["a"]);
        assert_eq!(registry.entries_for("nobody").count(), 0);
    }

    #[test]
    fn rejects_malformed_json_with_a_position() {
        let error = Registry::from_manifest(b"{\n  \"version\": 1,\n  oops").unwrap_err();
        assert_eq!(error, ManifestError::Syntax { line: 3, column: 3 });
    }

    #[test]
    fn rejects_other_versions() {
        for body in [
            r#"{"tokens": []}"#,
            r#"{"version": 2, "tokens": []}"#,
            r#"{"version": "1", "tokens": []}"#,
        ] {
            let (at, _) = problem(Registry::from_manifest(body.as_bytes()));
            assert_eq!(at, "version", "{body}");
        }
    }

    #[test]
    fn rejects_the_wrong_shapes() {
        assert_eq!(problem(Registry::from_manifest(b"[]")).0, "manifest");
        assert_eq!(
            problem(Registry::from_manifest(br#"{"version": 1}"#)).0,
            "tokens"
        );
        assert_eq!(problem(load(r#""just a string""#)).0, "tokens[0]");
    }

    #[test]
    fn rejects_an_empty_manifest() {
        assert_eq!(load(""), Err(ManifestError::Empty));
    }

    #[test]
    fn rejects_unknown_fields_without_echoing_them() {
        let (at, problem) = problem(load(&format!(
            r#"{{"id": "t1", "token": "{TOKEN_A}", "{TOKEN_B}": true}}"#
        )));
        assert_eq!(at, "tokens[0]");
        assert!(!problem.contains(TOKEN_B));

        let top = format!(r#"{{"version": 1, "tokens": [], "{TOKEN_B}": 1}}"#);
        let (at, problem) = self::problem(Registry::from_manifest(top.as_bytes()));
        assert_eq!(at, "manifest");
        assert!(!problem.contains(TOKEN_B));
    }

    // Hashed manifests.

    fn hashed_manifest() -> String {
        let plain = load(&format!(
            r#"{{"id": "t1", "tenant": "pay", "state": "retired", "created": "2026-12-07", "token": "{TOKEN_A}"}},
               {{"id": "t2", "token": "{TOKEN_B}"}}"#
        ))
        .unwrap();
        plain.to_hashed_manifest(&Salt::new([5; SALT_LEN])).unwrap()
    }

    #[test]
    fn a_hashed_manifest_round_trips_everything_but_the_token() {
        let text = hashed_manifest();
        assert!(!text.contains(TOKEN_A) && !text.contains(TOKEN_B));
        let registry = Registry::from_manifest(text.as_bytes()).unwrap();
        assert!(registry.is_hashed());
        assert_eq!(registry.salt(), Some(&Salt::new([5; SALT_LEN])));
        let entry = &registry.entries()[0];
        assert_eq!(
            (entry.id(), entry.tenant(), entry.state()),
            ("t1", "pay", State::Retired)
        );
        assert_eq!(entry.created(), Date::parse("2026-12-07"));
        assert_eq!(entry.token(), None);
        assert_eq!(entry.token_len(), TOKEN_A.len());
        assert_eq!(entry.hashed().unwrap().len(), TOKEN_A.len());
        assert!(registry.warnings().is_empty());
    }

    #[test]
    fn a_hashed_registry_cannot_be_hashed_again() {
        let registry = Registry::from_manifest(hashed_manifest().as_bytes()).unwrap();
        let (at, problem) = problem(
            registry
                .to_hashed_manifest(&Salt::new([6; SALT_LEN]))
                .map(|_| registry.clone()),
        );
        assert_eq!(
            (at.as_str(), problem.as_str()),
            ("tokens[0]", "is already hashed")
        );
    }

    #[test]
    fn a_token_too_short_to_hash_is_refused_by_position() {
        let plain = load(r#"{"id": "t1", "token": "only-19-characters!"}"#).unwrap();
        let (at, problem) = problem(
            plain
                .to_hashed_manifest(&Salt::new([5; SALT_LEN]))
                .map(|_| plain.clone()),
        );
        assert_eq!(at, "tokens[0]");
        assert!(problem.contains("at least 20 characters"), "{problem}");
        assert!(!problem.contains("only-19"));
    }

    #[test]
    fn plaintext_and_hashed_entries_do_not_mix() {
        let (_, problem) = problem(load(r#"{"id": "t1", "hash": "abc"}"#));
        assert!(
            problem.contains("no top-level `hashed` object"),
            "{problem}"
        );

        let hashed = hashed_manifest().replace(
            r#""length": 26,"#,
            &format!(r#""token": "{TOKEN_A}", "length": 26,"#),
        );
        let (_, problem) = super::tests::problem(Registry::from_manifest(hashed.as_bytes()));
        assert!(problem.contains("holds no token text"), "{problem}");
        assert!(!problem.contains(TOKEN_A));
    }

    #[test]
    fn rejects_malformed_hashed_manifests() {
        let good = hashed_manifest();
        assert!(Registry::from_manifest(good.as_bytes()).is_ok());
        let value: Value = serde_json::from_str(&good).unwrap();
        let hash = value["tokens"][0]["hash"].as_str().unwrap().to_string();
        let tag = value["tokens"][0]["tag"].as_u64().unwrap();
        let cases = [
            (
                r#""algorithm": "hmac-sha256""#.to_string(),
                r#""algorithm": "md5""#.to_string(),
                "`algorithm`",
            ),
            (
                r#""tag_bits": 20"#.to_string(),
                r#""tag_bits": 8"#.to_string(),
                "`tag_bits`",
            ),
            (
                r#""salt": "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=""#.to_string(),
                r#""salt": "BQUF""#.to_string(),
                "`salt`",
            ),
            (
                format!(r#""hash": "{hash}""#),
                r#""hash": "abc""#.to_string(),
                "64 hex digits",
            ),
            (
                format!(r#""hash": "{hash}""#),
                format!(r#""hash": "{}zz""#, &hash[..62]),
                "64 hex digits",
            ),
            (
                format!(r#""tag": {tag}"#),
                r#""tag": 1048576"#.to_string(),
                "`tag`",
            ),
            (
                format!(r#""tag": {tag}"#),
                r#""tag": "x""#.to_string(),
                "`tag`",
            ),
            (
                r#""length": 26"#.to_string(),
                r#""length": 8"#.to_string(),
                "at least 20",
            ),
            (
                r#""length": 26"#.to_string(),
                r#""length": 300"#.to_string(),
                "at most 256",
            ),
        ];
        for (from, to, expected) in cases {
            assert!(good.contains(&from), "the test manifest should hold {from}");
            let bad = good.replacen(&from, &to, 1);
            let (_, problem) = problem(Registry::from_manifest(bad.as_bytes()));
            assert!(problem.contains(expected), "{to}: {problem}");
        }
    }

    #[test]
    fn rejects_the_same_hashed_token_twice() {
        let good = hashed_manifest();
        let value: Value = serde_json::from_str(&good).unwrap();
        let mut again = value.clone();
        let mut copy = value["tokens"][0].clone();
        copy["id"] = "t9".into();
        again["tokens"].as_array_mut().unwrap().push(copy);
        let (at, problem) = problem(Registry::from_manifest(again.to_string().as_bytes()));
        assert_eq!(
            (at.as_str(), problem.as_str()),
            ("tokens[2]", "holds the same token as tokens[0]")
        );
    }

    #[test]
    fn rejects_too_many_token_lengths_in_a_hashed_manifest() {
        // `to_hashed_manifest` will not write such a manifest, so one is put
        // together from two that it will write.
        let hashed_tokens = |range: std::ops::Range<usize>| {
            let entries: Vec<String> = range
                .map(|i| format!(r#"{{"id": "t{i}", "token": "{}"}}"#, "k".repeat(20 + i)))
                .collect();
            let hashed = load(&entries.join(","))
                .unwrap()
                .to_hashed_manifest(&Salt::new([5; SALT_LEN]))
                .unwrap();
            serde_json::from_str::<Value>(&hashed).unwrap()
        };
        let mut manifest = hashed_tokens(0..8);
        let ninth = hashed_tokens(8..9)["tokens"][0].clone();
        manifest["tokens"].as_array_mut().unwrap().push(ninth);
        let (at, problem) = problem(Registry::from_manifest(manifest.to_string().as_bytes()));
        assert_eq!(at, "tokens");
        assert!(problem.contains("at most 8 different lengths"), "{problem}");
    }

    // Signed manifests.

    #[test]
    fn a_signed_manifest_loads_only_with_a_good_signature() {
        use crate::signature::{SecretKey, SignatureError};
        let bytes = manifest(&format!(r#"{{"id": "t1", "token": "{TOKEN_A}"}}"#));
        let secret = SecretKey::from_seed([3; 32]);
        let signature = secret.sign(&bytes);
        let public = secret.public();
        assert_eq!(
            Registry::from_signed_manifest(&bytes, signature.as_bytes(), &public)
                .unwrap()
                .len(),
            1
        );

        let mut changed = bytes.clone();
        changed.extend_from_slice(b" ");
        let error =
            Registry::from_signed_manifest(&changed, signature.as_bytes(), &public).unwrap_err();
        assert_eq!(error, ManifestError::Signature(SignatureError::Mismatch));
        assert!(!error.to_string().contains(TOKEN_A));

        // The signature is checked before the manifest is read: a bad
        // manifest with a bad signature reports the signature.
        let error =
            Registry::from_signed_manifest(b"not json", signature.as_bytes(), &public).unwrap_err();
        assert_eq!(error, ManifestError::Signature(SignatureError::Mismatch));
        // A well-signed bad manifest reports the manifest.
        let signature = secret.sign(b"not json");
        let error =
            Registry::from_signed_manifest(b"not json", signature.as_bytes(), &public).unwrap_err();
        assert!(matches!(error, ManifestError::Syntax { .. }));
    }

    #[test]
    fn rejects_bad_ids_and_tenants() {
        for entry in [
            format!(r#"{{"token": "{TOKEN_A}"}}"#),
            format!(r#"{{"id": "", "token": "{TOKEN_A}"}}"#),
            format!(r#"{{"id": "has space", "token": "{TOKEN_A}"}}"#),
            format!(r#"{{"id": "{}", "token": "{TOKEN_A}"}}"#, "x".repeat(65)),
            format!(r#"{{"id": 7, "token": "{TOKEN_A}"}}"#),
            format!(r#"{{"id": "ok", "tenant": "a/b", "token": "{TOKEN_A}"}}"#),
            format!(r#"{{"id": "ok", "tenant": null, "token": "{TOKEN_A}"}}"#),
        ] {
            assert_eq!(problem(load(&entry)).0, "tokens[0]", "{entry}");
        }
    }

    #[test]
    fn rejects_bad_states_and_dates() {
        for entry in [
            format!(r#"{{"id": "t", "state": "revoked", "token": "{TOKEN_A}"}}"#),
            format!(r#"{{"id": "t", "created": "07/12/2026", "token": "{TOKEN_A}"}}"#),
            format!(r#"{{"id": "t", "expires": "2026-02-30", "token": "{TOKEN_A}"}}"#),
            format!(
                r#"{{"id": "t", "created": "2027-01-01", "expires": "2026-01-01", "token": "{TOKEN_A}"}}"#
            ),
        ] {
            assert_eq!(problem(load(&entry)).0, "tokens[0]", "{entry}");
        }
    }

    #[test]
    fn rejects_a_missing_or_invalid_token() {
        assert_eq!(problem(load(r#"{"id": "t"}"#)).0, "tokens[0]");

        let error = load(r#"{"id": "t", "token": "short"}"#).unwrap_err();
        assert_eq!(
            error,
            ManifestError::Token {
                at: "tokens[0]".to_string(),
                error: TokenError::TooShort { len: 5 },
            }
        );
    }

    #[test]
    fn rejects_duplicate_ids_and_duplicate_tokens() {
        let (at, problem) = problem(load(&format!(
            r#"{{"id": "t", "token": "{TOKEN_A}"}}, {{"id": "t", "token": "{TOKEN_B}"}}"#
        )));
        assert_eq!(at, "tokens[1]");
        assert!(problem.contains("tokens[0]"));

        let (at, problem) = self::problem(load(&format!(
            r#"{{"id": "t1", "token": "{TOKEN_A}"}}, {{"id": "t2", "token": "{TOKEN_A}"}}"#
        )));
        assert_eq!(at, "tokens[1]");
        assert!(!problem.contains(TOKEN_A));
    }

    #[test]
    fn warns_about_short_tokens() {
        let registry = load(r#"{"id": "weak", "token": "abcdefgh"}"#).unwrap();
        assert_eq!(
            registry.warnings(),
            [Warning::ShortToken {
                id: "weak".to_string()
            }]
        );
    }

    #[test]
    fn errors_and_debug_output_never_show_token_text() {
        let bad = format!("{TOKEN_A} with spaces");
        let error = load(&format!(r#"{{"id": "t", "token": "{bad}"}}"#)).unwrap_err();
        assert!(!format!("{error} {error:?}").contains(TOKEN_A));

        let registry = load(&format!(r#"{{"id": "t", "token": "{TOKEN_A}"}}"#)).unwrap();
        assert!(!format!("{registry:?}").contains(TOKEN_A));
    }

    #[test]
    fn reads_upstreams_token_list() {
        let list = format!("# decoys\n\n  {TOKEN_A}  \n{TOKEN_B}\n");
        let registry = Registry::from_token_list(&list).unwrap();

        let ids: Vec<&str> = registry.entries().iter().map(Entry::id).collect();
        assert_eq!(ids, ["canary-1", "canary-2"]);
        assert_eq!(registry.entries()[0].token().unwrap().as_str(), TOKEN_A);
        assert_eq!(registry.tenants(), [DEFAULT_TENANT]);
        assert!(registry.warnings().is_empty());
    }

    #[test]
    fn token_list_errors_name_the_line() {
        let list = format!("# comment\n{TOKEN_A}\nbad/token-value\n");
        assert_eq!(
            Registry::from_token_list(&list),
            Err(ManifestError::Token {
                at: "line 3".to_string(),
                error: TokenError::ForbiddenCharacter { position: 3 },
            })
        );
    }

    #[test]
    fn token_list_must_hold_a_token() {
        assert_eq!(
            Registry::from_token_list("# nothing here\n\n"),
            Err(ManifestError::Empty)
        );
    }

    #[test]
    fn token_list_skips_a_repeat_but_keeps_the_numbering() {
        let list = format!("{TOKEN_A}\n{TOKEN_A}\n{TOKEN_B}\n");
        let registry = Registry::from_token_list(&list).unwrap();

        let ids: Vec<&str> = registry.entries().iter().map(Entry::id).collect();
        assert_eq!(ids, ["canary-1", "canary-3"]);
        assert_eq!(
            registry.warnings(),
            [Warning::DuplicateToken {
                id: "canary-2".to_string(),
                duplicate_of: "canary-1".to_string(),
            }]
        );
    }

    #[test]
    fn parses_dates() {
        assert!(Date::parse("2024-02-29").is_some());
        assert!(Date::parse("2100-02-29").is_none());
        assert!(Date::parse("2026-13-01").is_none());
        assert!(Date::parse("2026-00-10").is_none());
        assert!(Date::parse("2026-04-31").is_none());
        assert!(Date::parse("2026-4-01").is_none());
        assert!(Date::parse("+026-04-01").is_none());
        assert!(Date::parse("2026-12-07").unwrap() < Date::parse("2027-01-01").unwrap());
    }

    fn date(text: &str) -> Date {
        Date::parse(text).unwrap()
    }

    #[test]
    fn day_numbers_and_dates_are_each_other_s_inverse() {
        assert_eq!(date("1970-01-01").days_from_epoch(), 0);
        assert_eq!(date("1969-12-31").days_from_epoch(), -1);
        assert_eq!(date("2000-02-29").days_from_epoch(), 11_016);
        assert_eq!(date("2000-03-01").days_from_epoch(), 11_017);
        assert_eq!(date("2024-02-29").days_from_epoch(), 19_782);
        assert_eq!(Date::from_days(0), Some(date("1970-01-01")));
        assert_eq!(Date::from_days(58), Some(date("1970-02-28")));
        assert_eq!(Date::from_days(59), Some(date("1970-03-01")));
        assert_eq!(Date::from_days(19_782), Some(date("2024-02-29")));
        // Every day of eight centuries, across both kinds of century year.
        // Each is a real date, and later than the one before.
        let mut before = date("1599-12-31");
        for days in date("1600-01-01").days_from_epoch()..=date("2400-12-31").days_from_epoch() {
            let day = Date::from_days(days).unwrap();
            assert_eq!(day.days_from_epoch(), days, "{day}");
            assert_eq!(Date::parse(&day.to_string()), Some(day), "{day}");
            assert!(day > before, "{day}");
            before = day;
        }
        assert_eq!(before, date("2400-12-31"));
        // What cannot be written as YYYY-MM-DD is no date.
        assert_eq!(
            Date::from_days(date("0000-01-01").days_from_epoch() - 1),
            None
        );
        assert_eq!(
            Date::from_days(date("9999-12-31").days_from_epoch() + 1),
            None
        );
        assert_eq!(Date::from_days(i64::MAX), None);
        assert_eq!(Date::from_days(i64::MIN), None);
    }

    #[test]
    fn days_between_dates_count_leap_days() {
        assert_eq!(date("2026-12-07").days_until(date("2026-12-07")), 0);
        assert_eq!(date("2026-12-07").days_until(date("2026-12-08")), 1);
        assert_eq!(date("2026-12-08").days_until(date("2026-12-07")), -1);
        assert_eq!(date("2026-12-31").days_until(date("2027-01-01")), 1);
        // 2028 is a leap year, 2027 is not, and neither is 2100.
        assert_eq!(date("2028-02-28").days_until(date("2028-03-01")), 2);
        assert_eq!(date("2027-02-28").days_until(date("2027-03-01")), 1);
        assert_eq!(date("2100-02-28").days_until(date("2100-03-01")), 1);
        assert_eq!(date("2028-01-01").days_until(date("2029-01-01")), 366);
        assert_eq!(date("2027-01-01").days_until(date("2028-01-01")), 365);
        let leap_day = date("2028-02-29");
        assert_eq!(leap_day.plus_days(366), Some(date("2029-03-01")));
        assert_eq!(leap_day.plus_days(-29), Some(date("2028-01-31")));
        assert_eq!(date("9999-12-31").plus_days(1), None);
        assert_eq!(leap_day.plus_days(i64::MAX), None);
    }

    #[test]
    fn the_clock_s_seconds_give_the_date_in_utc() {
        assert_eq!(Date::from_unix_seconds(0), Some(date("1970-01-01")));
        assert_eq!(Date::from_unix_seconds(86_399), Some(date("1970-01-01")));
        assert_eq!(Date::from_unix_seconds(86_400), Some(date("1970-01-02")));
        // 2026-12-07T23:59:59Z and the second after it.
        assert_eq!(
            Date::from_unix_seconds(1_796_687_999),
            Some(date("2026-12-07"))
        );
        assert_eq!(
            Date::from_unix_seconds(1_796_688_000),
            Some(date("2026-12-08"))
        );
        assert_eq!(Date::from_unix_seconds(u64::MAX), None);
    }

    #[test]
    fn an_expiry_is_worth_a_warning_inside_the_window_and_once_passed() {
        let today = date("2026-12-07");
        let left = |expires: &str, within| {
            Expiry::of(date(expires), today, within).map(|expiry| expiry.days_left())
        };
        // Today: 0 days left, and not yet expired.
        assert_eq!(left("2026-12-07", 30), Some(0));
        assert!(!Expiry::of(today, today, 30).unwrap().is_expired());
        assert_eq!(left("2026-12-07", 0), Some(0));
        assert_eq!(left("2026-12-08", 30), Some(1));
        assert_eq!(left("2026-12-08", 0), None);
        // Exactly the window, and the day after it.
        assert_eq!(left("2027-01-06", 30), Some(30));
        assert_eq!(left("2027-01-07", 30), None);
        assert_eq!(left("2027-01-07", 31), Some(31));
        // Past: expired however narrow the window.
        assert_eq!(left("2026-12-06", 30), Some(-1));
        assert_eq!(left("2026-12-06", 0), Some(-1));
        assert_eq!(left("2020-02-29", 0), Some(-2473));
        let expired = Expiry::of(date("2026-12-06"), today, 30).unwrap();
        assert!(expired.is_expired());
        assert_eq!(expired.date(), date("2026-12-06"));
        // A window across a leap day.
        let before = date("2028-02-01");
        assert!(Expiry::of(date("2028-03-01"), before, 29).is_some());
        assert!(Expiry::of(date("2028-03-01"), before, 28).is_none());
        // The widest window takes every date.
        assert_eq!(left("9999-12-31", u32::MAX), Some(2_912_102));
    }

    #[test]
    fn a_registry_lists_its_active_tokens_that_expire() {
        let manifest = format!(
            r#"{{"version": 1, "tokens": [
                {{"id": "past", "tenant": "acme", "expires": "2026-12-01", "token": "{TOKEN_A}"}},
                {{"id": "soon", "expires": "2027-01-06", "token": "{TOKEN_B}"}},
                {{"id": "later", "expires": "2027-01-07", "token": "later-token-0123456789abcdef"}},
                {{"id": "undated", "token": "undated-token-0123456789abcdef"}},
                {{"id": "retired", "state": "retired", "expires": "2026-12-01",
                  "token": "retired-token-0123456789abcdef"}}
            ]}}"#
        );
        let registry = Registry::from_manifest(manifest.as_bytes()).unwrap();
        let today = date("2026-12-07");
        let listed = |registry: &Registry, within| -> Vec<(String, i64, bool)> {
            registry
                .expiring(today, within)
                .into_iter()
                .map(|(entry, expiry)| {
                    (
                        entry.id().to_string(),
                        expiry.days_left(),
                        expiry.is_expired(),
                    )
                })
                .collect()
        };
        let expected = vec![
            ("past".to_string(), -6, true),
            ("soon".to_string(), 30, false),
        ];
        assert_eq!(listed(&registry, 30), expected);
        assert_eq!(listed(&registry, 29), expected[..1]);
        assert_eq!(listed(&registry, 31).len(), 3);
        // No date, and a retired token's date, are nothing to warn about.
        assert_eq!(
            registry.get("undated").unwrap().expiry(today, u32::MAX),
            None
        );
        assert_eq!(
            registry.get("retired").unwrap().expiry(today, u32::MAX),
            None
        );
        assert_eq!(registry.get("retired").unwrap().expiry_due(), None);
        assert!(registry.get("retired").unwrap().expires().is_some());

        // A hashed manifest carries the same dates.
        let hashed = registry.to_hashed_manifest(&Salt::new([7; 32])).unwrap();
        let hashed = Registry::from_manifest(hashed.as_bytes()).unwrap();
        assert!(hashed.is_hashed());
        assert_eq!(listed(&hashed, 30), expected);
        // A token list has no dates.
        let list = Registry::from_token_list(TOKEN_A).unwrap();
        assert!(list.expiring(today, u32::MAX).is_empty());
    }

    // Found in review.

    #[test]
    fn hashing_refuses_more_token_lengths_than_a_hashed_manifest_may_hold() {
        let lines: Vec<String> = (0..9).map(|extra| "t".repeat(20 + extra)).collect();
        let lines = lines.join("\n");
        let registry = Registry::from_token_list(&lines).unwrap();
        let problem = registry
            .to_hashed_manifest(&Salt::new([1; 32]))
            .unwrap_err()
            .to_string();
        assert!(problem.contains("at most 8 different lengths"), "{problem}");
    }

    #[test]
    fn the_same_hash_under_another_tag_is_a_duplicate() {
        let plain = Registry::from_token_list("abcdefghijklmnopqrstuvwxyz\n").unwrap();
        let manifest = plain.to_hashed_manifest(&Salt::new([1; 32])).unwrap();
        let mut value: Value = serde_json::from_str(&manifest).unwrap();
        let mut second = value["tokens"][0].clone();
        second["id"] = "dup".into();
        second["tag"] = ((second["tag"].as_u64().unwrap() + 1) % (1 << 20)).into();
        value["tokens"].as_array_mut().unwrap().push(second);
        let problem = Registry::from_manifest(value.to_string().as_bytes())
            .unwrap_err()
            .to_string();
        assert!(
            problem.contains("holds the same token as tokens[0]"),
            "{problem}"
        );
    }

    #[test]
    fn a_hash_in_upper_case_is_refused() {
        let plain = Registry::from_token_list("abcdefghijklmnopqrstuvwxyz\n").unwrap();
        let manifest = plain.to_hashed_manifest(&Salt::new([1; 32])).unwrap();
        let mut value: Value = serde_json::from_str(&manifest).unwrap();
        let upper = value["tokens"][0]["hash"].as_str().unwrap().to_uppercase();
        assert_ne!(upper, value["tokens"][0]["hash"]);
        value["tokens"][0]["hash"] = upper.into();
        assert!(Registry::from_manifest(value.to_string().as_bytes()).is_err());
    }
}
