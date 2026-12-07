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
//! Errors and warnings name entries by position or id. They never contain token
//! text, and never echo other input, because a manifest is a file full of secrets.

use std::collections::HashMap;
use std::fmt;

use serde_json::{Map, Value};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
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
    token: Token,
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

    /// The token itself.
    pub fn token(&self) -> &Token {
        &self.token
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
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Token { error, .. } => Some(error),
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
}

impl Registry {
    /// Builds a registry from the bytes of a version 1 JSON manifest.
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
        check_fields("manifest", top, &["version", "tokens"])?;

        if top.get("version").and_then(Value::as_u64) != Some(MANIFEST_VERSION) {
            return Err(invalid(
                "version",
                format!("must be {MANIFEST_VERSION}, the only manifest version this build reads"),
            ));
        }
        let tokens = top
            .get("tokens")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("tokens", "must be an array of token entries"))?;

        let mut entries: Vec<Entry> = Vec::with_capacity(tokens.len());
        let mut ids: HashMap<String, usize> = HashMap::new();
        let mut texts: HashMap<Token, usize> = HashMap::new();
        for (index, value) in tokens.iter().enumerate() {
            let at = format!("tokens[{index}]");
            let entry = parse_entry(&at, value)?;
            if let Some(first) = ids.insert(entry.id.clone(), index) {
                return Err(invalid(
                    at,
                    format!("id `{}` is already used by tokens[{first}]", entry.id),
                ));
            }
            if let Some(first) = texts.insert(entry.token.clone(), index) {
                return Err(invalid(
                    at,
                    format!("holds the same token as tokens[{first}]"),
                ));
            }
            entries.push(entry);
        }
        Self::finish(entries, Vec::new())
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
                token,
            });
        }
        Self::finish(entries, warnings)
    }

    fn finish(entries: Vec<Entry>, mut warnings: Vec<Warning>) -> Result<Self, ManifestError> {
        if entries.is_empty() {
            return Err(ManifestError::Empty);
        }
        warnings.extend(
            entries
                .iter()
                .filter(|entry| entry.token.is_short())
                .map(|entry| Warning::ShortToken {
                    id: entry.id.clone(),
                }),
        );
        Ok(Self { entries, warnings })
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

fn parse_entry(at: &str, value: &Value) -> Result<Entry, ManifestError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid(at, "must be a JSON object"))?;
    if object.contains_key("hash") {
        return Err(invalid(
            at,
            "has a `hash` field; hashed entries are not supported by this version",
        ));
    }
    check_fields(at, object, ENTRY_FIELDS)?;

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
    let text = object
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(at, "`token` is required and must be a string"))?;
    let token = Token::new(text).map_err(|error| ManifestError::Token {
        at: at.to_string(),
        error,
    })?;

    Ok(Entry {
        id,
        tenant,
        state,
        created,
        expires,
        token,
    })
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
        assert_eq!(entry.token().as_str(), TOKEN_A);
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

    #[test]
    fn says_hashed_entries_are_not_supported_yet() {
        let (_, problem) = problem(load(r#"{"id": "t1", "hash": "abc"}"#));
        assert!(problem.contains("hashed entries are not supported"));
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
        assert_eq!(registry.entries()[0].token().as_str(), TOKEN_A);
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
}
