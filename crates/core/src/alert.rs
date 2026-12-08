//! Alerts: one event for each request that was denied or could not be fully
//! screened, in the [OCSF](https://schema.ocsf.io) Detection Finding format.
//!
//! This module only builds the event. Writing it somewhere is the host's job,
//! because the core has no file or network code.
//!
//! An event never holds token text. It names the token by its id.
//!
//! An event can also say who and what made the request: see [`AlertContext`]
//! and [`screen_context_value`], which every value taken from a request goes
//! through first.
//!
//! ```
//! use honeyhook_core::alert::{Alert, Finding, Outcome};
//! use honeyhook_core::{Matcher, Registry};
//!
//! let registry = Registry::from_token_list("hh9f2c61d07ab34e5c8a1f6b3d")?;
//! let matcher = Matcher::for_registry(&registry)?;
//! let verdict = matcher.scan(b"KEY=hh9f2c61d07ab34e5c8a1f6b3d");
//!
//! if let Some(finding) = Finding::from_verdict(&verdict) {
//!     let alert = Alert {
//!         time_ms: 1_796_000_000_000,
//!         uid: "hook-server-1",
//!         enforcement_point: "hook-server",
//!         request_reference: Some("req_123"),
//!         finding,
//!         outcome: Outcome::Denied,
//!     };
//!     let event = alert.to_ocsf();
//!     assert!(event.contains(r#""token_id":"canary-1""#));
//!     assert!(!event.contains("hh9f2c61d07ab34e5c8a1f6b3d"));
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

use crate::matcher::Matcher;
use crate::verdict::{Pass, Verdict};

/// The OCSF schema version the events follow.
pub const OCSF_VERSION: &str = "1.3.0";

/// The longest caller-context value an alert carries, in bytes. A longer
/// value is left out, not cut short: a cut value would look like a whole one
/// and join to the wrong record, or to none.
pub const CONTEXT_VALUE_MAX_BYTES: usize = 256;

/// Whether `value` has the form of a caller-context value: not empty, at
/// most [`CONTEXT_VALUE_MAX_BYTES`] bytes, and without a character that
/// [`breaks_a_line_or_hides`].
///
/// This is the whole check for a value the operator gave on a command line
/// or in configuration. A value that came from a request must also be
/// screened for tokens: use [`screen_context_value`] for those.
pub fn context_value_fits(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= CONTEXT_VALUE_MAX_BYTES
        && !value.chars().any(breaks_a_line_or_hides)
}

/// Whether `character` is one a caller-context value may not hold, because
/// it can end a line for whatever reads the alert file, or hide or reorder
/// what a terminal shows:
///
/// - every control character (Unicode category Cc: U+0000 to U+001F and
///   U+007F to U+009F);
/// - the line and paragraph separators U+2028 and U+2029;
/// - the format characters U+061C, U+200B to U+200F, U+202A to U+202E,
///   U+2060 to U+2069 and U+FEFF.
///
/// The list is fixed, and is the one the specification gives: it does not
/// grow with the Unicode version this was built against.
pub fn breaks_a_line_or_hides(character: char) -> bool {
    matches!(
        character,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// A value taken from a request, if it is safe to put in an alert as caller
/// context; otherwise `None`, and the member is left out.
///
/// The value must have the form [`context_value_fits`] asks for, and the
/// matcher, with the passes and limits it screens requests with, must find
/// nothing in it. Any verdict but an allow leaves the value out, so that a
/// value cannot carry a token into the alert.
///
/// Every enforcement point puts each request-supplied context value through
/// this one function, with the matcher the request was screened with. That
/// is half of the rule: the values that pass are then screened together, by
/// [`AlertContext::screened`], which calls this for each member itself.
pub fn screen_context_value<'v>(matcher: &Matcher, value: &'v str) -> Option<&'v str> {
    (context_value_fits(value) && matches!(matcher.scan(value.as_bytes()), Verdict::Allow))
        .then_some(value)
}

/// The most labels an alert carries.
pub const MAX_LABELS: usize = 16;

/// The most labels of one request that are looked at: an enforcement point
/// offers no more than the first this many a request gives it, so that a
/// request cannot make an alert expensive. [`AlertLabels`] does not count
/// offers; whoever makes them keeps to this.
pub const MAX_LABELS_OFFERED: usize = 64;

/// The longest label key, in characters.
pub const LABEL_KEY_MAX_CHARS: usize = 64;

/// Whether `key` has the form of a label key: 1 to
/// [`LABEL_KEY_MAX_CHARS`] characters from `a-z`, `0-9`, `_`, `.` and `-`,
/// the first a letter or a digit.
pub fn label_key_fits(key: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    key.len() <= LABEL_KEY_MAX_CHARS
        && key.bytes().next().is_some_and(plain)
        && key
            .bytes()
            .all(|byte| plain(byte) || b"_.-".contains(&byte))
}

/// Why a label the operator configured was refused. The message names the
/// rule and repeats nothing that was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlertLabelError {
    /// The key does not have the form [`label_key_fits`] asks for.
    Key,
    /// The value does not have the form [`context_value_fits`] asks for.
    Value,
    /// The key has been set already.
    Duplicate,
    /// There are [`MAX_LABELS`] labels already.
    TooMany,
}

impl std::fmt::Display for AlertLabelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key => write!(
                f,
                "a label key is 1 to {LABEL_KEY_MAX_CHARS} characters from a-z, 0-9, `_`, `.` \
                 and `-`, and starts with a letter or a digit"
            ),
            Self::Value => write!(
                f,
                "a label value is 1 to {CONTEXT_VALUE_MAX_BYTES} bytes and holds no control, \
                 line-separator or invisible format character"
            ),
            Self::Duplicate => f.write_str("a label with this key has been set already"),
            Self::TooMany => write!(f, "an alert carries at most {MAX_LABELS} labels"),
        }
    }
}

impl std::error::Error for AlertLabelError {}

/// The labels of an alert: at most [`MAX_LABELS`] pairs of a key and a
/// string value, written as the object `unmapped.labels`.
///
/// Labels come from two places, and the two are treated differently:
///
/// - **Set** by the operator, on a command line or in code ([`set`]). A
///   label that breaks a rule is an error, so the program can refuse to
///   start. These are all written.
/// - **Offered** from a request ([`offer`]). A label that breaks a rule, or
///   in whose key or value the matcher finds anything, is dropped without
///   an error. Offered labels fill the room the set ones leave, in order of
///   key; the rest are dropped. A set label wins over an offered one with
///   the same key. Only the first offer of a key counts: if it is dropped
///   for its value, a later offer of the same key is dropped too, so a
///   request cannot choose which of two values is written.
///
/// A value is never cut short to make it fit.
///
/// ```
/// use honeyhook_core::alert::AlertLabels;
///
/// let mut labels = AlertLabels::new();
/// labels.set("env", "prod")?;
/// assert!(labels.set("Env", "prod").is_err());
/// assert_eq!(labels.len(), 1);
/// # Ok::<(), honeyhook_core::alert::AlertLabelError>(())
/// ```
///
/// [`set`]: AlertLabels::set
/// [`offer`]: AlertLabels::offer
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AlertLabels {
    /// What the operator set. At most `MAX_LABELS`.
    set: BTreeMap<String, String>,
    /// What requests offered and was kept. Shares no key with `set`, and
    /// with it holds at most `MAX_LABELS`.
    offered: BTreeMap<String, String>,
    /// Keys whose first offer was dropped for its value. One entry for each
    /// distinct key offered, so whoever offers labels bounds how many it
    /// offers.
    refused: BTreeSet<String>,
}

impl AlertLabels {
    /// No labels.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a label the operator configured. Nothing is changed when it is
    /// refused.
    ///
    /// Any label offered earlier under the same key is replaced, and if the
    /// labels are then more than [`MAX_LABELS`], the offered one last in
    /// order of key is dropped.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), AlertLabelError> {
        if !label_key_fits(key) {
            return Err(AlertLabelError::Key);
        }
        if !context_value_fits(value) {
            return Err(AlertLabelError::Value);
        }
        if self.set.contains_key(key) {
            return Err(AlertLabelError::Duplicate);
        }
        if self.set.len() >= MAX_LABELS {
            return Err(AlertLabelError::TooMany);
        }
        self.offered.remove(key);
        self.set.insert(key.to_owned(), value.to_owned());
        if self.len() > MAX_LABELS {
            self.offered.pop_last();
        }
        Ok(())
    }

    /// Offers a label taken from a request. It is kept only if its key and
    /// value have the right form, the matcher finds nothing in either (any
    /// verdict but an allow drops it), no label has that key yet, and there
    /// is room for it: see the type's documentation.
    ///
    /// Use the matcher the request was screened with.
    pub fn offer(&mut self, matcher: &Matcher, key: &str, value: &str) {
        let clean = |text: &str| matches!(matcher.scan(text.as_bytes()), Verdict::Allow);
        self.offer_if(key, value, || clean(key) && clean(value));
    }

    /// As [`offer`](Self::offer), without looking for tokens. For a host
    /// that has no matcher at hand and has screened the key and the value
    /// itself, or knows they did not come from a request.
    pub fn offer_unscreened(&mut self, key: &str, value: &str) {
        self.offer_if(key, value, || true);
    }

    /// Keeps the label if it has the right form, is new, has room and
    /// `clean` says so. `clean` is asked last, and only if the answer
    /// matters.
    fn offer_if(&mut self, key: &str, value: &str, clean: impl FnOnce() -> bool) {
        if !label_key_fits(key)
            || self.set.contains_key(key)
            || self.offered.contains_key(key)
            || self.refused.contains(key)
        {
            return;
        }
        if !context_value_fits(value) {
            self.refused.insert(key.to_owned());
            return;
        }
        let full = self.len() >= MAX_LABELS;
        // When full, it gets in only ahead of an offered label later in order.
        let displaces = self
            .offered
            .keys()
            .next_back()
            .is_some_and(|last| key < last.as_str());
        if full && !displaces {
            return;
        }
        if !clean() {
            self.refused.insert(key.to_owned());
            return;
        }
        if full {
            self.offered.pop_last();
        }
        self.offered.insert(key.to_owned(), value.to_owned());
    }

    /// How many labels there are.
    pub fn len(&self) -> usize {
        self.set.len() + self.offered.len()
    }

    /// Whether there are no labels.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The labels, in order of key.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.written(true)
    }

    /// The labels in order of key: all of them, or only the set ones.
    fn written(&self, offered: bool) -> impl Iterator<Item = (&str, &str)> {
        let offered = offered.then_some(&self.offered).into_iter().flatten();
        let mut all: Vec<_> = self.set.iter().chain(offered).collect();
        all.sort();
        all.into_iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
    }
}

/// Says how many labels there are and not what they hold: offered labels
/// came from outside, and `Debug` output goes to logs.
impl std::fmt::Debug for AlertLabels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertLabels")
            .field("set", &self.set.len())
            .field("offered", &self.offered.len())
            .finish()
    }
}

/// Who and what made the request an alert is about. Every member is
/// optional, and an alert without any is the alert as it was before this
/// type existed.
///
/// These are what the request or the host said, not what anyone checked:
/// they describe the caller and do not authenticate it.
///
/// Values that came from a request must go through
/// [`screened`](Self::screened) before the alert is written.
/// [`Alert::to_ocsf_with_context`] itself leaves out a value that
/// [`context_value_fits`] refuses, but it has no matcher and cannot look
/// for tokens.
///
/// ```
/// use honeyhook_core::alert::AlertContext;
///
/// let context = AlertContext::new()
///     .source_application(Some("claude-code"))
///     .agent_id(Some("build-fixer"))
///     .session_id(Some("session-41"));
/// # let _ = context;
/// ```
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlertContext<'a> {
    actor_id: Option<&'a str>,
    source_application: Option<&'a str>,
    session_id: Option<&'a str>,
    model: Option<&'a str>,
    agent_id: Option<&'a str>,
    run_id: Option<&'a str>,
    task_id: Option<&'a str>,
    labels: Option<&'a AlertLabels>,
    /// Whether the labels offered from a request are left out.
    without_offered_labels: bool,
}

impl<'a> AlertContext<'a> {
    /// A context with nothing in it.
    pub fn new() -> Self {
        Self::default()
    }

    /// The account that made the request, as an opaque id
    /// (`unmapped.actor_id`).
    pub fn actor_id(mut self, value: Option<&'a str>) -> Self {
        self.actor_id = value;
        self
    }

    /// The product or application the request came through, as it names
    /// itself: `claude-code`, say (`unmapped.source_application`).
    pub fn source_application(mut self, value: Option<&'a str>) -> Self {
        self.source_application = value;
        self
    }

    /// The conversation or session the request belongs to, as an opaque id
    /// taken from the request (`unmapped.session_id`). Not the MCP proxy's
    /// own session name, which is `unmapped.session`.
    pub fn session_id(mut self, value: Option<&'a str>) -> Self {
        self.session_id = value;
        self
    }

    /// The model the request was going to (`unmapped.model`).
    pub fn model(mut self, value: Option<&'a str>) -> Self {
        self.model = value;
        self
    }

    /// Which agent made the request, as the host names it: `build-fixer`,
    /// say (`unmapped.agent_id`).
    pub fn agent_id(mut self, value: Option<&'a str>) -> Self {
        self.agent_id = value;
        self
    }

    /// One run of that agent, as an id the host gives it
    /// (`unmapped.run_id`).
    pub fn run_id(mut self, value: Option<&'a str>) -> Self {
        self.run_id = value;
        self
    }

    /// The task the run is for, as an id the host gives it
    /// (`unmapped.task_id`).
    pub fn task_id(mut self, value: Option<&'a str>) -> Self {
        self.task_id = value;
        self
    }

    /// Labels: further pairs of a key and a value, as the host or the
    /// request supplies them (`unmapped.labels`). Left out when there are
    /// none.
    pub fn labels(mut self, labels: &'a AlertLabels) -> Self {
        self.labels = Some(labels);
        self
    }

    /// Screens what came from a request: every member set so far, and the
    /// labels offered from a request, with the matcher the request was
    /// screened with.
    ///
    /// 1. Each member goes through [`screen_context_value`] and is left out
    ///    unless it passes. (Offered labels were screened one at a time when
    ///    they were offered.)
    /// 2. What is left is then screened as one text: the members in the
    ///    order `actor_id`, `source_application`, `session_id`, `model`,
    ///    `agent_id`, `run_id`, `task_id`, then each offered label in order
    ///    of key, its key and then its value, all joined with nothing
    ///    between them. Unless the verdict is an allow, every member and
    ///    every offered label is left out of the alert: a token cut in
    ///    pieces across several values must not reach the alert in pieces.
    ///
    /// Labels the operator set are not screened and are always written.
    ///
    /// Call this last of all that came from a request: after
    /// [`labels`](Self::labels) and after every member taken from the
    /// request has been set. Nothing enforces the order, and a member or the
    /// labels set after the call are not screened by it. That is also how a
    /// member the operator configured is kept apart: set it after this
    /// call, which then does not touch it. With more than one matcher to
    /// satisfy, call this once for each.
    ///
    /// What step 2 does and does not catch: pieces of a token in values that
    /// are next to each other in the joined text. Pieces with another value
    /// between them are both written; they are then in separate members, so
    /// the token's text is not in one piece anywhere on the line.
    #[must_use]
    pub fn screened(mut self, matcher: &Matcher) -> Self {
        for member in [
            &mut self.actor_id,
            &mut self.source_application,
            &mut self.session_id,
            &mut self.model,
            &mut self.agent_id,
            &mut self.run_id,
            &mut self.task_id,
        ] {
            *member = member.and_then(|value| screen_context_value(matcher, value));
        }
        let mut joined = String::new();
        for (_, value) in self.members() {
            joined.push_str(value);
        }
        if !self.without_offered_labels {
            for (key, value) in self.labels.into_iter().flat_map(|labels| &labels.offered) {
                joined.push_str(key);
                joined.push_str(value);
            }
        }
        if !joined.is_empty() && !matches!(matcher.scan(joined.as_bytes()), Verdict::Allow) {
            self = Self {
                labels: self.labels,
                without_offered_labels: true,
                ..Self::default()
            };
        }
        self
    }

    /// The labels that are written, in order of key.
    fn written_labels(&self) -> impl Iterator<Item = (&'a str, &'a str)> {
        let offered = !self.without_offered_labels;
        self.labels
            .into_iter()
            .flat_map(move |labels| labels.written(offered))
    }

    /// The members that are set, with the names they have under `unmapped`.
    fn members(&self) -> impl Iterator<Item = (&'static str, &'a str)> {
        [
            ("actor_id", self.actor_id),
            ("source_application", self.source_application),
            ("session_id", self.session_id),
            ("model", self.model),
            ("agent_id", self.agent_id),
            ("run_id", self.run_id),
            ("task_id", self.task_id),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
    }
}

/// Says which members are set and not what they hold: the values came from
/// outside, and `Debug` output goes to logs.
impl std::fmt::Debug for AlertContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut shown = f.debug_struct("AlertContext");
        for (name, value) in [
            ("actor_id", self.actor_id),
            ("source_application", self.source_application),
            ("session_id", self.session_id),
            ("model", self.model),
            ("agent_id", self.agent_id),
            ("run_id", self.run_id),
            ("task_id", self.task_id),
        ] {
            shown.field(name, &value.is_some());
        }
        shown
            .field("labels", &self.written_labels().count())
            .finish()
    }
}

/// What a scan found that is worth an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Finding<'a> {
    /// A token was found.
    Token {
        /// Id of the token. Not the token itself.
        token_id: &'a str,
        /// Tenant the token belongs to.
        tenant: &'a str,
        /// The pass that found it.
        pass: Pass,
    },
    /// The decoding passes hit a limit, so the request was not fully screened.
    NotFullyScreened,
}

impl<'a> Finding<'a> {
    /// The finding in a verdict, or `None` for an allow.
    pub fn from_verdict(verdict: &Verdict<'a>) -> Option<Self> {
        match verdict {
            Verdict::Allow => None,
            Verdict::Deny(hit) => Some(Self::Token {
                token_id: hit.token_id(),
                tenant: hit.tenant(),
                pass: hit.pass(),
            }),
            // An exceeded budget, or an outcome this build does not know:
            // either way the request was not fully screened.
            _ => Some(Self::NotFullyScreened),
        }
    }
}

/// What the enforcement point did with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The request was stopped.
    Denied,
    /// The request went ahead although something was found, because the
    /// enforcement point is set to fail open.
    Allowed,
    /// The request went ahead because the enforcement point is in dry-run
    /// mode. It would otherwise have been stopped.
    DryRun,
}

/// One alert, ready to be written as an OCSF event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert<'a> {
    /// When the request was screened, in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// An id for this event, unique at its enforcement point.
    pub uid: &'a str,
    /// Which component raised the alert, such as `hook-server`.
    pub enforcement_point: &'a str,
    /// The request's own id, if it has one, so the alert can be matched to
    /// the caller's records.
    pub request_reference: Option<&'a str>,
    /// What was found.
    pub finding: Finding<'a>,
    /// What was done about it.
    pub outcome: Outcome,
}

impl Alert<'_> {
    /// The alert as one line of JSON: an OCSF Detection Finding (class 2004)
    /// with the security control profile.
    ///
    /// honeyhook's own fields (token id, tenant, pass, enforcement point,
    /// dry-run) are under `unmapped`, where OCSF puts what it has no
    /// attribute for.
    pub fn to_ocsf(&self) -> String {
        self.to_ocsf_with_verdict_reference(None)
    }

    /// Adds an opaque verdict reference under `unmapped.verdict_reference_id`
    /// for joining this event with the caller's enforcement record.
    pub fn to_ocsf_with_verdict_reference(&self, reference: Option<&str>) -> String {
        self.to_ocsf_with_context(reference, &AlertContext::default())
    }

    /// As [`to_ocsf_with_verdict_reference`](Self::to_ocsf_with_verdict_reference),
    /// and also says who and what made the request: each member of `context`
    /// that is set goes under `unmapped` (`actor_id`, `source_application`,
    /// `session_id`, `model`, `agent_id`, `run_id`, `task_id`), and its
    /// labels as the object `labels`. With an empty context the event is the same, byte for byte.
    ///
    /// A value that [`context_value_fits`] refuses is left out. Values taken
    /// from a request must already have been through
    /// [`AlertContext::screened`]: this method has no matcher.
    pub fn to_ocsf_with_context(
        &self,
        verdict_reference: Option<&str>,
        context: &AlertContext<'_>,
    ) -> String {
        let (title, desc, severity_id, severity) = match self.finding {
            Finding::Token { .. } => (
                "Honeytoken found in an agent request",
                "Screened content held a planted decoy secret.",
                4,
                "High",
            ),
            Finding::NotFullyScreened => (
                "Agent request not fully screened for honeytokens",
                "Screening could not finish within the configured limits.",
                3,
                "Medium",
            ),
        };
        let (action_id, action, disposition_id, disposition) = match self.outcome {
            Outcome::Denied => (2, "Denied", 2, "Blocked"),
            Outcome::Allowed => (1, "Allowed", 1, "Allowed"),
            Outcome::DryRun => (1, "Allowed", 17, "Logged"),
        };
        let mut unmapped = json!({
            "enforcement_point": self.enforcement_point,
            "dry_run": self.outcome == Outcome::DryRun,
        });
        if let Some(reference) = verdict_reference {
            unmapped["verdict_reference_id"] = json!(reference);
        }
        for (name, value) in context.members() {
            if context_value_fits(value) {
                unmapped[name] = json!(value);
            }
        }
        let labels: serde_json::Map<_, _> = context
            .written_labels()
            .map(|(key, value)| (key.to_owned(), json!(value)))
            .collect();
        if !labels.is_empty() {
            unmapped["labels"] = serde_json::Value::Object(labels);
        }
        let mut analytic_uid = "decode-budget";
        if let Finding::Token {
            token_id,
            tenant,
            pass,
        } = self.finding
        {
            unmapped["token_id"] = json!(token_id);
            unmapped["tenant"] = json!(tenant);
            unmapped["pass"] = json!(pass.name());
            analytic_uid = pass.name();
        }
        let mut metadata = json!({
            "version": OCSF_VERSION,
            "uid": self.uid,
            "profiles": ["security_control"],
            "product": {
                "name": "honeyhook",
                "vendor_name": "honeyhook",
                "version": env!("CARGO_PKG_VERSION"),
            },
        });
        if let Some(reference) = self.request_reference {
            metadata["correlation_uid"] = json!(reference);
        }
        json!({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "activity_name": "Create",
            "type_uid": 200_401,
            "type_name": "Detection Finding: Create",
            "time": self.time_ms,
            "severity_id": severity_id,
            "severity": severity,
            "status_id": 1,
            "status": "New",
            "action_id": action_id,
            "action": action,
            "disposition_id": disposition_id,
            "disposition": disposition,
            "message": title,
            "metadata": metadata,
            "finding_info": {
                "uid": self.uid,
                "title": title,
                "desc": desc,
                "types": ["Honeytoken"],
                "created_time": self.time_ms,
                "analytic": {
                    "name": "honeyhook matcher",
                    "uid": analytic_uid,
                    "type_id": 1,
                    "type": "Rule",
                },
            },
            "unmapped": unmapped,
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::matcher::{Limits, Matcher, Passes};
    use crate::registry::Registry;

    const TOKEN: &str = "hh9f2c61d07ab34e5c8a1f6b3d";

    fn alert(finding: Finding<'_>, outcome: Outcome) -> Value {
        let alert = Alert {
            time_ms: 1_796_000_000_123,
            uid: "event-7",
            enforcement_point: "hook-server",
            request_reference: Some("req_abc"),
            finding,
            outcome,
        };
        let line = alert.to_ocsf();
        assert!(!line.contains('\n'), "one event is one line");
        serde_json::from_str(&line).unwrap()
    }

    fn token_finding() -> Finding<'static> {
        Finding::Token {
            token_id: "decoy-001",
            tenant: "default",
            pass: Pass::Base64,
        }
    }

    #[test]
    fn a_deny_is_a_blocked_high_severity_detection_finding() {
        let event = alert(token_finding(), Outcome::Denied);
        assert_eq!(event["class_uid"], 2004);
        assert_eq!(event["category_uid"], 2);
        // type_uid is class_uid * 100 + activity_id.
        assert_eq!(event["type_uid"], 2004 * 100 + 1);
        assert_eq!(event["time"], 1_796_000_000_123u64);
        assert_eq!(event["severity_id"], 4);
        assert_eq!(
            (&event["action_id"], &event["action"]),
            (&json!(2), &json!("Denied"))
        );
        assert_eq!(event["disposition"], "Blocked");
        assert_eq!(event["metadata"]["version"], OCSF_VERSION);
        assert_eq!(event["metadata"]["correlation_uid"], "req_abc");
        assert_eq!(event["finding_info"]["uid"], "event-7");
        assert_eq!(event["finding_info"]["analytic"]["uid"], "base64");
        assert_eq!(
            event["unmapped"],
            json!({
                "enforcement_point": "hook-server",
                "dry_run": false,
                "token_id": "decoy-001",
                "tenant": "default",
                "pass": "base64",
            })
        );
    }

    #[test]
    fn dry_run_is_allowed_and_logged() {
        let event = alert(token_finding(), Outcome::DryRun);
        assert_eq!(event["action"], "Allowed");
        assert_eq!(
            (&event["disposition_id"], &event["disposition"]),
            (&json!(17), &json!("Logged"))
        );
        assert_eq!(event["unmapped"]["dry_run"], true);
    }

    #[test]
    fn an_unscreened_request_is_medium_severity_and_names_no_token() {
        for (outcome, disposition) in [(Outcome::Denied, "Blocked"), (Outcome::Allowed, "Allowed")]
        {
            let event = alert(Finding::NotFullyScreened, outcome);
            assert_eq!(event["severity"], "Medium");
            assert_eq!(event["disposition"], disposition);
            assert_eq!(event["finding_info"]["analytic"]["uid"], "decode-budget");
            assert!(event["unmapped"].get("token_id").is_none());
        }
    }

    #[test]
    fn a_missing_request_reference_is_left_out() {
        let alert = Alert {
            time_ms: 1,
            uid: "e",
            enforcement_point: "gateway",
            request_reference: None,
            finding: Finding::NotFullyScreened,
            outcome: Outcome::Denied,
        };
        let event: Value = serde_json::from_str(&alert.to_ocsf()).unwrap();
        assert!(event["metadata"].get("correlation_uid").is_none());
    }

    #[test]
    fn text_from_the_request_is_escaped() {
        let alert = Alert {
            time_ms: 1,
            uid: "e",
            enforcement_point: "hook-server",
            request_reference: Some("req\"},\n{\"injected\":true"),
            finding: Finding::NotFullyScreened,
            outcome: Outcome::Denied,
        };
        let line = alert.to_ocsf();
        assert!(!line.contains('\n'));
        let event: Value = serde_json::from_str(&line).unwrap();
        assert!(event.get("injected").is_none());
        assert_eq!(
            event["metadata"]["correlation_uid"],
            "req\"},\n{\"injected\":true"
        );
    }

    fn bare() -> Alert<'static> {
        Alert {
            time_ms: 1_796_000_000_123,
            uid: "event-7",
            enforcement_point: "hook-server",
            request_reference: Some("req_abc"),
            finding: token_finding(),
            outcome: Outcome::Denied,
        }
    }

    #[test]
    fn an_empty_context_changes_nothing() {
        let alert = bare();
        let empty = AlertContext::new();
        assert_eq!(alert.to_ocsf_with_context(None, &empty), alert.to_ocsf());
        assert_eq!(
            alert.to_ocsf_with_context(Some("hh-ref"), &empty),
            alert.to_ocsf_with_verdict_reference(Some("hh-ref"))
        );
        // The line as 0.3.0 wrote it, but for the product version.
        let expected = concat!(
            r#"{"action":"Denied","action_id":2,"activity_id":1,"activity_name":"Create","#,
            r#""category_name":"Findings","category_uid":2,"class_name":"Detection Finding","#,
            r#""class_uid":2004,"disposition":"Blocked","disposition_id":2,"finding_info":{"#,
            r#""analytic":{"name":"honeyhook matcher","type":"Rule","type_id":1,"uid":"base64"},"#,
            r#""created_time":1796000000123,"desc":"Screened content held a planted decoy secret.","#,
            r#""title":"Honeytoken found in an agent request","types":["Honeytoken"],"#,
            r#""uid":"event-7"},"message":"Honeytoken found in an agent request","metadata":{"#,
            r#""correlation_uid":"req_abc","product":{"name":"honeyhook","vendor_name":"honeyhook","#,
            r#""version":"VERSION"},"profiles":["security_control"],"uid":"event-7","#,
            r#""version":"1.3.0"},"severity":"High","severity_id":4,"status":"New","status_id":1,"#,
            r#""time":1796000000123,"type_name":"Detection Finding: Create","type_uid":200401,"#,
            r#""unmapped":{"dry_run":false,"enforcement_point":"hook-server","pass":"base64","#,
            r#""tenant":"default","token_id":"decoy-001"}}"#
        )
        .replace("VERSION", env!("CARGO_PKG_VERSION"));
        assert_eq!(alert.to_ocsf(), expected);
    }

    #[test]
    fn context_members_go_under_unmapped() {
        let context = AlertContext::new()
            .actor_id(Some("user_made_up_01"))
            .source_application(Some("claude-code"))
            .session_id(Some("session-41"))
            .model(Some("example-model"))
            .agent_id(Some("build-fixer"))
            .run_id(Some("run-0007"))
            .task_id(Some("nightly-triage"));
        let line = bare().to_ocsf_with_context(Some("hh-ref"), &context);
        assert!(!line.contains('\n'));
        let event: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            event["unmapped"],
            json!({
                "enforcement_point": "hook-server",
                "dry_run": false,
                "verdict_reference_id": "hh-ref",
                "token_id": "decoy-001",
                "tenant": "default",
                "pass": "base64",
                "actor_id": "user_made_up_01",
                "source_application": "claude-code",
                "session_id": "session-41",
                "model": "example-model",
                "agent_id": "build-fixer",
                "run_id": "run-0007",
                "task_id": "nightly-triage",
            })
        );
        // Nothing else in the event changes.
        let mut without: Value =
            serde_json::from_str(&bare().to_ocsf_with_verdict_reference(Some("hh-ref"))).unwrap();
        let mut with = event;
        with["unmapped"] = Value::Null;
        without["unmapped"] = Value::Null;
        assert_eq!(with, without);

        // One member set: only that one is written.
        let only = AlertContext::new()
            .agent_id(Some("build-fixer"))
            .agent_id(None)
            .task_id(Some("t"));
        let event: Value = serde_json::from_str(&bare().to_ocsf_with_context(None, &only)).unwrap();
        assert_eq!(event["unmapped"]["task_id"], "t");
        for absent in [
            "actor_id",
            "source_application",
            "session_id",
            "model",
            "agent_id",
            "run_id",
        ] {
            assert!(event["unmapped"].get(absent).is_none(), "{absent}");
        }
    }

    #[test]
    fn a_context_value_that_does_not_fit_is_left_out_not_cut() {
        let long = "a".repeat(CONTEXT_VALUE_MAX_BYTES + 1);
        let longest = "a".repeat(CONTEXT_VALUE_MAX_BYTES);
        // 86 characters of three bytes each: 258 bytes.
        let wide = "\u{20ac}".repeat(86);
        for (value, fits) in [
            ("claude-code", true),
            ("caf\u{e9} / team 7", true),
            (longest.as_str(), true),
            (long.as_str(), false),
            (wide.as_str(), false),
            ("", false),
            ("two\nlines", false),
            ("tab\there", false),
            ("nul\0", false),
            ("del\u{7f}", false),
            ("c1\u{85}", false),
            ("c1\u{80}", false),
            ("c1\u{9f}", false),
            ("cr\r", false),
            ("esc\u{1b}[0m", false),
            ("line\u{2028}separator", false),
            ("paragraph\u{2029}separator", false),
            ("override\u{202e}txt", false),
            ("embed\u{202a}", false),
            ("isolate\u{2066}", false),
            ("pop\u{2069}", false),
            ("zero\u{200b}width", false),
            ("mark\u{200f}", false),
            ("joiner\u{2060}", false),
            ("invisible\u{2064}", false),
            ("bom\u{feff}", false),
            ("arabic\u{61c}mark", false),
            ("no-break\u{a0}space", true),
            ("soft\u{ad}hyphen", true),
            ("before\u{200a}the-range", true),
            ("after\u{2010}the-range", true),
            ("after\u{206a}the-range", true),
        ] {
            assert_eq!(context_value_fits(value), fits, "{} bytes", value.len());
            let context = AlertContext::new().session_id(Some(value));
            let event: Value =
                serde_json::from_str(&bare().to_ocsf_with_context(None, &context)).unwrap();
            assert_eq!(
                event["unmapped"].get("session_id").is_some(),
                fits,
                "{} bytes",
                value.len()
            );
            if fits {
                assert_eq!(event["unmapped"]["session_id"], value);
            }
        }
    }

    #[test]
    fn a_context_value_that_holds_a_token_is_screened_out() {
        let registry = Registry::from_token_list(TOKEN).unwrap();
        let exact = Matcher::for_registry(&registry).unwrap();
        let decoding = exact.clone().with_passes(Passes::ALL);
        // "x" and the token, in base64.
        let encoded = "eGhoOWYyYzYxZDA3YWIzNGU1YzhhMWY2YjNk";
        let holds = format!("session-{TOKEN}");

        assert_eq!(
            screen_context_value(&exact, "session-41"),
            Some("session-41")
        );
        // `is_none`, not `assert_eq`: a failure must not print the value.
        assert!(screen_context_value(&exact, &holds).is_none());
        assert!(screen_context_value(&exact, TOKEN).is_none());
        // The same passes as the request: what the exact search cannot see in
        // a request it does not see here, and what decoding sees it does.
        assert!(screen_context_value(&exact, encoded).is_some());
        assert!(screen_context_value(&decoding, encoded).is_none());
        // The form is checked too.
        assert_eq!(screen_context_value(&exact, ""), None);
        assert_eq!(screen_context_value(&exact, "a\nb"), None);
        let long = "a".repeat(CONTEXT_VALUE_MAX_BYTES + 1);
        assert_eq!(screen_context_value(&exact, &long), None);

        // Not fully screened is not an allow: the value is left out.
        let tight = decoding.with_limits(Limits {
            max_depth: 2,
            max_decoded_bytes: 4,
            max_time: None,
        });
        let unfinished = "QUJD".repeat(40);
        assert!(!matches!(tight.scan(unfinished.as_bytes()), Verdict::Allow));
        assert_eq!(screen_context_value(&tight, &unfinished), None);
    }

    /// The token in two halves, neither of which is the token.
    fn halves() -> (&'static str, &'static str) {
        TOKEN.split_at(TOKEN.len() / 2)
    }

    /// The `unmapped` object of an alert with `context`.
    fn unmapped_of(context: &AlertContext<'_>) -> Value {
        let line = bare().to_ocsf_with_context(None, context);
        assert!(!line.contains(TOKEN), "the token is in the alert");
        let event: Value = serde_json::from_str(&line).unwrap();
        event["unmapped"].clone()
    }

    /// Whether `unmapped` has none of the caller-context members.
    fn has_no_member(unmapped: &Value) -> bool {
        [
            "actor_id",
            "source_application",
            "session_id",
            "model",
            "agent_id",
            "run_id",
            "task_id",
        ]
        .iter()
        .all(|name| unmapped.get(name).is_none())
    }

    #[test]
    fn a_token_split_across_values_takes_all_request_context_out() {
        let registry = Registry::from_token_list(TOKEN).unwrap();
        let exact = Matcher::for_registry(&registry).unwrap();
        let (first, second) = halves();
        assert!(screen_context_value(&exact, first).is_some());
        assert!(screen_context_value(&exact, second).is_some());

        // Across two members that are written one after the other.
        let context = AlertContext::new()
            .actor_id(Some("user_made_up_01"))
            .session_id(Some(first))
            .model(Some(second))
            .screened(&exact);
        let unmapped = unmapped_of(&context);
        assert!(has_no_member(&unmapped), "split across two members");

        // Members with another between them do not join.
        let context = AlertContext::new()
            .session_id(Some(first))
            .model(Some("made-up-model"))
            .agent_id(Some(second))
            .screened(&exact);
        let unmapped = unmapped_of(&context);
        assert!(
            unmapped.get("session_id").is_some() && unmapped.get("agent_id").is_some(),
            "not split: a value lies between the halves"
        );

        // Across two labels, across a key and its value, and across a member
        // and a label. Labels the operator set stay.
        let (key, rest) = second.split_at(4);
        assert!(label_key_fits(first) && label_key_fits(key), "the fixture");
        for (member, offers) in [
            (None, vec![("a", first), ("b", second)]),
            (None, vec![(first, second)]),
            (Some(first), vec![(key, rest)]),
        ] {
            let mut labels = AlertLabels::new();
            labels.set("env", "prod").unwrap();
            for (key, value) in &offers {
                // "a" then the second half, or "b" then it, is no token.
                labels.offer(&exact, key, value);
            }
            assert!(labels.len() == offers.len() + 1, "each passes alone");
            let context = AlertContext::new()
                .task_id(member)
                .labels(&labels)
                .screened(&exact);
            let joined_is_token = member.is_some() || offers.len() == 1;
            let unmapped = unmapped_of(&context);
            if joined_is_token {
                assert!(has_no_member(&unmapped), "the members go");
                assert!(
                    unmapped["labels"] == json!({"env": "prod"}),
                    "only the set label stays"
                );
            } else {
                // "a", half, "b", half: the key "b" lies between the halves.
                assert!(
                    unmapped["labels"].as_object().unwrap().len() == 3,
                    "not split: a key lies between the halves"
                );
            }
        }

        // Two labels whose values join: the first key sorts before the
        // second, whose key is the second half's start.
        let mut labels = AlertLabels::new();
        labels.offer(&exact, "0", first);
        labels.offer(&exact, key, rest);
        assert!(labels.len() == 2, "each passes alone");
        let context = AlertContext::new().labels(&labels).screened(&exact);
        assert!(
            unmapped_of(&context).get("labels").is_none(),
            "split across two labels"
        );

        // What is set after the call is the operator's and is not touched.
        let context = AlertContext::new()
            .session_id(Some(first))
            .model(Some(second))
            .screened(&exact)
            .agent_id(Some("build-fixer"));
        let unmapped = unmapped_of(&context);
        assert!(unmapped.get("session_id").is_none() && unmapped.get("model").is_none());
        assert_eq!(unmapped["agent_id"], "build-fixer");

        // Nothing split: nothing changes.
        let mut labels = AlertLabels::new();
        labels.offer(&exact, "ticket", "made-up-41");
        let context = AlertContext::new()
            .actor_id(Some("user_made_up_01"))
            .session_id(Some("session-41"))
            .labels(&labels);
        assert!(context.screened(&exact) == context);
    }

    #[test]
    fn a_hashed_manifest_screens_context_too() {
        let registry = Registry::from_token_list(TOKEN).unwrap();
        let manifest = registry
            .to_hashed_manifest(&crate::hashed::Salt::new([1; 32]))
            .unwrap();
        let hashed = Registry::from_manifest(manifest.as_bytes()).unwrap();
        assert!(hashed.is_hashed());
        let matcher = Matcher::for_registry(&hashed).unwrap();
        assert!(screen_context_value(&matcher, "session-41").is_some());
        assert!(screen_context_value(&matcher, &format!("s-{TOKEN}")).is_none());
        let mut labels = AlertLabels::new();
        labels.offer(&matcher, "note", TOKEN);
        labels.offer(&matcher, TOKEN, "v");
        assert!(labels.is_empty(), "a token in a label");
        let (first, second) = halves();
        let context = AlertContext::new()
            .session_id(Some(first))
            .model(Some(second))
            .screened(&matcher);
        assert!(has_no_member(&unmapped_of(&context)), "a split token");
    }

    fn labels_of(context: &AlertContext<'_>) -> Value {
        let event: Value =
            serde_json::from_str(&bare().to_ocsf_with_context(None, context)).unwrap();
        event["unmapped"]["labels"].clone()
    }

    #[test]
    fn label_keys_are_short_plain_and_lower_case() {
        let longest = "k".repeat(LABEL_KEY_MAX_CHARS);
        let long = "k".repeat(LABEL_KEY_MAX_CHARS + 1);
        for (key, fits) in [
            ("env", true),
            ("0", true),
            ("cost-centre.team_7", true),
            (longest.as_str(), true),
            (long.as_str(), false),
            ("", false),
            ("Env", false),
            ("-env", false),
            (".env", false),
            ("_env", false),
            ("my env", false),
            ("env=prod", false),
            ("caf\u{e9}", false),
            ("a\nb", false),
        ] {
            assert_eq!(label_key_fits(key), fits, "{key:?}");
        }
    }

    #[test]
    fn set_labels_are_refused_when_they_break_a_rule() {
        let mut labels = AlertLabels::new();
        assert_eq!(labels.set("env", "prod"), Ok(()));
        assert_eq!(labels.set("Env", "prod"), Err(AlertLabelError::Key));
        assert_eq!(labels.set("region", ""), Err(AlertLabelError::Value));
        assert_eq!(labels.set("region", "a\nb"), Err(AlertLabelError::Value));
        let long = "v".repeat(CONTEXT_VALUE_MAX_BYTES + 1);
        assert_eq!(labels.set("region", &long), Err(AlertLabelError::Value));
        assert_eq!(labels.set("env", "test"), Err(AlertLabelError::Duplicate));
        for n in 1..MAX_LABELS {
            assert_eq!(labels.set(&format!("k{n:02}"), "v"), Ok(()));
        }
        assert_eq!(labels.len(), MAX_LABELS);
        assert_eq!(labels.set("one-more", "v"), Err(AlertLabelError::TooMany));
        // A refusal changes nothing, and no message repeats what was given.
        assert_eq!(labels.len(), MAX_LABELS);
        assert_eq!(
            labels.iter().find(|(key, _)| *key == "env"),
            Some(("env", "prod"))
        );
        let message = AlertLabelError::Value.to_string();
        assert!(message.contains("256") && !message.contains(&long));
    }

    #[test]
    fn labels_are_an_object_of_strings_in_order_of_key() {
        assert_eq!(labels_of(&AlertContext::new()), Value::Null);
        let none = AlertLabels::new();
        assert_eq!(labels_of(&AlertContext::new().labels(&none)), Value::Null);
        assert_eq!(
            bare().to_ocsf_with_context(None, &AlertContext::new().labels(&none)),
            bare().to_ocsf()
        );

        let mut labels = AlertLabels::new();
        labels.set("team", "payments").unwrap();
        labels.set("env", "prod").unwrap();
        labels.offer_unscreened("zone", "eu \"west\"");
        labels.offer_unscreened("build", "41");
        let context = AlertContext::new().labels(&labels);
        assert_eq!(
            labels_of(&context),
            json!({"build": "41", "env": "prod", "team": "payments", "zone": "eu \"west\""})
        );
        let line = bare().to_ocsf_with_context(None, &context);
        assert!(line.contains(
            r#""labels":{"build":"41","env":"prod","team":"payments","zone":"eu \"west\""}"#
        ));
        assert_eq!(
            labels.iter().map(|(key, _)| key).collect::<Vec<_>>(),
            ["build", "env", "team", "zone"]
        );
    }

    #[test]
    fn offered_labels_are_dropped_when_they_break_a_rule() {
        let registry = Registry::from_token_list(TOKEN).unwrap();
        let exact = Matcher::for_registry(&registry).unwrap();
        let mut labels = AlertLabels::new();
        labels.set("env", "prod").unwrap();
        let long = "v".repeat(CONTEXT_VALUE_MAX_BYTES + 1);
        labels.offer(&exact, "ticket", "made-up-41");
        // A bad key, bad values, a set key, a repeated key.
        labels.offer(&exact, "Ticket", "v");
        labels.offer(&exact, "empty", "");
        labels.offer(&exact, "long", &long);
        labels.offer(&exact, "lines", "a\nb");
        labels.offer(&exact, "env", "test");
        labels.offer(&exact, "ticket", "another");
        // A token in the value, and in the key.
        labels.offer(&exact, "note", &format!("see {TOKEN}"));
        labels.offer(&exact, TOKEN, "v");
        assert!(
            label_key_fits(TOKEN),
            "the key is dropped for the token, not its form"
        );
        // Counted and compared without `assert_eq`: a failure must not print
        // what a label holds.
        assert!(labels.len() == 2, "only the set label and the clean offer");
        assert!(
            labels
                .iter()
                .eq([("env", "prod"), ("ticket", "made-up-41")]),
            "the two clean labels, unchanged"
        );
        // Only the first offer of a key counts, kept or not.
        labels.offer(&exact, "note", "clean");
        labels.offer(&exact, "lines", "clean");
        assert!(labels.len() == 2, "a later offer of a dropped key");
        let line = bare().to_ocsf_with_context(None, &AlertContext::new().labels(&labels));
        assert!(!line.contains(TOKEN));

        // Unscreened offers keep the rules of form.
        let mut labels = AlertLabels::new();
        labels.offer_unscreened("Ticket", "v");
        labels.offer_unscreened("long", &long);
        assert!(labels.is_empty());
    }

    #[test]
    fn offered_labels_fill_the_room_left_in_order_of_key() {
        let registry = Registry::from_token_list(TOKEN).unwrap();
        let exact = Matcher::for_registry(&registry).unwrap();
        let mut labels = AlertLabels::new();
        labels.set("zz-set-1", "v").unwrap();
        labels.set("zz-set-2", "v").unwrap();
        // Twenty offers, last in order first; one of them holds a token and
        // takes up no room.
        for n in (0..20).rev() {
            let value = if n == 3 {
                TOKEN.to_owned()
            } else {
                format!("v{n}")
            };
            labels.offer(&exact, &format!("k{n:02}"), &value);
        }
        assert_eq!(labels.len(), MAX_LABELS);
        let keys: Vec<_> = labels.iter().map(|(key, _)| key.to_owned()).collect();
        let mut expected: Vec<_> = (0..15)
            .filter(|n| *n != 3)
            .map(|n| format!("k{n:02}"))
            .collect();
        expected.extend(["zz-set-1".to_owned(), "zz-set-2".to_owned()]);
        assert_eq!(keys, expected);

        // A label set later takes the place of the last offered one, and of
        // an offered one with its key.
        labels.set("k00", "set").unwrap();
        labels.set("aa", "set").unwrap();
        assert_eq!(labels.len(), MAX_LABELS);
        let shown: Vec<_> = labels.iter().collect();
        assert_eq!(shown[0], ("aa", "set"));
        assert_eq!(shown[1], ("k00", "set"));
        assert!(!shown.iter().any(|(key, _)| *key == "k14"));

        // Sixteen set labels leave no room.
        let mut labels = AlertLabels::new();
        for n in 0..MAX_LABELS {
            labels.set(&format!("s{n:02}"), "v").unwrap();
        }
        labels.offer(&exact, "a", "v");
        assert_eq!(labels.len(), MAX_LABELS);
        assert!(!labels.iter().any(|(key, _)| key == "a"));
    }

    #[test]
    fn debug_output_of_a_context_holds_no_value() {
        let context = AlertContext::new()
            .actor_id(Some("user_made_up_01"))
            .session_id(Some("session-41"));
        let shown = format!("{context:?}");
        assert!(!shown.contains("user_made_up_01") && !shown.contains("session-41"));
        assert!(shown.contains("actor_id: true") && shown.contains("agent_id: false"));

        let mut labels = AlertLabels::new();
        labels.set("env", "made-up-value").unwrap();
        labels.offer_unscreened("ticket", "made-up-41");
        let shown = format!("{labels:?} {:?}", AlertContext::new().labels(&labels));
        assert!(!shown.contains("made-up") && !shown.contains("ticket"));
        assert!(shown.contains("labels: 2"));
    }

    #[test]
    fn findings_come_from_verdicts_and_never_hold_the_token() {
        let registry = Registry::from_token_list(TOKEN).unwrap();
        let matcher = Matcher::for_registry(&registry).unwrap();
        assert_eq!(Finding::from_verdict(&matcher.scan(b"clean")), None);

        let verdict = matcher.scan(TOKEN.as_bytes());
        let finding = Finding::from_verdict(&verdict).unwrap();
        assert_eq!(
            finding,
            Finding::Token {
                token_id: "canary-1",
                tenant: "default",
                pass: Pass::Exact
            }
        );
        let line = Alert {
            time_ms: 1,
            uid: "e",
            enforcement_point: "hook-server",
            request_reference: None,
            finding,
            outcome: Outcome::Denied,
        }
        .to_ocsf();
        assert!(!line.contains(TOKEN));

        let tight = matcher.with_passes(Passes::ALL).with_limits(Limits {
            max_depth: 2,
            max_decoded_bytes: 4,
            max_time: None,
        });
        let verdict = tight.scan("QUJD".repeat(40).as_bytes());
        assert_eq!(
            Finding::from_verdict(&verdict),
            Some(Finding::NotFullyScreened)
        );
    }
}
