// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The decisions: what happens to each line that passes through the proxy.
//!
//! This module reads and writes nothing but the quarantine record. It is
//! handed one line at a time and answers what to do with it, so it can be
//! tested without a child process.
//!
//! # What is scanned
//!
//! Every line the server writes: responses of every method, notifications,
//! and (from servers of older protocol revisions) requests to the client.
//! Any of them can carry planted data to the agent. Lines from the client are
//! not scanned: they travel away from the model.
//!
//! Each server line is scanned up to twice:
//!
//! 1. as the bytes on the wire;
//! 2. as the text an agent would read: every JSON string with its escapes
//!    undone, and the `text` members of each array (a tool result's content
//!    items, a resource's contents, a prompt's messages) joined end to end,
//!    so a token that a server split across two items is still found. This
//!    second scan is skipped when it could not differ from the first.
//!
//! The decode budget applies to each scan.
//!
//! A server line that the JSON parser rejects cannot be scanned the second
//! way, and a client's parser may read what this one does not. Such a line is
//! never relayed: see [`Relay::on_server_line`].

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use honeyhook_core::Matcher;
use honeyhook_core::Verdict;
use honeyhook_core::alert::Alert;
use honeyhook_core::alert::AlertContext;
use honeyhook_core::alert::AlertLabels;
use honeyhook_core::alert::Finding;
use honeyhook_core::alert::Outcome;
use serde_json::Value;
use serde_json::json;

use crate::envelope;
use crate::state::Gate;
use crate::state::Reason;
use crate::state::now_ms;

/// The JSON-RPC error code when a message was withheld because it held a
/// token. The MCP specification (2026-07-28) asks for codes of one's own to
/// lie outside JSON-RPC's reserved range, -32768 to -32000.
pub const CODE_TOKEN: i64 = -31001;
/// The error code when a request was refused because the session is quarantined.
pub const CODE_QUARANTINED: i64 = -31002;
/// The error code when a message was withheld because it could not be fully screened.
pub const CODE_UNSCREENED: i64 = -31003;

/// The requests a quarantined session may still make: the ones a client needs
/// to stay connected and to show the user which tools exist. None of them
/// returns the contents of a file or a resource. Their answers are still scanned.
const WHILE_QUARANTINED: [&str; 4] = ["initialize", "server/discover", "ping", "tools/list"];

/// How many requests the proxy remembers while it waits for their answers.
/// The memory is only for naming the tool in alerts and for holding back
/// answers that arrive after a quarantine, so past this many the proxy stops
/// remembering new ones; it does not stop scanning.
const MAX_PENDING: usize = 65_536;

/// The longest tool name, method name or request id shown in a log line, an
/// alert or an error.
const MAX_LABEL: usize = 128;

const HOW_TO_RELEASE: &str = "A person, not the agent, releases it by running `honeyhook-mcp-proxy release` in a terminal outside this agent session.";

/// What to do with a message when the decoding passes could not finish:
/// `Allow` passes it on and raises an alert, `Deny` withholds it.
pub use honeyhook_enforce::BudgetPolicy;

/// What to do with a line from the client.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientAction {
    /// Send it to the server unchanged.
    Forward,
    /// Do not send it; answer the client with this line.
    Refuse(Vec<u8>),
    /// Do not send it. Nothing can be answered.
    Drop,
}

/// What to do with a line from the server.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerAction {
    /// Send it to the client unchanged.
    Relay,
    /// Send the client this line in its place.
    Replace(Vec<u8>),
    /// Do not send it. Nothing can be answered.
    Drop,
    /// Do not send it; it was a request from the server, which gets this line
    /// as its answer.
    Answer(Vec<u8>),
}

/// A JSON-RPC id, kept as the text it was written in: a number too large
/// for 64 bits would not survive the JSON parser. It can hold anything the
/// other side wrote, a token included, so it has no `Debug` and is shown only
/// through [`Relay::echo`] and [`Relay::reference`].
#[derive(Clone)]
struct Id {
    /// What tells one id from another: for a string its contents, however
    /// they were escaped; for anything else the text as written.
    key: String,
    /// The id as JSON, if it is a string or a number.
    json: Option<String>,
    /// The string's contents or the number's digits; empty for anything else.
    text: String,
}

impl Id {
    /// The id written as `written`. `None` for `null`, which is no id.
    fn of(written: &[u8]) -> Option<Id> {
        if written == b"null" {
            return None;
        }
        if written.first() == Some(&b'"') {
            if let Ok(text) = serde_json::from_slice::<String>(written) {
                return Some(Id {
                    key: Value::String(text.clone()).to_string(),
                    json: std::str::from_utf8(written).ok().map(str::to_string),
                    text,
                });
            }
        }
        let text = String::from_utf8_lossy(written).into_owned();
        if envelope::is_number(written) {
            return Some(Id {
                key: text.clone(),
                json: Some(text.clone()),
                text,
            });
        }
        Some(Id {
            key: text,
            json: None,
            text: String::new(),
        })
    }
}

/// The id of each message on a line: one for a single message, one for each
/// item of a batch.
fn ids_of(body: &[u8], value: &Value) -> Vec<Option<Id>> {
    let items: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        single => vec![single],
    };
    match envelope::read(body) {
        Some(envelope)
            if envelope.batch == value.is_array() && envelope.items.len() == items.len() =>
        {
            envelope
                .items
                .iter()
                .map(|item| item.id.and_then(Id::of))
                .collect()
        }
        // Not expected of a line the JSON parser accepted. The ids as the
        // parser read them are the next best thing.
        _ => items
            .iter()
            .map(|item| Id::of(item.get("id")?.to_string().as_bytes()))
            .collect(),
    }
}

/// A request the client sent and the server has not answered yet.
struct Pending {
    /// The id as the client wrote it.
    id: Id,
    /// The method, safe to show.
    method: String,
    /// The tool, for `tools/call`, safe to show.
    tool: Option<String>,
    /// Whether the answer may pass while the session is quarantined.
    while_quarantined: bool,
}

/// What kind of JSON-RPC message a line is.
enum Message {
    Response(Option<Id>),
    Request(Id, String),
    Notification(String),
    /// The ids of the responses in a batch (protocol revision 2025-03-26 only).
    Batch(Vec<Id>),
    /// JSON, but not a JSON-RPC message.
    Other,
    /// Not JSON as this proxy's parser reads it. If the line still has the
    /// outline of a response, this is the id it answers.
    Unreadable(Option<Id>),
}

impl Message {
    fn of(parsed: Option<&Value>, body: &[u8]) -> Message {
        let Some(value) = parsed else {
            let id = envelope::read(body)
                .filter(|envelope| !envelope.batch)
                .and_then(|envelope| {
                    let item = envelope.items.first()?;
                    (!item.has_method).then_some(item.id).flatten()
                })
                .and_then(Id::of);
            return Message::Unreadable(id);
        };
        let mut ids = ids_of(body, value);
        if let Value::Array(items) = value {
            return Message::Batch(
                items
                    .iter()
                    .zip(ids)
                    .filter(|(item, _)| item.get("method").is_none())
                    .filter_map(|(_, id)| id)
                    .collect(),
            );
        }
        let id = ids.pop().flatten();
        match (value.get("method").and_then(Value::as_str), id) {
            (Some(method), Some(id)) => Message::Request(id, method.to_string()),
            (Some(method), None) => Message::Notification(method.to_string()),
            (None, id) if value.get("result").is_some() || value.get("error").is_some() => {
                Message::Response(id)
            }
            _ => Message::Other,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Message::Response(_) => "response",
            Message::Request(..) => "request",
            Message::Notification(_) => "notification",
            Message::Batch(_) => "batch",
            Message::Other | Message::Unreadable(_) => "not-json-rpc",
        }
    }
}

/// Where a server message came from, in words safe to show.
struct Origin {
    kind: &'static str,
    method: String,
    tool: Option<String>,
    /// The JSON-RPC id, if the message has one.
    reference: Option<String>,
    /// Whether it may pass while the session is quarantined.
    while_quarantined: bool,
}

impl Origin {
    /// "the result of tool `x`", for a message to a person or an agent.
    fn what(&self) -> String {
        match (&self.tool, self.kind) {
            (Some(tool), _) => format!("the result of tool `{tool}`"),
            (None, "response") => format!("the result of `{}`", self.method),
            (None, "not-json-rpc") if self.method == "unknown" => {
                "a line from the server that is not a JSON-RPC message".to_string()
            }
            (None, "not-json-rpc") => format!("the result of `{}`", self.method),
            (None, kind) => format!("a {kind} from the server (`{}`)", self.method),
        }
    }

    /// The same, with the request id, for the log.
    fn logged(&self) -> String {
        match &self.reference {
            Some(id) => format!("{} (id {id})", self.what()),
            None => self.what(),
        }
    }
}

/// Why a message is being withheld.
enum Withheld<'a> {
    Token(&'a str),
    Unscreened,
    Quarantined,
}

/// Decides what happens to every line. Shared by the thread that reads the
/// client and the thread that reads the server.
pub struct Relay {
    matcher: Matcher,
    dry_run: bool,
    on_budget: BudgetPolicy,
    /// The quarantine. `None` in dry-run, where nothing is ever refused.
    gate: Option<Gate>,
    /// The session's name, for alerts and messages.
    session: String,
    /// What alerts say about who the proxy serves: the agent, the run, the
    /// task and the labels, as the operator gave them when the proxy started.
    agent: Option<String>,
    run: Option<String>,
    task: Option<String>,
    labels: AlertLabels,
    /// The server program's name and the proxy's directory, for the quarantine record.
    server: String,
    directory: String,
    pending: Mutex<HashMap<String, Pending>>,
    pending_full: AtomicBool,
    state_unreadable: AtomicBool,
    alert_count: AtomicU64,
    /// Takes one alert, a line of JSON. Returns `false` if it was dropped.
    emit: Box<dyn Fn(String) -> bool + Send + Sync>,
    /// Takes one line for the log. The line never holds a token or message content.
    log: Box<dyn Fn(&str) + Send + Sync>,
}

impl Relay {
    /// A relay that screens with `matcher`. `gate` is the session's
    /// quarantine; without one (dry-run) nothing is withheld or refused.
    pub fn new(matcher: Matcher, on_budget: BudgetPolicy, gate: Option<Gate>) -> Relay {
        Relay {
            matcher,
            dry_run: gate.is_none(),
            on_budget,
            session: gate
                .as_ref()
                .map(|gate| gate.session().to_string())
                .unwrap_or_default(),
            gate,
            agent: None,
            run: None,
            task: None,
            labels: AlertLabels::new(),
            server: String::new(),
            directory: String::new(),
            pending: Mutex::new(HashMap::new()),
            pending_full: AtomicBool::new(false),
            state_unreadable: AtomicBool::new(false),
            alert_count: AtomicU64::new(0),
            emit: Box::new(|_| true),
            log: Box::new(|_| ()),
        }
    }

    /// Names the session in alerts. Needed only in dry-run, where there is no
    /// quarantine to take the name from.
    pub fn session(mut self, session: &str) -> Relay {
        self.session = session.to_string();
        self
    }

    /// Says what alerts give as the agent (`unmapped.agent_id`), the run
    /// (`unmapped.run_id`), the task (`unmapped.task_id`) and the labels
    /// (`unmapped.labels`). These are
    /// the operator's own words, checked when the proxy started; they are
    /// not screened for tokens with every alert, as the session name is not.
    pub fn caller(
        mut self,
        agent: Option<String>,
        run: Option<String>,
        task: Option<String>,
        labels: AlertLabels,
    ) -> Relay {
        self.agent = agent;
        self.run = run;
        self.task = task;
        self.labels = labels;
        self
    }

    /// Says what the quarantine record should name as the server program and
    /// the proxy's directory.
    pub fn described(mut self, server: &str, directory: &str) -> Relay {
        self.server = server.to_string();
        self.directory = directory.to_string();
        self
    }

    /// Where alerts go. Without this they go nowhere.
    pub fn alerts(mut self, emit: impl Fn(String) -> bool + Send + Sync + 'static) -> Relay {
        self.emit = Box::new(emit);
        self
    }

    /// Where log lines go. Without this they go nowhere.
    pub fn logs(mut self, log: impl Fn(&str) + Send + Sync + 'static) -> Relay {
        self.log = Box::new(log);
        self
    }

    /// Decides what happens to one line from the client.
    pub fn on_client_line(&self, line: &[u8]) -> ClientAction {
        let body = trim_line_end(line);
        if body.iter().all(u8::is_ascii_whitespace) {
            return ClientAction::Forward;
        }
        let Ok(value) = serde_json::from_slice::<Value>(body) else {
            // Not JSON: the server will say so. A quarantined session sends
            // the server nothing the proxy cannot read.
            if self.quarantined() {
                (self.log)(
                    "dropped a line from the client that is not JSON: the session is quarantined",
                );
                return ClientAction::Drop;
            }
            return ClientAction::Forward;
        };
        let items: Vec<&Value> = match &value {
            Value::Array(items) => items.iter().collect(),
            single => vec![single],
        };
        let mut requests: Vec<(&Value, Id, &str)> = Vec::new();
        // Whether the line holds something that is neither a request with an
        // id, nor a response, nor a `notifications/...` notification. A
        // request without an id is one such: a server may act on it.
        let mut stray = false;
        for (item, id) in items.iter().zip(ids_of(body, &value)) {
            match (item.get("method"), id) {
                (Some(Value::String(method)), Some(id)) => requests.push((item, id, method)),
                (Some(Value::String(method)), None) => {
                    stray |= !method.starts_with("notifications/");
                }
                (Some(_), _) => stray = true,
                (None, _) => {
                    stray |= item.get("result").is_none() && item.get("error").is_none();
                }
            }
        }
        let refused = requests
            .iter()
            .any(|(_, _, method)| !WHILE_QUARANTINED.contains(method));
        if (refused || stray) && self.quarantined() {
            if requests.is_empty() {
                // Nothing in it has an id, so nothing can be answered.
                (self.log)(&format!(
                    "dropped a line from the client that is neither a response nor a `notifications/` notification: session `{}` is quarantined",
                    self.session
                ));
                return ClientAction::Drop;
            }
            let what = match requests.as_slice() {
                [(_, _, method)] if !value.is_array() => {
                    format!("a `{}` request", self.label(method))
                }
                _ => "a batch of requests".to_string(),
            };
            (self.log)(&format!(
                "refused {what}: session `{}` is quarantined",
                self.session
            ));
            // In a batch every request is refused, also those that would have
            // passed alone: the batch is not sent in part.
            let errors: Vec<String> = requests
                .iter()
                .map(|(_, id, _)| self.error(Some(id), &Withheld::Quarantined, None))
                .collect();
            return ClientAction::Refuse(line_of(errors, value.is_array()));
        }
        for (item, id, method) in requests {
            let tool = (method == "tools/call")
                .then(|| value_at(item, &["params", "name"]))
                .flatten()
                .map(|name| self.label(name));
            self.remember(Pending {
                id,
                method: self.label(method),
                tool,
                while_quarantined: WHILE_QUARANTINED.contains(&method),
            });
        }
        ClientAction::Forward
    }

    /// Decides what happens to one line from the server.
    ///
    /// A line that this proxy's JSON parser rejects is never relayed, whatever
    /// `--on-budget-exceeded` says. It could only be scanned as bytes, and a
    /// client's parser may accept what this one does not (a lone surrogate, a
    /// number out of range, deep nesting) and read a token out of escapes
    /// that were never undone here. It is treated as not fully screened: an
    /// alert, no quarantine unless the bytes themselves hold a token.
    pub fn on_server_line(&self, line: &[u8]) -> ServerAction {
        let body = trim_line_end(line);
        if body.iter().all(u8::is_ascii_whitespace) {
            return ServerAction::Relay;
        }
        let raw = self.matcher.scan(body);
        let parsed = serde_json::from_slice::<Value>(body).ok();
        let unreadable = parsed.is_none();
        let verdict = match &parsed {
            Some(value) if !raw.is_deny() => match self.scan_as_read(body, value) {
                Verdict::Allow => raw,
                found => found,
            },
            _ => raw,
        };
        let mut message = Message::of(parsed.as_ref(), body);
        drop(parsed);
        let origin = self.origin(&mut message);
        let quarantined = self.quarantined();

        let finding = match Finding::from_verdict(&verdict) {
            Some(finding) => finding,
            None if unreadable => Finding::NotFullyScreened,
            None => return self.clean(message, &origin, quarantined),
        };
        match verdict {
            Verdict::Deny(hit) => {
                let found = format!("token {}, pass {}", hit.token_id(), hit.pass().name());
                if self.dry_run {
                    self.alert(finding, Outcome::DryRun, &origin, false);
                    (self.log)(&format!(
                        "dry-run, would have withheld {}: {found}",
                        origin.logged()
                    ));
                    return ServerAction::Relay;
                }
                self.trip(&Reason {
                    token_id: hit.token_id().to_string(),
                    pass: hit.pass().name().to_string(),
                    method: origin.method.clone(),
                    tool: origin.tool.clone(),
                    server: self.server.clone(),
                    directory: self.directory.clone(),
                });
                self.alert(finding, Outcome::Denied, &origin, true);
                let state = if quarantined {
                    "was already quarantined"
                } else {
                    "is now quarantined"
                };
                (self.log)(&format!(
                    "withheld {}: {found}; session `{}` {state}",
                    origin.logged(),
                    self.session
                ));
                // A session that was already quarantined is told only that:
                // which of its requests reach a decoy is not for it to learn.
                let why = if quarantined {
                    Withheld::Quarantined
                } else {
                    Withheld::Token(hit.token_id())
                };
                self.withhold(message, &why, &origin)
            }
            // The line is not JSON, the decode budget ran out, or a verdict
            // this build does not know: either way the message was not fully
            // screened. For the budget the policy is the operator's; a line
            // that is not JSON is always withheld.
            _ => {
                let (policy, cause) = if unreadable {
                    (BudgetPolicy::Deny, "not valid JSON")
                } else {
                    (self.on_budget, "decode budget exceeded")
                };
                match policy {
                    BudgetPolicy::Allow => {
                        self.alert(finding, Outcome::Allowed, &origin, false);
                        (self.log)(&format!(
                            "{cause}, {} was not fully screened and was let through",
                            origin.logged()
                        ));
                        self.clean(message, &origin, quarantined)
                    }
                    BudgetPolicy::Deny if self.dry_run => {
                        self.alert(finding, Outcome::DryRun, &origin, false);
                        (self.log)(&format!(
                            "dry-run, would have withheld {}: {cause}, not fully screened",
                            origin.logged()
                        ));
                        ServerAction::Relay
                    }
                    BudgetPolicy::Deny => {
                        self.alert(finding, Outcome::Denied, &origin, false);
                        (self.log)(&format!(
                            "withheld {}: {cause}, not fully screened; the session is not quarantined for this",
                            origin.logged()
                        ));
                        let why = if quarantined {
                            Withheld::Quarantined
                        } else {
                            Withheld::Unscreened
                        };
                        self.withhold(message, &why, &origin)
                    }
                }
            }
        }
    }

    /// A message in which nothing was found: it passes, unless the session is
    /// quarantined and the message is not an answer to one of the few
    /// requests a quarantined session may make.
    fn clean(&self, message: Message, origin: &Origin, quarantined: bool) -> ServerAction {
        if !quarantined || origin.while_quarantined {
            return ServerAction::Relay;
        }
        (self.log)(&format!(
            "withheld {}: session `{}` is quarantined",
            origin.logged(),
            self.session
        ));
        self.withhold(message, &Withheld::Quarantined, origin)
    }

    /// Scans the message as an agent would read it. See the module text.
    fn scan_as_read(&self, body: &[u8], value: &Value) -> Verdict<'_> {
        let mut text = Vec::new();
        // Without a backslash no string differs from its bytes on the wire,
        // which the first scan has covered.
        collect(value, body.contains(&b'\\'), &mut text);
        if text.is_empty() {
            Verdict::Allow
        } else {
            self.matcher.scan(&text)
        }
    }

    /// Looks up what a server message answers, and forgets the request. An
    /// id that answers a request is replaced by that request's own, so that
    /// what is sent back is what the client wrote.
    fn origin(&self, message: &mut Message) -> Origin {
        let mut origin = Origin {
            kind: message.kind(),
            method: "unknown".to_string(),
            tool: None,
            reference: None,
            while_quarantined: false,
        };
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        match message {
            Message::Response(id) | Message::Unreadable(id) => {
                origin.reference = id.as_ref().and_then(|id| self.reference(id));
                let request = id.as_ref().and_then(|id| pending.remove(&id.key));
                if let Some(request) = request {
                    origin.method = request.method;
                    origin.tool = request.tool;
                    origin.while_quarantined = request.while_quarantined;
                    *id = Some(request.id);
                }
            }
            Message::Request(id, method) => {
                origin.reference = self.reference(id);
                origin.method = self.label(method);
            }
            Message::Notification(method) => origin.method = self.label(method),
            Message::Batch(ids) => {
                origin.method = "batch".to_string();
                for id in ids {
                    if let Some(request) = pending.remove(&id.key) {
                        *id = request.id;
                    }
                }
            }
            Message::Other => {}
        }
        origin
    }

    fn remember(&self, request: Pending) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.len() >= MAX_PENDING {
            if !self.pending_full.swap(true, Ordering::Relaxed) {
                (self.log)(&format!(
                    "{MAX_PENDING} requests are waiting for an answer; alerts for the answers to further ones will not name the tool"
                ));
            }
            return;
        }
        pending.insert(request.id.key.clone(), request);
    }

    /// What takes the place of a withheld server message.
    fn withhold(&self, message: Message, why: &Withheld<'_>, origin: &Origin) -> ServerAction {
        match message {
            Message::Response(id) | Message::Unreadable(id @ Some(_)) => ServerAction::Replace(
                line_of(vec![self.error(id.as_ref(), why, Some(origin))], false),
            ),
            // Only servers of protocol revisions before 2026-07-28 send
            // requests. The server is told its request went nowhere, so it
            // does not wait for an answer.
            Message::Request(id, _) => ServerAction::Answer(line_of(
                vec![reply(
                    self.echo(Some(&id)),
                    &json!({
                        "code": match why {
                            Withheld::Token(_) => CODE_TOKEN,
                            Withheld::Unscreened => CODE_UNSCREENED,
                            Withheld::Quarantined => CODE_QUARANTINED,
                        },
                        "message": "honeyhook did not pass this request on to the client.",
                    }),
                )],
                false,
            )),
            Message::Batch(ids) if !ids.is_empty() => ServerAction::Replace(line_of(
                ids.iter()
                    .map(|id| self.error(Some(id), why, Some(origin)))
                    .collect(),
                true,
            )),
            _ => ServerAction::Drop,
        }
    }

    /// The JSON-RPC error a client gets in place of a result, as JSON text.
    /// It never holds the token or anything from the withheld message, with
    /// one exception that is checked first: the request's id, which is sent
    /// back only as [`Relay::echo`] allows and is `null` otherwise.
    fn error(&self, id: Option<&Id>, why: &Withheld<'_>, origin: Option<&Origin>) -> String {
        let what = origin.map_or("the result".to_string(), Origin::what);
        let session = &self.session;
        let (code, reason, message) = match why {
            Withheld::Token(token_id) => (
                CODE_TOKEN,
                "token",
                format!(
                    "honeyhook withheld {what}: it holds a string your organization has blocked (token id {token_id}). Session `{session}` is now quarantined: every further tool call through this proxy is refused. {HOW_TO_RELEASE}"
                ),
            ),
            Withheld::Unscreened => (
                CODE_UNSCREENED,
                "not-fully-screened",
                format!(
                    "honeyhook withheld {what}: it could not be fully screened for strings your organization has blocked."
                ),
            ),
            Withheld::Quarantined => (
                CODE_QUARANTINED,
                "quarantined",
                format!(
                    "honeyhook has quarantined session `{session}` because an earlier result held a string your organization has blocked. This request is refused, and so is every further tool call through this proxy. {HOW_TO_RELEASE}"
                ),
            ),
        };
        let mut data = json!({ "reason": reason, "session": session });
        if let Withheld::Token(token_id) = why {
            data["token_id"] = json!(token_id);
        }
        reply(
            self.echo(id),
            &json!({ "code": code, "message": message, "data": { "honeyhook": data } }),
        )
    }

    /// The id to put in an error, as JSON: the id as it was written, if it is
    /// a string or a number, is no longer than a label, and holds nothing the
    /// matcher finds; `null` otherwise. An id comes off the wire, from the
    /// server's side as well as the client's, so it is not sent on unchecked.
    fn echo<'a>(&self, id: Option<&'a Id>) -> &'a str {
        let clean = |text: &str| self.matcher.scan(text.as_bytes()) == Verdict::Allow;
        match id.and_then(|id| Some((id.json.as_deref()?, id))) {
            Some((json, id)) if json.len() <= MAX_LABEL && clean(json) && clean(&id.text) => json,
            _ => "null",
        }
    }

    /// Whether the session is quarantined. Never in dry-run.
    fn quarantined(&self) -> bool {
        let Some(gate) = &self.gate else {
            return false;
        };
        match gate.quarantined() {
            Ok(quarantined) => {
                self.state_unreadable.store(false, Ordering::Relaxed);
                quarantined
            }
            Err(error) => {
                if !self.state_unreadable.swap(true, Ordering::Relaxed) {
                    (self.log)(&format!(
                        "the quarantine record cannot be read, so the session is treated as quarantined: {error}"
                    ));
                }
                true
            }
        }
    }

    fn trip(&self, reason: &Reason) {
        let Some(gate) = &self.gate else {
            return;
        };
        if let Err(error) = gate.trip(reason) {
            (self.log)(&format!(
                "the quarantine could not be recorded and will not outlast this process: {error}"
            ));
        }
    }

    /// Queues an alert. The event is the core's, with the proxy's own fields
    /// added under `unmapped`: the tool, the method, the kind of message, the
    /// session, and whether this event quarantined it. The agent, the run,
    /// the task and the labels go through the core, as caller context. The session
    /// name stays the proxy's own member, `session`: it is not the
    /// `session_id` of a request.
    fn alert(&self, finding: Finding<'_>, outcome: Outcome, origin: &Origin, quarantines: bool) {
        let time_ms = now_ms();
        let count = self.alert_count.fetch_add(1, Ordering::Relaxed) + 1;
        let context = AlertContext::new()
            .agent_id(self.agent.as_deref())
            .run_id(self.run.as_deref())
            .task_id(self.task.as_deref())
            .labels(&self.labels);
        let event = Alert {
            time_ms,
            uid: &format!("mcp-proxy-{time_ms}-{count}"),
            enforcement_point: "mcp-proxy",
            request_reference: origin.reference.as_deref(),
            finding,
            outcome,
        }
        .to_ocsf_with_context(None, &context);
        let event = match serde_json::from_str::<Value>(&event) {
            Ok(mut value) => {
                let unmapped = &mut value["unmapped"];
                unmapped["mcp_method"] = json!(origin.method);
                unmapped["mcp_message"] = json!(origin.kind);
                unmapped["session"] = json!(self.session);
                unmapped["quarantined"] = json!(quarantines);
                if let Some(tool) = &origin.tool {
                    unmapped["tool_name"] = json!(tool);
                }
                value.to_string()
            }
            Err(_) => event,
        };
        if !(self.emit)(event) {
            (self.log)("alert dropped: the alert queue is full or the alert writer has stopped");
        }
    }

    /// A JSON-RPC id as text for a log line or an alert, if it is a string
    /// or a number.
    fn reference(&self, id: &Id) -> Option<String> {
        id.json.as_ref().map(|_| self.label(&id.text))
    }

    /// A name that came off the wire (a tool, a method, a request id), made
    /// safe to show in a log line, an alert or an error: nothing long, no
    /// control characters, and nothing in which the matcher finds a token.
    fn label(&self, name: &str) -> String {
        if name.len() > MAX_LABEL || self.matcher.scan(name.as_bytes()) != Verdict::Allow {
            return "(withheld)".to_string();
        }
        name.chars()
            .map(|c| if c.is_control() || c == '`' { '?' } else { c })
            .collect()
    }
}

/// Gathers the text an agent would read from a message: with `strings`, every
/// string in it; and always, for each array with two or more items that have
/// text, that text joined end to end. Pieces are separated by a newline.
fn collect(value: &Value, strings: bool, text: &mut Vec<u8>) {
    match value {
        Value::String(string) if strings => {
            text.extend_from_slice(string.as_bytes());
            text.push(b'\n');
        }
        Value::Array(items) => {
            let pieces: Vec<&str> = items.iter().filter_map(text_of).collect();
            if pieces.len() >= 2 {
                for piece in pieces {
                    text.extend_from_slice(piece.as_bytes());
                }
                text.push(b'\n');
            }
            for item in items {
                collect(item, strings, text);
            }
        }
        Value::Object(members) => {
            for (name, member) in members {
                if strings {
                    text.extend_from_slice(name.as_bytes());
                    text.push(b'\n');
                }
                collect(member, strings, text);
            }
        }
        _ => {}
    }
}

/// The text of one item in a list: a text content item (`text`), an embedded
/// resource (`resource.text`), or a prompt message (`content.text`).
fn text_of(item: &Value) -> Option<&str> {
    [
        item.get("text"),
        value_at_raw(item, &["resource", "text"]),
        value_at_raw(item, &["content", "text"]),
    ]
    .into_iter()
    .flatten()
    .find_map(Value::as_str)
}

fn value_at_raw<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(value, |value, name| value.get(name))
}

fn value_at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    value_at_raw(value, path)?.as_str()
}

/// A JSON-RPC error response as JSON text. `id` is already JSON.
fn reply(id: &str, error: &Value) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{error}}}"#)
}

/// One line of JSON: the single message, or all of them as a batch.
fn line_of(messages: Vec<String>, batch: bool) -> Vec<u8> {
    let mut line = if batch || messages.len() != 1 {
        format!("[{}]", messages.join(","))
    } else {
        messages.concat()
    };
    line.push('\n');
    line.into_bytes()
}

/// The line without its line ending.
fn trim_line_end(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}
