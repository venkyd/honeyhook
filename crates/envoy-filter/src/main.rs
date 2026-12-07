// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0
//
// `Config::parse`, `parse_passes`, `registry_from`, `compile` and `Reloader`
// are copied from crates/server/src/main.rs, which is a binary and cannot be
// imported, and adapted to this filter's options. They are to move into a
// shared crate.

//! An Envoy external-processing (`ext_proc`) server that denies any HTTP
//! request whose body contains a planted honeytoken, and lets everything else
//! continue.
//!
//! Envoy, or a gateway built on it, sends each request's headers and body to
//! this filter over gRPC before the request goes upstream. The filter scans
//! the body bytes as they are: it does not know or care which model vendor
//! the request is for. On a hit it answers with an `ImmediateResponse`, and
//! Envoy sends the client a `403` instead of forwarding the request.
//!
//! See `README.md` in this crate for the Envoy settings it needs, what each
//! body mode can and cannot stop, and why the listen address must stay
//! private. `USAGE` lists the options.

use std::io::Write;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use honeyhook_alert::Alerts;
use honeyhook_alert::Target;
use honeyhook_core::Limits;
use honeyhook_core::ManifestError;
use honeyhook_core::Matcher;
use honeyhook_core::Pass;
use honeyhook_core::Passes;
use honeyhook_core::Registry;
use honeyhook_core::StreamScanner;
use honeyhook_core::Verdict;
use honeyhook_core::alert::Alert;
use honeyhook_core::alert::Finding;
use honeyhook_core::alert::Outcome;
use hyper_util::rt::TokioExecutor;
use hyper_util::rt::TokioIo;
use sha2::Digest;
use sha2::Sha256;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tonic::Status;
use tonic::Streaming;
use tonic::codegen::Service;
use tonic::codegen::tokio_stream::Stream;

use envoy::config::core::v3::HeaderValue;
use envoy::config::core::v3::HeaderValueOption;
use envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy::extensions::filters::http::ext_proc::v3::processing_mode::BodySendMode;
use envoy::service::ext_proc::v3::BodyResponse;
use envoy::service::ext_proc::v3::CommonResponse;
use envoy::service::ext_proc::v3::HeaderMutation;
use envoy::service::ext_proc::v3::HeadersResponse;
use envoy::service::ext_proc::v3::HttpBody;
use envoy::service::ext_proc::v3::HttpHeaders;
use envoy::service::ext_proc::v3::ImmediateResponse;
use envoy::service::ext_proc::v3::ProcessingRequest;
use envoy::service::ext_proc::v3::ProcessingResponse;
use envoy::service::ext_proc::v3::TrailersResponse;
use envoy::service::ext_proc::v3::external_processor_server::ExternalProcessor;
use envoy::service::ext_proc::v3::external_processor_server::ExternalProcessorServer;
use envoy::service::ext_proc::v3::processing_request::Request;
use envoy::service::ext_proc::v3::processing_response::Response;
use envoy::r#type::v3::HttpStatus;
use envoy::r#type::v3::StatusCode;

/// Rust code generated from Envoy's `.proto` files, checked in so that a build
/// needs no protobuf compiler. The sources, their commits and the command that
/// regenerates this are in `proto/README.md`. Do not edit the files by hand.
#[allow(
    clippy::all,
    dead_code,
    deprecated,
    missing_docs,
    rustdoc::all,
    unused_qualifications
)]
#[rustfmt::skip]
mod envoy {
    pub mod config {
        pub mod core {
            pub mod v3 {
                include!("generated/envoy.config.core.v3.rs");
            }
        }
    }
    pub mod extensions {
        pub mod filters {
            pub mod http {
                pub mod ext_proc {
                    pub mod v3 {
                        include!("generated/envoy.extensions.filters.http.ext_proc.v3.rs");
                    }
                }
            }
        }
    }
    pub mod service {
        pub mod ext_proc {
            pub mod v3 {
                include!("generated/envoy.service.ext_proc.v3.rs");
            }
        }
    }
    pub mod r#type {
        pub mod v3 {
            include!("generated/envoy.type.v3.rs");
        }
    }
}

/// See [`envoy`]: generated code, for the one xDS message Envoy's protos refer to.
#[allow(clippy::all, dead_code, missing_docs, rustdoc::all)]
#[rustfmt::skip]
mod xds {
    pub mod core {
        pub mod v3 {
            include!("generated/xds.core.v3.rs");
        }
    }
}

/// Where the filter listens unless told otherwise. Loopback: whoever can reach
/// this port decides what the filter sees, so it is not offered to the network.
const DEFAULT_ADDR: &str = "127.0.0.1:9001";
/// The largest message taken from Envoy unless --max-message-mib says
/// otherwise. In BUFFERED mode one message holds a whole request body; 64 MiB
/// is the largest body the hook server accepts.
const MAX_MESSAGE_MIB: usize = 64;
/// The decoding passes may take this long per body message unless
/// --decode-time-ms says otherwise. The hook server's default.
const DECODE_TIME: Duration = Duration::from_secs(5);
/// An `x-request-id` longer than this is not put into an alert.
const MAX_REQUEST_ID: usize = 256;
/// The HTTP status of a denied request.
const DENIED: u16 = 403;
const DENY_REASON: &str = "This request contains a string your organization has blocked";
/// The reply when the decode budget ran out and the policy is to deny.
const DENY_UNSCREENED: &str = r#"{"action":"deny","deny_reason":"This request could not be fully screened for strings your organization has blocked.","reference_id":"budget-exceeded"}"#;
/// The reply when Envoy handed over only part of the body and the policy is to deny.
const DENY_UNSEEN: &str = r#"{"action":"deny","deny_reason":"This request could not be fully screened for strings your organization has blocked.","reference_id":"body-not-fully-seen"}"#;
const USAGE: &str = "usage: honeyhook-envoy-filter [options] <tokens-file> [listen-address]   (default 127.0.0.1:9001)
  An Envoy external-processing (ext_proc) gRPC server. Envoy sends it each request body; a body
  that holds a token is answered with 403 and is not forwarded.
  Nothing authenticates the caller: keep the listen address on loopback or a private network
  that only Envoy can reach.

options:
  --echo-token               name the token found in the 403 body (default: only its id)
  --manifest                 the tokens file is a honeyhook JSON manifest, not one token per line
  --dry-run                  log what would be denied, but let every request continue
  --passes <list>            decoding passes to run besides the exact search: a comma-separated
                             list of json, percent, base64, hex; or all; or exact (the default)
  --on-budget-exceeded <allow|deny>
                             what to do with a request that was not fully screened: the decoding
                             passes hit a limit before they finished, or Envoy handed over only
                             part of the body, or none of it. Required when --passes enables
                             any decoding; otherwise the default is deny.
  --decode-limit-mib <n>     most bytes the decoding passes may produce per body message (default 256)
  --decode-time-ms <n>       most time the decoding passes may take per body message (default 5000)
  --decode-depth <n>         layers of base64 or hex decoded (default 2)
  --max-message-mib <n>      largest message accepted from Envoy; in BUFFERED mode that is the
                             largest request body (default 64)
  --alerts <target>          write an alert (one line of OCSF JSON) for every request that is
                             denied, would be denied in dry-run, or is not fully screened.
                             The target is stdout, file:<path>, or http://host:port/path;
                             repeat the option for more than one. Set HONEYHOOK_ALERT_SECRET
                             to a whsec_... secret to sign what is sent to an http target.
  --reload-secs <n>          look at the tokens file every n seconds and load it when it has
                             changed, without a restart. A file that does not load leaves the
                             tokens already in force. Replace the file by renaming a new one
                             over it, so a half-written file is never read.";

/// What to do with a request that could not be fully screened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BudgetPolicy {
    /// Fail open: let the request continue, and log it.
    Allow,
    /// Fail closed: deny the request.
    Deny,
}

/// The command line, parsed.
#[derive(Debug, PartialEq, Eq)]
struct Config {
    path: String,
    addr: String,
    echo: bool,
    manifest: bool,
    dry_run: bool,
    passes: Passes,
    on_budget: Option<BudgetPolicy>,
    limits: Limits,
    /// The largest message accepted from Envoy, in bytes.
    max_message: usize,
    /// How often to look for a changed tokens file; `None` means never.
    reload: Option<Duration>,
    /// Where alerts are written; empty means nowhere.
    alerts: Vec<Target>,
}

impl Config {
    fn parse(args: Vec<String>) -> Result<Config, String> {
        let mut config = Config {
            path: String::new(),
            addr: DEFAULT_ADDR.to_string(),
            echo: false,
            manifest: false,
            dry_run: false,
            passes: Passes::EXACT,
            on_budget: None,
            limits: Limits {
                max_time: Some(DECODE_TIME),
                ..Limits::default()
            },
            max_message: MAX_MESSAGE_MIB << 20,
            reload: None,
            alerts: Vec::new(),
        };
        let mut positional = Vec::new();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if !arg.starts_with("--") {
                positional.push(arg);
                continue;
            }
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (arg.as_str(), None),
            };
            let mut value = || {
                inline
                    .clone()
                    .or_else(|| args.next())
                    .ok_or(format!("{name} needs a value\n{USAGE}"))
            };
            let number = |text: String| {
                text.parse::<u64>()
                    .map_err(|_| format!("{name} needs a whole number, not `{text}`"))
            };
            let mib = |n: u64| {
                usize::try_from(n)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(1 << 20)
            };
            match name {
                "--echo-token" => config.echo = true,
                "--manifest" => config.manifest = true,
                "--dry-run" => config.dry_run = true,
                "--passes" => config.passes = parse_passes(&value()?)?,
                "--on-budget-exceeded" => {
                    config.on_budget = Some(match value()?.as_str() {
                        "allow" => BudgetPolicy::Allow,
                        "deny" => BudgetPolicy::Deny,
                        _ => return Err("--on-budget-exceeded must be allow or deny".into()),
                    })
                }
                "--decode-limit-mib" => {
                    config.limits.max_decoded_bytes = mib(number(value()?)?);
                }
                "--decode-time-ms" => {
                    config.limits.max_time = Some(Duration::from_millis(number(value()?)?));
                }
                "--decode-depth" => {
                    config.limits.max_depth = u8::try_from(number(value()?)?).unwrap_or(u8::MAX);
                }
                "--max-message-mib" => {
                    let n = number(value()?)?;
                    if n == 0 {
                        return Err("--max-message-mib must be 1 or more".into());
                    }
                    config.max_message = mib(n);
                }
                "--alerts" => config.alerts.push(Target::parse(&value()?)?),
                "--reload-secs" => {
                    let secs = number(value()?)?;
                    if secs == 0 {
                        return Err("--reload-secs must be 1 or more".into());
                    }
                    config.reload = Some(Duration::from_secs(secs));
                }
                _ => return Err(USAGE.into()),
            }
        }
        match <[String; 2]>::try_from(positional) {
            Ok([path, addr]) => (config.path, config.addr) = (path, addr),
            Err(mut one) if one.len() == 1 => config.path = one.remove(0),
            Err(_) => return Err(USAGE.into()),
        }
        if config.passes != Passes::EXACT && config.on_budget.is_none() {
            return Err(
                "--passes turns on decoding, and decoding can hit its limits before it finishes: \
                 say what happens to such a request with --on-budget-exceeded allow or \
                 --on-budget-exceeded deny"
                    .into(),
            );
        }
        Ok(config)
    }
}

fn parse_passes(list: &str) -> Result<Passes, String> {
    let mut passes = Passes::EXACT;
    for name in list.split(',').map(str::trim) {
        passes |= match name {
            "exact" => Passes::EXACT,
            "json" => Passes::JSON,
            "percent" => Passes::PERCENT,
            "base64" => Passes::BASE64,
            "hex" => Passes::HEX,
            "all" => Passes::ALL,
            _ => {
                return Err(format!(
                    "--passes: `{name}` is not a pass; the passes are exact, json, percent, base64, hex, and all"
                ));
            }
        };
    }
    Ok(passes)
}

/// What every request body is checked against, and what to do on a finding.
/// One token set per process: every request is screened against every token
/// in the file, whatever tenant a manifest gives it.
struct Screener {
    /// The compiled token set. A reload swaps in a new one; a request that is
    /// being screened keeps the one it started with.
    matcher: RwLock<Arc<Matcher>>,
    /// Whether a deny's body names the token found (on with --echo-token).
    echo: bool,
    /// Whether every request continues, with would-be denies only logged.
    dry_run: bool,
    /// What to do with a request that could not be fully screened.
    on_budget: BudgetPolicy,
    /// Where alerts go, if anywhere.
    alerts: Option<Alerts>,
    /// How many alerts have been raised, for their ids.
    alert_count: AtomicU64,
    /// Where log lines go: stderr, unless a test collects them.
    log: Box<dyn Fn(&str) + Send + Sync>,
}

impl Screener {
    /// `tokens`: the contents of the tokens file. One token per line (blank
    /// lines and lines starting with `#` are ignored; tokens get the ids
    /// `canary-1`, `canary-2`, ... in file order), or, with `manifest`, a
    /// honeyhook JSON manifest, whose tokens keep the ids it gives them.
    fn new(tokens: &[u8], manifest: bool) -> Result<Screener, String> {
        let matcher = compile(&registry_from(tokens, manifest)?)?;
        Ok(Screener {
            matcher: RwLock::new(Arc::new(matcher)),
            echo: false,
            dry_run: false,
            on_budget: BudgetPolicy::Deny,
            alerts: None,
            alert_count: AtomicU64::new(0),
            log: Box::new(log_line),
        })
    }

    /// The token set in force now.
    fn matcher(&self) -> Arc<Matcher> {
        // A poisoned lock still holds a whole matcher: the swap is one assignment.
        Arc::clone(&self.matcher.read().unwrap_or_else(|e| e.into_inner()))
    }

    fn swap(&self, matcher: Matcher) {
        *self.matcher.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(matcher);
    }

    /// Sets which decoding passes run and how far they may go.
    fn decoding(self, passes: Passes, limits: Limits) -> Screener {
        let matcher = Matcher::clone(&self.matcher());
        self.swap(matcher.with_passes(passes).with_limits(limits));
        self
    }

    /// Replaces the token set with the one in `tokens`, the new contents of the
    /// tokens file, keeping the decoding settings. Returns how many tokens were
    /// in force before and are now. On an error nothing changes.
    fn reload(&self, tokens: &[u8], manifest: bool) -> Result<(usize, usize), String> {
        let old = self.matcher();
        let new = compile(&registry_from(tokens, manifest)?)?
            .with_passes(old.passes())
            .with_limits(old.limits());
        let counts = (old.token_count(), new.token_count());
        self.swap(new);
        Ok(counts)
    }

    /// Queues an alert, if alerts are on. Never waits: an alert that cannot be
    /// queued is dropped, and the log says so.
    fn alert(&self, finding: Finding<'_>, outcome: Outcome, request_id: Option<&str>) {
        let Some(alerts) = &self.alerts else {
            return;
        };
        let time_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let count = self.alert_count.fetch_add(1, Ordering::Relaxed) + 1;
        let alert = Alert {
            time_ms,
            uid: &format!("envoy-filter-{time_ms}-{count}"),
            enforcement_point: "envoy-filter",
            request_reference: request_id,
            finding,
            outcome,
        };
        if !alerts.send(alert.to_ocsf()) {
            (self.log)("alert dropped: the alert queue is full or the alert writer has stopped");
        }
    }
}

/// Shows the settings. The token set is shown as the matcher shows itself,
/// which is without token text.
impl std::fmt::Debug for Screener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Screener")
            .field("matcher", &self.matcher())
            .field("echo", &self.echo)
            .field("dry_run", &self.dry_run)
            .field("on_budget", &self.on_budget)
            .field("alerts", &self.alerts.is_some())
            .finish_non_exhaustive()
    }
}

/// Reads a tokens file: one token per line, or a JSON manifest. Errors never
/// hold token text.
fn registry_from(tokens: &[u8], manifest: bool) -> Result<Registry, String> {
    if manifest {
        return Registry::from_manifest(tokens).map_err(|error| format!("manifest: {error}"));
    }
    let lines = std::str::from_utf8(tokens).map_err(|_| "the tokens file is not UTF-8 text")?;
    Registry::from_token_list(lines).map_err(|error| match error {
        ManifestError::Empty => "the tokens file has no tokens: put one token per line (blank lines and lines starting with # are skipped)".to_string(),
        other => format!("tokens file {other}"),
    })
}

/// Compiles the search for a registry, logging its warnings. Those name
/// problems and never token text.
fn compile(registry: &Registry) -> Result<Matcher, String> {
    for warning in registry.warnings() {
        log_line(&format!("warning: {warning}"));
    }
    Matcher::for_registry(registry).map_err(|e| e.to_string())
}

/// Watches the tokens file and loads it into a running filter when it changes.
struct Reloader {
    path: String,
    manifest: bool,
    /// Digest of the file contents now in force. Digests are kept, not the
    /// contents, so there is no second copy of the tokens in memory.
    loaded: [u8; 32],
    /// Digest seen at the last check, if it differed from `loaded`. A change is
    /// acted on only when two checks in a row see the same contents, so a file
    /// that is still being written is not loaded half-way.
    pending: Option<[u8; 32]>,
    /// Digest of contents that failed to load, so the failure is logged once.
    failed: Option<[u8; 32]>,
}

impl Reloader {
    /// `loaded`: the file contents the filter started with.
    fn new(path: &str, manifest: bool, loaded: &[u8]) -> Reloader {
        Reloader {
            path: path.to_string(),
            manifest,
            loaded: Sha256::digest(loaded).into(),
            pending: None,
            failed: None,
        }
    }

    /// Looks at the file once. Returns a line for the log if the token set
    /// changed or a changed file could not be loaded.
    fn check(&mut self, screener: &Screener) -> Option<String> {
        let read = std::fs::read(&self.path);
        let digest: [u8; 32] = match &read {
            Ok(bytes) => Sha256::digest(bytes).into(),
            // An unreadable file is a state of its own, told apart by its error.
            Err(error) => Sha256::digest(format!("unreadable: {error}")).into(),
        };
        if digest == self.loaded {
            (self.pending, self.failed) = (None, None);
            return None;
        }
        if self.pending != Some(digest) {
            self.pending = Some(digest);
            return None;
        }
        if self.failed == Some(digest) {
            return None;
        }
        let path = &self.path;
        let outcome = match read {
            Ok(bytes) => screener.reload(&bytes, self.manifest),
            Err(error) => Err(error.to_string()),
        };
        match outcome {
            Ok((old, new)) => {
                (self.loaded, self.pending, self.failed) = (digest, None, None);
                let plural = if new == 1 { "" } else { "s" };
                Some(format!(
                    "reloaded {path}: {new} token{plural} in force (was {old})"
                ))
            }
            Err(error) => {
                self.failed = Some(digest);
                let kept = screener.matcher().token_count();
                Some(format!(
                    "reload of {path} failed, the tokens loaded before stay in force ({kept}): {error}"
                ))
            }
        }
    }
}

/// The deny body for the token called `id`. Its reason names the token when
/// `token` is given; the token and the id go into the JSON as they are, because
/// neither may hold a character that needs escaping. `reference_id` says which
/// token was found and never the token's value. The shape is the hook server's
/// deny reply, so a client sees the same thing from either enforcement point.
fn deny_reply(id: &str, token: Option<&str>) -> String {
    let reason = match token {
        Some(token) => format!("{DENY_REASON}: {token}"),
        None => format!("{DENY_REASON}."),
    };
    format!(r#"{{"action":"deny","deny_reason":"{reason}","reference_id":"{id}"}}"#)
}

/// What the filter does next on one ext_proc stream.
enum Step {
    /// Envoy expects no answer to the message just read.
    Silent,
    /// Send this and read on.
    Reply(ProcessingResponse),
    /// Send this and close the stream: the request is over.
    Last(ProcessingResponse),
    /// Close the stream with an error. Envoy then answers the client with a
    /// 500, unless its `failure_mode_allow` is set.
    Fail(Status),
}

/// Why a request was not fully screened.
#[derive(Clone, Copy)]
enum Unscreened {
    /// The decoding passes hit a limit.
    Budget,
    /// Envoy handed over part of the body and will send no more of it
    /// (BUFFERED_PARTIAL mode, body over Envoy's buffer limit).
    Truncated,
    /// A message was over --max-message-mib, so its body was never read.
    TooLarge,
    /// The request has a body and Envoy is set not to send it
    /// (`request_body_mode: NONE`, which is Envoy's default).
    NotSent,
    /// The body is compressed (`content-encoding`), so a token inside it
    /// would not be seen.
    Encoded,
}

/// The screening of one HTTP request: one ext_proc stream.
struct Exchange<'a> {
    screener: &'a Screener,
    matcher: &'a Matcher,
    scanner: StreamScanner<'a>,
    started: Instant,
    /// The request's `x-request-id`, once its headers have been seen.
    request_id: Option<String>,
    /// How Envoy says it sends the request body, when it says.
    body_mode: Option<BodySendMode>,
    /// Request body messages seen.
    chunks: u64,
    /// Whether an alert has been raised for a token, so that a request in
    /// dry-run raises one and not one per chunk.
    alerted_token: bool,
    /// The same, for a request that was not fully screened.
    alerted_unscreened: bool,
    /// What the log line will say besides `continue`.
    note: Option<String>,
    /// Whether the request's log line has been written.
    logged: bool,
}

impl<'a> Exchange<'a> {
    fn new(screener: &'a Screener, matcher: &'a Matcher) -> Exchange<'a> {
        Exchange {
            screener,
            matcher,
            scanner: matcher.stream(),
            started: Instant::now(),
            request_id: None,
            body_mode: None,
            chunks: 0,
            alerted_token: false,
            alerted_unscreened: false,
            note: None,
            logged: false,
        }
    }

    /// Takes one message from Envoy and says how to answer it.
    fn handle(&mut self, message: ProcessingRequest) -> Step {
        if let Some(protocol) = message.protocol_config {
            self.body_mode = BodySendMode::try_from(protocol.request_body_mode).ok();
            // In FULL_DUPLEX_STREAMED and GRPC modes Envoy forwards only what
            // the processor sends back; a plain "continue" would drop the
            // body. A mode this build does not know cannot be screened
            // safely either, so it is refused the same way.
            if !matches!(
                self.body_mode,
                Some(
                    BodySendMode::None
                        | BodySendMode::Streamed
                        | BodySendMode::Buffered
                        | BodySendMode::BufferedPartial
                )
            ) {
                let why = "this request_body_mode is not supported; use BUFFERED, BUFFERED_PARTIAL or STREAMED";
                self.log(Some("error"), why);
                return Step::Fail(Status::unimplemented(why));
            }
        }
        // In observability mode Envoy does not wait for answers and ignores them.
        let observed = message.observability_mode;
        let response = match message.request {
            Some(Request::RequestHeaders(headers)) => {
                // The id goes into alerts, so one that holds a token is dropped.
                self.request_id = request_id(&headers)
                    .filter(|id| matches!(self.matcher.scan(id.as_bytes()), Verdict::Allow));
                if headers.end_of_stream {
                    self.finish();
                } else if compressed(&headers) {
                    // The body would be scanned as compressed bytes.
                    if let Some(stop) = self.unscreened(Unscreened::Encoded, observed) {
                        return stop;
                    }
                } else if self.body_mode == Some(BodySendMode::None) {
                    // A body follows and the filter will never be shown it.
                    if let Some(stop) = self.unscreened(Unscreened::NotSent, observed) {
                        return stop;
                    }
                    self.finish();
                }
                Response::RequestHeaders(HeadersResponse::default())
            }
            Some(Request::RequestBody(body)) => return self.body(&body, observed),
            Some(Request::RequestTrailers(_)) => {
                self.finish();
                Response::RequestTrailers(TrailersResponse::default())
            }
            // The response is not scanned: it continues untouched.
            Some(Request::ResponseHeaders(_)) => {
                self.finish();
                Response::ResponseHeaders(HeadersResponse::default())
            }
            Some(Request::ResponseBody(_)) => {
                self.finish();
                Response::ResponseBody(BodyResponse::default())
            }
            Some(Request::ResponseTrailers(_)) => {
                self.finish();
                Response::ResponseTrailers(TrailersResponse::default())
            }
            None => return Step::Silent,
        };
        if observed {
            Step::Silent
        } else {
            Step::Reply(reply(response))
        }
    }

    /// Screens one piece of the request body.
    fn body(&mut self, body: &HttpBody, observed: bool) -> Step {
        self.chunks += 1;
        let verdict = self.scanner.push(&body.body);
        let truncated =
            self.body_mode == Some(BodySendMode::BufferedPartial) && !body.end_of_stream;
        let step = match verdict {
            Verdict::Deny(hit) => {
                let quiet = deny_reply(hit.token_id(), None);
                let mut what = match hit.pass() {
                    Pass::Exact => quiet,
                    pass => format!("{quiet} pass={}", pass.name()),
                };
                if self.chunks > 1 {
                    // Envoy has already forwarded the chunks answered before this one.
                    what = format!("{what} chunk={}", self.chunks);
                }
                // The token is echoed as it was planted, whatever encoding it was found in.
                // A hashed manifest holds no token text, so there is nothing to echo.
                let token = hit
                    .token()
                    .filter(|_| self.screener.echo)
                    .map(|t| t.as_str());
                let reply = deny_reply(hit.token_id(), token);
                let finding = Finding::Token {
                    token_id: hit.token_id(),
                    tenant: hit.tenant(),
                    pass: hit.pass(),
                };
                let first = !std::mem::replace(&mut self.alerted_token, true);
                self.stop(
                    finding,
                    first,
                    reply,
                    &what,
                    "honeyhook_token_found",
                    observed,
                )
            }
            Verdict::Allow if !truncated => None,
            Verdict::Allow => self.unscreened(Unscreened::Truncated, observed),
            // The decode budget ran out, or a verdict this build does not know:
            // either way the body was not fully screened.
            _ => self.unscreened(Unscreened::Budget, observed),
        };
        if let Some(last) = step {
            return last;
        }
        if body.end_of_stream || truncated {
            self.finish();
        }
        if observed {
            Step::Silent
        } else {
            Step::Reply(reply(Response::RequestBody(BodyResponse {
                response: Some(CommonResponse::default()),
            })))
        }
    }

    /// The stream from Envoy failed with `status`. A message over the size
    /// limit is a body the filter could not see, and is answered by the
    /// policy for requests not fully screened; anything else ends the stream.
    fn broken(&mut self, status: &Status) -> Step {
        if status.code() == tonic::Code::OutOfRange && !self.logged {
            let step = self.unscreened(Unscreened::TooLarge, false);
            self.finish();
            // Nothing more can be read from this stream. Closing it after a
            // "continue" lets the rest of the request through, which is what
            // the policy said. Only a body message can be this large.
            let carry_on = Response::RequestBody(BodyResponse {
                response: Some(CommonResponse::default()),
            });
            return step.unwrap_or(Step::Last(reply(carry_on)));
        }
        // Envoy cancels the stream when the client goes away or the request
        // is over: that is not worth a line.
        if status.code() != tonic::Code::Cancelled {
            let why = format!("the stream from Envoy failed: {:?}", status.code());
            self.log(Some("error"), &why);
        }
        Step::Fail(Status::new(status.code(), "the stream from Envoy failed"))
    }

    /// The request was not fully screened: acts on the policy. Returns the
    /// step that stops the request, or `None` when it continues.
    fn unscreened(&mut self, why: Unscreened, observed: bool) -> Option<Step> {
        let (reply, text) = match why {
            Unscreened::Budget => (DENY_UNSCREENED, "decode budget exceeded"),
            Unscreened::Truncated => (
                DENY_UNSEEN,
                "Envoy sent only part of the body (BUFFERED_PARTIAL, body over its buffer limit)",
            ),
            Unscreened::TooLarge => (DENY_UNSEEN, "message over --max-message-mib, body not read"),
            Unscreened::NotSent => (
                DENY_UNSEEN,
                "Envoy is set not to send request bodies (request_body_mode NONE)",
            ),
            Unscreened::Encoded => (
                DENY_UNSEEN,
                "the body is compressed (content-encoding); put Envoy's decompressor filter before ext_proc",
            ),
        };
        let first = !std::mem::replace(&mut self.alerted_unscreened, true);
        match self.screener.on_budget {
            BudgetPolicy::Deny => {
                let what = format!("{reply} {text}");
                self.stop(
                    Finding::NotFullyScreened,
                    first,
                    reply.to_string(),
                    &what,
                    "honeyhook_not_fully_screened",
                    observed,
                )
            }
            BudgetPolicy::Allow => {
                if first {
                    self.alert(Finding::NotFullyScreened, Outcome::Allowed);
                }
                // A token found in another chunk is the more important thing to log.
                if !self.alerted_token {
                    self.note = Some(format!("{text}, not fully screened"));
                }
                None
            }
        }
    }

    /// Stops the request with a 403 whose body is `body`, unless the filter
    /// is in dry-run or Envoy is only observing; then it returns `None` and
    /// the request continues. `what` is for the log and holds no token.
    /// `first`: whether this is the first time this finding comes up in this
    /// request, so that it raises one alert.
    fn stop(
        &mut self,
        finding: Finding<'_>,
        first: bool,
        body: String,
        what: &str,
        details: &str,
        observed: bool,
    ) -> Option<Step> {
        if self.screener.dry_run || observed {
            let (outcome, why) = if self.screener.dry_run {
                (Outcome::DryRun, "dry-run")
            } else {
                // Envoy has forwarded the request already and ignores the answer.
                (Outcome::Allowed, "Envoy is in observability mode")
            };
            if first {
                self.alert(finding, outcome);
                self.note = Some(format!("{why}, would have answered {what}"));
            }
            return None;
        }
        self.alert(finding, Outcome::Denied);
        // A deny is always logged, even if the request's line was already
        // written when its headers or body seemed to be over.
        self.logged = false;
        self.log(Some(&DENIED.to_string()), what);
        let denied = ImmediateResponse {
            status: Some(HttpStatus {
                code: StatusCode::Forbidden as i32,
            }),
            headers: Some(HeaderMutation {
                set_headers: vec![HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "content-type".to_string(),
                        raw_value: b"application/json".to_vec(),
                        ..HeaderValue::default()
                    }),
                    append_action: HeaderAppendAction::OverwriteIfExistsOrAdd as i32,
                    ..HeaderValueOption::default()
                }],
                remove_headers: Vec::new(),
            }),
            body: body.into_bytes(),
            grpc_status: None,
            details: details.to_string(),
        };
        Some(Step::Last(reply(Response::ImmediateResponse(denied))))
    }

    fn alert(&self, finding: Finding<'_>, outcome: Outcome) {
        self.screener
            .alert(finding, outcome, self.request_id.as_deref());
    }

    /// The request body is over, or the stream is: writes the request's log
    /// line if it has not been written.
    fn finish(&mut self) {
        let note = self.note.take().unwrap_or_default();
        self.log(None, &note);
    }

    /// One line per request: what was done (`continue`, `403` or `error`), the
    /// body bytes seen, the time taken, and `what` happened. Never the body or
    /// a token value.
    fn log(&mut self, outcome: Option<&str>, what: &str) {
        if std::mem::replace(&mut self.logged, true) {
            return;
        }
        let line = format!(
            "{} {}B {}us {what}",
            outcome.unwrap_or("continue"),
            self.scanner.bytes_seen(),
            self.started.elapsed().as_micros()
        );
        (self.screener.log)(line.trim_end());
    }
}

/// A response with nothing set but the answer itself.
fn reply(response: Response) -> ProcessingResponse {
    ProcessingResponse {
        response: Some(response),
        ..ProcessingResponse::default()
    }
}

/// Whether the request says its body is compressed or otherwise encoded.
fn compressed(headers: &HttpHeaders) -> bool {
    let Some(map) = headers.headers.as_ref() else {
        return false;
    };
    map.headers
        .iter()
        .filter(|header| header.key.eq_ignore_ascii_case("content-encoding"))
        .any(|header| {
            let value = if header.raw_value.is_empty() {
                header.value.as_bytes()
            } else {
                &header.raw_value
            };
            let value = String::from_utf8_lossy(value);
            value
                .split(',')
                .map(str::trim)
                .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity"))
        })
}

/// The request's `x-request-id`, for alerts. Left out when it is missing, too
/// long, or holds anything but printable ASCII.
fn request_id(headers: &HttpHeaders) -> Option<String> {
    let header = headers
        .headers
        .as_ref()?
        .headers
        .iter()
        .find(|header| header.key.eq_ignore_ascii_case("x-request-id"))?;
    // Envoy sends the value in `raw_value`; older versions sent it in `value`.
    let value = if header.raw_value.is_empty() {
        header.value.as_bytes()
    } else {
        &header.raw_value
    };
    let fits = !value.is_empty() && value.len() <= MAX_REQUEST_ID;
    let text = std::str::from_utf8(value).ok()?;
    (fits && text.bytes().all(|b| b.is_ascii_graphic())).then(|| text.to_string())
}

/// The gRPC service Envoy calls.
struct Filter(Arc<Screener>);

/// The receiving end of a queue, as the stream of messages gRPC sends: here,
/// the filter's answers on one ext_proc stream, in order.
struct Queue<T>(mpsc::Receiver<T>);

impl<T> Stream for Queue<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        self.0.poll_recv(cx)
    }
}

#[tonic::async_trait]
impl ExternalProcessor for Filter {
    type ProcessStream = Queue<Result<ProcessingResponse, Status>>;

    async fn process(
        &self,
        request: tonic::Request<Streaming<ProcessingRequest>>,
    ) -> Result<tonic::Response<Self::ProcessStream>, Status> {
        let mut messages = request.into_inner();
        // Envoy sends one message and waits for its answer, so the queue stays short.
        let (answers, receiver) = mpsc::channel(4);
        let screener = Arc::clone(&self.0);
        tokio::spawn(async move {
            // The request is screened against the tokens in force when it began.
            let matcher = screener.matcher();
            let mut exchange = Exchange::new(&screener, &matcher);
            loop {
                let step = match messages.message().await {
                    // A scan can take a while (the decoding passes have a time
                    // budget of seconds), so the runtime is told this thread is busy.
                    Ok(Some(message)) => tokio::task::block_in_place(|| exchange.handle(message)),
                    Ok(None) => break,
                    Err(status) => exchange.broken(&status),
                };
                let sent = match step {
                    Step::Silent => continue,
                    Step::Reply(response) => answers.send(Ok(response)).await.is_ok(),
                    Step::Last(response) => {
                        let _ = answers.send(Ok(response)).await;
                        false
                    }
                    Step::Fail(status) => {
                        let _ = answers.send(Err(status)).await;
                        false
                    }
                };
                if !sent {
                    break;
                }
            }
            exchange.finish();
        });
        Ok(tonic::Response::new(Queue(receiver)))
    }
}

/// Accepts connections forever. Each is plain HTTP/2 (gRPC without TLS), as
/// Envoy's gRPC client speaks it to a cluster with `http2_protocol_options`.
async fn serve(listener: TcpListener, screener: Arc<Screener>, max_message: usize) {
    let service =
        ExternalProcessorServer::new(Filter(screener)).max_decoding_message_size(max_message);
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(_) => {
                // Most likely out of file descriptors; wait for some to close.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let service = service.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                let mut service = service.clone();
                service.call(request)
            });
            // An error here is a connection that broke; its requests have
            // logged what happened to them.
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

fn main() {
    let config = Config::parse(std::env::args().skip(1).collect()).unwrap_or_else(|e| fail(&e));
    let (path, addr) = (config.path.as_str(), config.addr.as_str());
    let tokens = std::fs::read(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    let screener =
        Screener::new(&tokens, config.manifest).map_err(|error| format!("{path}: {error}"));
    let reloader = config
        .reload
        .map(|every| (Reloader::new(path, config.manifest, &tokens), every));
    drop(tokens);
    let mut screener = screener
        .unwrap_or_else(|e| fail(&e))
        .decoding(config.passes, config.limits);
    screener.echo = config.echo;
    screener.dry_run = config.dry_run;
    // Without the option, a request that was not fully screened is denied.
    screener.on_budget = config.on_budget.unwrap_or(BudgetPolicy::Deny);
    if !config.alerts.is_empty() {
        let secret = std::env::var("HONEYHOOK_ALERT_SECRET").ok();
        let targets = config
            .alerts
            .iter()
            .cloned()
            .map(|target| match (target, &secret) {
                (Target::Webhook(webhook), Some(secret)) => {
                    webhook.signed_with(secret).map(Target::Webhook)
                }
                (target, _) => Ok(target),
            })
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_else(|e| fail(&format!("HONEYHOOK_ALERT_SECRET: {e}")));
        let alerts = Alerts::start(targets, log_line).unwrap_or_else(|e| fail(&e));
        screener.alerts = Some(alerts);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(&format!("cannot start the runtime: {e}")));
    let listener = runtime
        .block_on(TcpListener::bind(addr))
        .unwrap_or_else(|e| fail(&format!("{addr}: {e}")));
    let n = screener.matcher().token_count();
    let plural = if n == 1 { "" } else { "s" };
    let shown = if config.echo {
        "are shown the token found (--echo-token)"
    } else {
        "are not shown the token"
    };
    eprintln!(
        "honeyhook-envoy-filter: {n} token{plural}, listening on {addr} for Envoy ext_proc (gRPC, no TLS); denied users {shown}"
    );
    if !listener.local_addr().is_ok_and(|a| a.ip().is_loopback()) {
        eprintln!(
            "honeyhook-envoy-filter: WARNING: {addr} is not a loopback address. Nothing authenticates the caller: make sure only Envoy can reach this port"
        );
    }
    eprintln!("honeyhook-envoy-filter: passes: {:?}", config.passes);
    if config.passes != Passes::EXACT {
        eprintln!(
            "honeyhook-envoy-filter: decoding limits: {:?}",
            config.limits
        );
    }
    eprintln!(
        "honeyhook-envoy-filter: a request that is not fully screened: {:?}",
        screener.on_budget
    );
    if config.dry_run {
        eprintln!(
            "honeyhook-envoy-filter: DRY RUN: every request continues; would-be denies are logged"
        );
    }
    for target in &config.alerts {
        let shown = match target {
            Target::Stdout => "stdout".to_string(),
            Target::File(path) => path.display().to_string(),
            Target::Webhook(webhook) => webhook.address(),
        };
        eprintln!("honeyhook-envoy-filter: alerts are written to {shown}");
    }
    if let Some(every) = config.reload {
        eprintln!(
            "honeyhook-envoy-filter: {path} is checked every {} s and reloaded when it changes",
            every.as_secs()
        );
    }
    let screener = Arc::new(screener);
    if let Some((mut reloader, every)) = reloader {
        let screener = Arc::clone(&screener);
        // Its own thread, not a task: it reads a file and compiles a token set.
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(every);
                if let Some(line) = reloader.check(&screener) {
                    log_line(&line);
                }
            }
        });
    }
    runtime.block_on(serve(listener, screener, config.max_message));
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(2)
}

/// One line on stderr. Silent under test.
fn log_line(line: &str) {
    if cfg!(test) {
        return;
    }
    let _ = writeln!(std::io::stderr(), "{line}");
}

#[cfg(test)]
mod tests;
