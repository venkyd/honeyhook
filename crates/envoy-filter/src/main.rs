// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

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
use honeyhook_core::Matcher;
use honeyhook_core::Pass;
use honeyhook_core::Passes;
use honeyhook_core::Registry;
use honeyhook_core::StreamScanner;
use honeyhook_core::Verdict;
use honeyhook_core::alert::Alert;
use honeyhook_core::alert::AlertContext;
use honeyhook_core::alert::AlertLabels;
use honeyhook_core::alert::CONTEXT_VALUE_MAX_BYTES;
use honeyhook_core::alert::Finding;
use honeyhook_core::alert::MAX_LABELS;
use honeyhook_core::alert::Outcome;
use honeyhook_core::alert::label_key_fits;
use honeyhook_enforce::BUDGET_EXCEEDED;
use honeyhook_enforce::BudgetPolicy;
use honeyhook_enforce::EXPIRY_CHECK_INTERVAL;
use honeyhook_enforce::ExpiryWatch;
use honeyhook_enforce::Flag;
use honeyhook_enforce::LoadError;
use honeyhook_enforce::Options;
use honeyhook_enforce::Reloadable;
use honeyhook_enforce::Reloader;
use honeyhook_enforce::UNSCREENED_REASON;
use honeyhook_enforce::add_alert_label;
use honeyhook_enforce::compile;
use honeyhook_enforce::deny_reply;
use honeyhook_enforce::refusal_reply;
use honeyhook_enforce::signature_path;
use honeyhook_enforce::today_utc;
use hyper_util::rt::TokioExecutor;
use hyper_util::rt::TokioIo;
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
/// An `x-request-id` longer than this is not put into an alert.
const MAX_REQUEST_ID: usize = 256;
/// The HTTP status of a denied request.
const DENIED: u16 = 403;
/// The `reference_id` of the reply when Envoy handed over only part of the
/// body, or none of it, and the policy is to deny.
const BODY_NOT_SEEN: &str = "body-not-fully-seen";
const USAGE: &str = "usage: honeyhook-envoy-filter [options] <tokens-file> [listen-address]   (default 127.0.0.1:9001)
  An Envoy external-processing (ext_proc) gRPC server. Envoy sends it each request body; a body
  that holds a token is answered with 403 and is not forwarded.
  Nothing authenticates the caller: keep the listen address on loopback or a private network
  that only Envoy can reach.

options:
  --echo-token               name the token found in the 403 body (default: only its id)
  --manifest                 the tokens file is a honeyhook JSON manifest, not one token per line
  --manifest-key <file>      the manifest must be signed: <file> holds the public key
                             (hhpk_...), and the signature is read from <tokens-file>.sig.
                             A manifest whose signature does not check out is not loaded.
                             Implies --manifest.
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
  --actor-header <name>      the request header whose value an alert gives as the account that
                             made the request (unmapped.actor_id)
  --source-application-header <name>
                             the same for the product or application the request came
                             through (unmapped.source_application)
  --session-header <name>    the same for the session's id (unmapped.session_id)
  --model-header <name>      the same for the model (unmapped.model)
  --agent-header <name>      the same for the agent, as the host names it (unmapped.agent_id)
  --run-header <name>        the same for the id of one run of the agent (unmapped.run_id)
  --task-header <name>       the same for the id of the task the run is for (unmapped.task_id)
                             None is set by default. A value is used only if the request has
                             the header once, it is 1 to 256 bytes of UTF-8 without control
                             characters, and it holds no token; otherwise the alert leaves it
                             out. The headers describe the caller and do not authenticate it:
                             name headers that Envoy itself sets or overwrites. They need
                             request_header_mode: SEND, which is Envoy's default.
  --alert-label <key=value>  add a label to every alert, under unmapped.labels: env=prod, say.
                             Repeat the option for more, up to 16. A key is 1 to 64 characters
                             from a-z, 0-9, _, . and -; a value is at most 256 bytes.
  --alert-label-header <key=name>
                             add a label whose value is read from the request header <name>,
                             under the same rules as --actor-header. Repeat for more. A label
                             from --alert-label wins over one from a header with the same key.
  --reload-secs <n>          look at the tokens file every n seconds and load it when it has
                             changed, without a restart. A file that does not load leaves the
                             tokens already in force. Replace the file by renaming a new one
                             over it, so a half-written file is never read.
  --expiry-warning-days <n>  warn in the log about every active token whose expiry date is n
                             days away or less, or has passed: at start, after a reload and
                             once a day
                             (default 30; 0 turns the warnings off). An expired token is still
                             matched, as a retired token is: the warning changes nothing else.";

/// The command line, parsed.
#[derive(Debug, PartialEq, Eq)]
struct Config {
    path: String,
    addr: String,
    echo: bool,
    /// The largest message accepted from Envoy, in bytes.
    max_message: usize,
    /// What alerts say about the caller, and where it is read from.
    context: ContextSource,
    /// The options this filter shares with the other enforcement points.
    common: Options,
}

/// Where an alert's caller context comes from: the request headers named on
/// the command line, and the labels given there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ContextSource {
    /// Header names, in lower case.
    actor: Option<String>,
    source_application: Option<String>,
    session: Option<String>,
    model: Option<String>,
    agent: Option<String>,
    run: Option<String>,
    task: Option<String>,
    /// `--alert-label`: the labels every alert carries.
    labels: AlertLabels,
    /// `--alert-label-header`: a label's key, and the header its value is
    /// read from.
    label_headers: Vec<(String, String)>,
}

/// What one request's headers said about its caller. Not yet screened: that
/// is done if an alert is written.
#[derive(Default)]
struct Caller {
    actor: Option<String>,
    source_application: Option<String>,
    session: Option<String>,
    model: Option<String>,
    agent: Option<String>,
    run: Option<String>,
    task: Option<String>,
    labels: Vec<(String, String)>,
}

impl ContextSource {
    /// Reads the caller out of a request's headers. Does nothing when no
    /// header was named.
    fn read(&self, headers: &HttpHeaders) -> Caller {
        let value = |name: &Option<String>| single_header(headers, name.as_deref()?);
        Caller {
            actor: value(&self.actor),
            source_application: value(&self.source_application),
            session: value(&self.session),
            model: value(&self.model),
            agent: value(&self.agent),
            run: value(&self.run),
            task: value(&self.task),
            labels: self
                .label_headers
                .iter()
                .filter_map(|(key, name)| Some((key.clone(), single_header(headers, name)?)))
                .collect(),
        }
    }

    /// Takes the value of `--alert-label-header`: `key=name`.
    fn add_label_header(&mut self, option: &str) -> Result<(), String> {
        let (key, name) = option
            .split_once('=')
            .ok_or("--alert-label-header needs key=header-name")?;
        if !label_key_fits(key) {
            return Err(format!(
                "--alert-label-header: {}",
                honeyhook_core::alert::AlertLabelError::Key
            ));
        }
        if self.label_headers.iter().any(|(known, _)| known == key) {
            return Err(format!(
                "--alert-label-header {key}: this key has a header already"
            ));
        }
        if self.label_headers.len() >= MAX_LABELS {
            return Err(format!(
                "--alert-label-header: at most {MAX_LABELS} labels can be read from headers"
            ));
        }
        let name = header_name("--alert-label-header", name.to_string())?;
        self.label_headers.push((key.to_string(), name));
        Ok(())
    }
}

/// A header name given on the command line, in lower case. Refused unless it
/// is made of the characters a header name may have, and if it starts with
/// `--`: that is the next option, after a name that was forgotten.
fn header_name(option: &str, name: String) -> Result<String, String> {
    if name.starts_with("--") {
        return Err(format!(
            "{option} needs the name of a request header, and was given what looks like another \
             option"
        ));
    }
    let good = !name.is_empty()
        && name.len() <= 256
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if good {
        Ok(name.to_ascii_lowercase())
    } else {
        Err(format!("{option} needs the name of a request header"))
    }
}

impl Config {
    fn parse(args: Vec<String>) -> Result<Config, String> {
        let mut config = Config {
            path: String::new(),
            addr: DEFAULT_ADDR.to_string(),
            echo: false,
            max_message: MAX_MESSAGE_MIB << 20,
            context: ContextSource::default(),
            common: Options::new(),
        };
        let mut positional = Vec::new();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if !arg.starts_with("--") {
                positional.push(arg);
                continue;
            }
            let mut flag = Flag::new(&arg, &mut args, USAGE);
            match flag.name() {
                "--echo-token" => config.echo = true,
                "--max-message-mib" => {
                    let mib = usize::try_from(flag.number()?).unwrap_or(usize::MAX);
                    if mib == 0 {
                        return Err("--max-message-mib must be 1 or more".into());
                    }
                    config.max_message = mib.saturating_mul(1 << 20);
                }
                name @ ("--actor-header"
                | "--source-application-header"
                | "--session-header"
                | "--model-header"
                | "--agent-header"
                | "--run-header"
                | "--task-header") => {
                    let header = Some(header_name(name, flag.value()?)?);
                    let context = &mut config.context;
                    match name {
                        "--actor-header" => context.actor = header,
                        "--source-application-header" => context.source_application = header,
                        "--session-header" => context.session = header,
                        "--model-header" => context.model = header,
                        "--agent-header" => context.agent = header,
                        "--run-header" => context.run = header,
                        _ => context.task = header,
                    }
                }
                "--alert-label" => add_alert_label(&mut config.context.labels, &flag.value()?)?,
                "--alert-label-header" => config.context.add_label_header(&flag.value()?)?,
                _ if config.common.accept(&mut flag)? => {}
                _ => return Err(USAGE.into()),
            }
        }
        match <[String; 2]>::try_from(positional) {
            Ok([path, addr]) => (config.path, config.addr) = (path, addr),
            Err(mut one) if one.len() == 1 => config.path = one.remove(0),
            Err(_) => return Err(USAGE.into()),
        }
        config.common.require_budget_policy("request")?;
        Ok(config)
    }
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
    /// What alerts say about the caller, and where it is read from.
    context: ContextSource,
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
    /// The filter itself reads its tokens through a `TokenSource`.
    #[cfg(test)]
    fn new(tokens: &[u8], manifest: bool) -> Result<Screener, String> {
        Self::for_registry(&honeyhook_enforce::registry_from(tokens, manifest, None)?)
    }

    /// A screener for the tokens of `registry`.
    fn for_registry(registry: &Registry) -> Result<Screener, String> {
        let matcher = compile(registry, log_line)?;
        Ok(Screener {
            matcher: RwLock::new(Arc::new(matcher)),
            echo: false,
            dry_run: false,
            on_budget: BudgetPolicy::Deny,
            alerts: None,
            context: ContextSource::default(),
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

    /// Queues an alert, if alerts are on. Never waits: an alert that cannot be
    /// queued is dropped, and the log says so.
    ///
    /// `caller` is what the request's headers said about who sent it. It is
    /// screened here, with the matcher that screens the request: each value
    /// is left out unless nothing is found in it, and all of them are if
    /// anything is found in them joined together.
    fn alert(
        &self,
        finding: Finding<'_>,
        outcome: Outcome,
        request_id: Option<&str>,
        caller: &Caller,
        matcher: &Matcher,
    ) {
        let Some(alerts) = &self.alerts else {
            return;
        };
        let mut labels = self.context.labels.clone();
        for (key, value) in &caller.labels {
            labels.offer(matcher, key, value);
        }
        // Each value alone, and then all of them joined: a token cut in
        // pieces across several headers is not written in pieces.
        let context = AlertContext::new()
            .actor_id(caller.actor.as_deref())
            .source_application(caller.source_application.as_deref())
            .session_id(caller.session.as_deref())
            .model(caller.model.as_deref())
            .agent_id(caller.agent.as_deref())
            .run_id(caller.run.as_deref())
            .task_id(caller.task.as_deref())
            .labels(&labels)
            .screened(matcher);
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
        if !alerts.send(alert.to_ocsf_with_context(None, &context)) {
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

/// What a reload of the tokens file does to a running filter.
impl Reloadable for Screener {
    /// Replaces the token set with the one in `registry`, the new contents of
    /// the tokens file, keeping the decoding settings.
    fn install(&self, registry: &Registry) -> Result<(usize, usize), String> {
        let old = self.matcher();
        let new = compile(registry, log_line)?
            .with_passes(old.passes())
            .with_limits(old.limits());
        let counts = (old.token_count(), new.token_count());
        self.swap(new);
        Ok(counts)
    }

    fn token_count(&self) -> usize {
        self.matcher().token_count()
    }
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
    /// What the request's headers said about its caller, once they have
    /// been seen. Unscreened, and never logged.
    caller: Caller,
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
            caller: Caller::default(),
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
                self.caller = self.screener.context.read(&headers);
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
        let (reference, text) = match why {
            Unscreened::Budget => (BUDGET_EXCEEDED, "decode budget exceeded"),
            Unscreened::Truncated => (
                BODY_NOT_SEEN,
                "Envoy sent only part of the body (BUFFERED_PARTIAL, body over its buffer limit)",
            ),
            Unscreened::TooLarge => (
                BODY_NOT_SEEN,
                "message over --max-message-mib, body not read",
            ),
            Unscreened::NotSent => (
                BODY_NOT_SEEN,
                "Envoy is set not to send request bodies (request_body_mode NONE)",
            ),
            Unscreened::Encoded => (
                BODY_NOT_SEEN,
                "the body is compressed (content-encoding); put Envoy's decompressor filter before ext_proc",
            ),
        };
        let first = !std::mem::replace(&mut self.alerted_unscreened, true);
        match self.screener.on_budget {
            BudgetPolicy::Deny => {
                let reply = refusal_reply(UNSCREENED_REASON, reference);
                let what = format!("{reply} {text}");
                self.stop(
                    Finding::NotFullyScreened,
                    first,
                    reply,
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
        self.screener.alert(
            finding,
            outcome,
            self.request_id.as_deref(),
            &self.caller,
            self.matcher,
        );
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

/// The value of the request header `name` (in lower case), for an alert's
/// caller context: only if the request has the header exactly once, and the
/// value is UTF-8 of a length an alert can carry. Not yet screened.
fn single_header(headers: &HttpHeaders, name: &str) -> Option<String> {
    let mut found = headers
        .headers
        .as_ref()?
        .headers
        .iter()
        .filter(|header| header.key.eq_ignore_ascii_case(name));
    let header = found.next()?;
    // With more than one there is no telling which the proxy set.
    if found.next().is_some() {
        return None;
    }
    // Envoy sends the value in `raw_value`; older versions sent it in `value`.
    let value = if header.raw_value.is_empty() {
        header.value.as_bytes()
    } else {
        &header.raw_value
    };
    if value.len() > CONTEXT_VALUE_MAX_BYTES {
        return None;
    }
    std::str::from_utf8(value).ok().map(str::to_string)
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
    let (path, addr, common) = (config.path.as_str(), config.addr.as_str(), &config.common);
    // With --manifest-key: the public key, and the signature next to the manifest.
    let source = common.token_source(path).unwrap_or_else(|e| fail(&e));
    let signed = source.is_signed();
    let (registry, digest) = source.load().unwrap_or_else(|error| {
        fail(&match error {
            LoadError::Signature(e) => format!(
                "{}: {e}\n--manifest-key needs the manifest's signature there; make it with `honeyhook sign`",
                signature_path(path)
            ),
            error => format!("{path}: {error}"),
        })
    });
    let screener = Screener::for_registry(&registry).map_err(|error| format!("{path}: {error}"));
    // The dates are kept for the expiry warnings; the tokens are not.
    let mut expiry = ExpiryWatch::new(common.expiry_warning_days);
    expiry.load(&registry);
    drop(registry);
    let reloader = common
        .reload
        .map(|every| (Reloader::new(source, digest), every));
    let mut screener = screener
        .unwrap_or_else(|e| fail(&e))
        .decoding(common.passes, common.limits);
    screener.echo = config.echo;
    screener.dry_run = common.dry_run;
    // Without the option, a request that was not fully screened is denied.
    screener.on_budget = common.on_budget.unwrap_or(BudgetPolicy::Deny);
    screener.context = config.context.clone();
    if !common.alerts.is_empty() {
        let secret = std::env::var("HONEYHOOK_ALERT_SECRET").ok();
        let targets = common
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
    if signed {
        eprintln!("honeyhook-envoy-filter: the manifest's signature checked out");
    }
    eprintln!("honeyhook-envoy-filter: passes: {:?}", common.passes);
    if common.passes != Passes::EXACT {
        eprintln!(
            "honeyhook-envoy-filter: decoding limits: {:?}",
            common.limits
        );
    }
    eprintln!(
        "honeyhook-envoy-filter: a request that is not fully screened: {:?}",
        screener.on_budget
    );
    if common.dry_run {
        eprintln!(
            "honeyhook-envoy-filter: DRY RUN: every request continues; would-be denies are logged"
        );
    }
    for target in &common.alerts {
        let shown = match target {
            Target::Stdout => "stdout".to_string(),
            Target::File(path) => path.display().to_string(),
            Target::Webhook(webhook) => webhook.address(),
        };
        eprintln!("honeyhook-envoy-filter: alerts are written to {shown}");
    }
    if let Some(every) = common.reload {
        eprintln!(
            "honeyhook-envoy-filter: {path} is checked every {} s and reloaded when it changes",
            every.as_secs()
        );
    }
    if expiry.is_on() {
        eprintln!(
            "honeyhook-envoy-filter: expiry warnings start {} days ahead of a token's expiry date; an expired token is still matched",
            common.expiry_warning_days
        );
        for line in expiry.lines_now() {
            log_line(&line);
        }
    }
    // The warnings come again each day: from the reloader when there is one.
    let reloader = match reloader {
        Some((reloader, every)) => Some((reloader.with_expiry(expiry), every)),
        None => {
            warn_of_expiry_daily(expiry);
            None
        }
    };
    let screener = Arc::new(screener);
    if let Some((mut reloader, every)) = reloader {
        let screener = Arc::clone(&screener);
        // Its own thread, not a task: it reads a file and compiles a token set.
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(every);
                for line in reloader.tick(&screener, today_utc()) {
                    log_line(&line);
                }
            }
        });
    }
    runtime.block_on(serve(listener, screener, config.max_message));
}

/// Without a reloader to do it, looks at the date every hour, so that the
/// expiry warnings come again each day. Starts nothing when they are off.
fn warn_of_expiry_daily(mut expiry: ExpiryWatch) {
    if !expiry.is_on() {
        return;
    }
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(EXPIRY_CHECK_INTERVAL);
            for line in expiry.lines_now() {
                log_line(&line);
            }
        }
    });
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
