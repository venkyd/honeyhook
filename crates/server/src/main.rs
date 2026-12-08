// Copyright 2026 Anthropic PBC
// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from src/main.rs of https://github.com/anthropics/honeytokens at
// commit 0d5f487 (version 0.2.0). Changes from upstream: token validation and
// the search moved into the honeyhook-core crate; added JSON manifest input,
// optional decoding passes with a decode budget, a fail-open or fail-closed
// choice for an exceeded budget, dry-run mode, reloading the tokens file
// without a restart, alerts, signed and hashed manifests, and warnings in the
// log about token expiry dates. What this server
// shares with honeyhook's other enforcement points lives in the
// honeyhook-enforce crate and is used from there: reading the tokens file
// (`TokenSource`, `registry_from`, `compile`), the `Reloader`, the options
// those programs have in common (`Options`, `parse_passes`, `BudgetPolicy`)
// and the deny reply (`deny_reply`, `DENY_REASON`, `DENY_UNSCREENED`). The HTTP
// handling and the signature check are upstream's.

//! A Claude Inference hooks endpoint that denies any request whose body
//! contains a planted honeytoken, and allows everything else.
//!
//! It is a drop-in replacement for `anthropics/honeytokens`: the same command
//! line, environment variables, tokens file and replies. See `USAGE` for what
//! it adds.

mod caller;

use std::io::Read;
use std::io::Write;
use std::net::TcpListener;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use caller::Caller;
use hmac::Hmac;
use hmac::Mac;
use honeyhook_alert::Alerts;
use honeyhook_alert::Target;
use honeyhook_core::Limits;
use honeyhook_core::Matcher;
use honeyhook_core::Pass;
use honeyhook_core::Passes;
use honeyhook_core::Registry;
use honeyhook_core::Verdict;
use honeyhook_core::alert::Alert;
use honeyhook_core::alert::AlertContext;
use honeyhook_core::alert::AlertLabels;
use honeyhook_core::alert::Finding;
use honeyhook_core::alert::Outcome;
use honeyhook_enforce::BudgetPolicy;
use honeyhook_enforce::DENY_UNSCREENED;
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
use sha2::Digest;
use sha2::Sha256;

// For what only the tests call; see the `Screener` methods at the end of this file.
#[cfg(test)]
use honeyhook_core::signature::PublicKey;
#[cfg(test)]
use honeyhook_enforce::DENY_REASON;
#[cfg(test)]
use honeyhook_enforce::registry_from;

/// Inference hooks request bodies can be up to 64 MiB.
const MAX_BODY: usize = 64 << 20;
/// The request line and headers together must fit in this many bytes.
const MAX_HEAD: usize = 32 << 10;
/// The most that one read takes from a connection.
const CHUNK: usize = 64 << 10;
/// A request must arrive in full within this long after the connection opens.
/// (The organization's verdict timeout is at most 10 s, so a slower request
/// has already failed.) Shorter under test, so the tests that wait for it are quick.
const TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });
/// Leave headroom below Claude's default five-second webhook deadline.
const HOOK_DECODE_TIME: Duration = Duration::from_secs(3);
const ALERT_METRICS_INTERVAL: Duration = Duration::from_secs(60);
/// A signed timestamp further than this from our clock is rejected (Standard Webhooks).
const TIMESTAMP_TOLERANCE_SECS: u64 = 300;
/// Connections are served by this many threads, unless HONEYTOKENS_THREADS says
/// otherwise; others wait in the listen backlog.
const THREADS: usize = 16;
const ALLOW: &str = r#"{"action":"allow"}"#;
const USAGE: &str = "usage: honeyhook-server [options] <tokens-file> [listen-address]   (default 127.0.0.1:8000)
  When a request is denied, the error message the user sees names the token found; --no-echo-token leaves it out.
  Set the environment variable HONEYTOKENS_SECRET to the whsec_... signing secret (or to the new and the old one, separated by a space, while rotating).
  Set HONEYTOKENS_THREADS to change how many requests are handled at once (default 16).
  HONEYHOOK_SECRET and HONEYHOOK_THREADS are read first if set.

options:
  --no-echo-token            leave the token out of the deny reason
  --audit-reference-ids     use an opaque per-request reference in denies and alerts
  --manifest                 the tokens file is a honeyhook JSON manifest, not one token per line
  --manifest-key <file>      the manifest must be signed: <file> holds the public key
                             (hhpk_...), and the signature is read from <tokens-file>.sig.
                             A manifest whose signature does not check out is not loaded.
                             Implies --manifest.
  --dry-run                  log what would be denied, but allow every request
  --passes <list>            decoding passes to run besides the exact search: a comma-separated
                             list of json, percent, base64, hex; or all; or exact (the default)
  --on-budget-exceeded <allow|deny>
                             what to answer when screening cannot finish. Required when
                             --passes enables any decoding.
  --decode-limit-mib <n>     most bytes the decoding passes may produce per request (default 256)
  --decode-time-ms <n>       time budget for decoding per request (default 3000)
  --verdict-timeout-ms <n>   optional server-side budget for reading and screening (1 to 10000)
  --decode-depth <n>         layers of base64 or hex decoded (default 2)
  --alerts <target>          write an alert (one line of OCSF JSON) for every request that is
                             denied, would be denied in dry-run, or is not fully screened.
                             The target is stdout, file:<path>, or http://host:port/path;
                             repeat the option for more than one. Set HONEYHOOK_ALERT_SECRET
                             to a whsec_... secret to sign what is sent to an http target.
  --alert-label <key=value>  add a label to every alert, under unmapped.labels: env=prod, say.
                             Repeat the option for more, up to 16. A key is 1 to 64 characters
                             from a-z, 0-9, _, . and -; a value is at most 256 bytes.
                             An alert also says who sent the request (account id, application,
                             session id, model) and carries the request's metadata as labels,
                             when the request has them; a label given here wins over one
                             from the request with the same key.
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
    audit_reference_ids: bool,
    verdict_timeout: Option<Duration>,
    /// `--alert-label`: the labels every alert carries.
    labels: AlertLabels,
    /// The options this server shares with the other enforcement points.
    common: Options,
}

impl Config {
    /// Upstream's command line (`[--no-echo-token] <tokens-file> [listen-address]`)
    /// parses as it does there. Every other option is an addition.
    fn parse(args: Vec<String>) -> Result<Config, String> {
        let mut config = Config {
            path: String::new(),
            addr: "127.0.0.1:8000".to_string(),
            echo: true,
            audit_reference_ids: false,
            verdict_timeout: None,
            labels: AlertLabels::new(),
            common: Options::new(),
        };
        config.common.limits.max_time = Some(HOOK_DECODE_TIME);
        let mut positional = Vec::new();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if !arg.starts_with("--") {
                positional.push(arg);
                continue;
            }
            let mut flag = Flag::new(&arg, &mut args, USAGE);
            match flag.name() {
                "--no-echo-token" => config.echo = false,
                "--audit-reference-ids" => config.audit_reference_ids = true,
                "--verdict-timeout-ms" => {
                    let millis = flag.number()?;
                    if !(1..=10_000).contains(&millis) {
                        return Err("--verdict-timeout-ms must be between 1 and 10000".into());
                    }
                    config.verdict_timeout = Some(Duration::from_millis(millis));
                }
                "--alert-label" => add_alert_label(&mut config.labels, &flag.value()?)?,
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

/// What every request is checked against: the signing keys, then the tokens.
struct Screener {
    /// The compiled token set. A reload swaps in a new one; a request that is
    /// being screened keeps the one it started with.
    matcher: RwLock<Arc<Matcher>>,
    /// Usually one; the new and the old one while the secret is being rotated.
    keys: Vec<Vec<u8>>,
    /// Whether a deny's reason names the token found (off with --no-echo-token).
    echo: bool,
    audit_reference_ids: bool,
    verdict_timeout: Option<Duration>,
    /// Whether every request is allowed, with would-be denies only logged.
    dry_run: bool,
    /// What to answer when the decoding passes could not finish.
    on_budget: BudgetPolicy,
    /// Where alerts go, if anywhere.
    alerts: Option<Alerts>,
    /// The labels every alert carries (`--alert-label`).
    labels: AlertLabels,
    /// How many alerts have been raised, for their ids.
    alert_count: AtomicU64,
    /// Called once the reply is on its way and before the alert is made.
    #[cfg(test)]
    after_reply: Option<Box<dyn Fn() + Send + Sync>>,
}

/// An alert that is decided on and not yet written. The verdict is sent
/// first; reading who sent the request out of its body comes after, so that
/// the reply never waits for it.
struct PendingAlert {
    /// When the verdict was reached, which is the alert's time.
    time_ms: u64,
    /// The alert's number, for its id.
    count: u64,
    /// The token found, as its id, its tenant and the pass that found it;
    /// `None` when the request was not fully screened.
    token: Option<(String, String, Pass)>,
    outcome: Outcome,
    /// The delivery id the request was signed with.
    request_id: String,
    /// The reference the verdict carries, if any.
    reference: Option<String>,
    /// The matcher that screened the body, which screens what the alert
    /// says about the caller.
    matcher: Arc<Matcher>,
}

impl Screener {
    /// A screener for the tokens of `registry`. `secrets`: the `whsec_...`
    /// signing secret from the Inference hooks settings page, or several
    /// separated by spaces.
    fn build(registry: &Registry, secrets: &str) -> Result<Screener, String> {
        let matcher = compile(registry, log_line)?;
        // Every secret listed must be good: a mistyped one is refused, not skipped.
        let decode = |secret: &str| {
            let key = B64.decode(secret.strip_prefix("whsec_")?).ok()?;
            (!key.is_empty()).then_some(key)
        };
        let keys = secrets
            .split_whitespace()
            .map(decode)
            .collect::<Option<Vec<_>>>()
            .filter(|keys| !keys.is_empty())
            .ok_or("HONEYTOKENS_SECRET is not set, or holds something other than whsec_ followed by the base64 key (or two of those, separated by a space)")?;
        Ok(Screener {
            matcher: RwLock::new(Arc::new(matcher)),
            keys,
            echo: true,
            audit_reference_ids: false,
            verdict_timeout: None,
            dry_run: false,
            on_budget: BudgetPolicy::Deny,
            alerts: None,
            labels: AlertLabels::new(),
            alert_count: AtomicU64::new(0),
            #[cfg(test)]
            after_reply: None,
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

    /// Screens a verified body. Returns the reply to send and a line for the
    /// log, which says what was found and never holds a token value.
    #[cfg(test)]
    fn decide(&self, body: &[u8]) -> (String, String) {
        self.decide_for(body, "")
    }

    #[cfg(test)]
    fn decide_for(&self, body: &[u8], request_id: &str) -> (String, String) {
        self.decide_before(body, request_id, None)
    }

    /// Screens the verified body and returns the reply and its redacted log
    /// line, with the alert written before it returns.
    #[cfg(test)]
    fn decide_before(
        &self,
        body: &[u8],
        request_id: &str,
        deadline: Option<Instant>,
    ) -> (String, String) {
        let (reply, what, pending) = self.decide_then(body, request_id, deadline);
        if let Some(pending) = pending {
            self.alert(pending, body);
        }
        (reply, what)
    }

    /// Screens the verified body and returns the reply, its redacted log
    /// line, and the alert to write once the reply has been sent, if there
    /// is one: see [`Screener::alert`].
    fn decide_then(
        &self,
        body: &[u8],
        request_id: &str,
        deadline: Option<Instant>,
    ) -> (String, String, Option<PendingAlert>) {
        let matcher = self.matcher();
        let verdict = match deadline {
            Some(deadline) => matcher.scan_before(body, deadline),
            None => matcher.scan(body),
        };
        let Some(finding) = Finding::from_verdict(&verdict) else {
            return (ALLOW.into(), ALLOW.into(), None);
        };
        let reference = (self.audit_reference_ids && !request_id.is_empty()).then(|| {
            // The signed delivery id is stable across retries. The digest fits
            // Claude's 50-character limit and keeps the delivery id out of the verdict.
            format!(
                "hh-{}",
                URL_SAFE_NO_PAD.encode(Sha256::digest(request_id.as_bytes()))
            )
        });
        let reference = reference.as_deref();
        // The alert for this verdict, if alerts are on: stamped now, written
        // after the reply.
        let pending = |outcome| {
            self.alerts.as_ref()?;
            let time_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            Some(PendingAlert {
                time_ms,
                count: self.alert_count.fetch_add(1, Ordering::Relaxed) + 1,
                token: match finding {
                    Finding::Token {
                        token_id,
                        tenant,
                        pass,
                    } => Some((token_id.to_owned(), tenant.to_owned(), pass)),
                    // Not fully screened, or a finding this build does not
                    // know, which is the same to the reader of the alert.
                    _ => None,
                },
                outcome,
                request_id: request_id.to_owned(),
                reference: reference.map(str::to_owned),
                matcher: Arc::clone(&matcher),
            })
        };
        let (reply, what) = match verdict {
            Verdict::Deny(hit) => {
                let id = reference.unwrap_or(hit.token_id());
                let quiet = deny_reply(id, None);
                let what = match hit.pass() {
                    Pass::Exact => quiet,
                    pass => format!("{quiet} pass={}", pass.name()),
                };
                // The token is echoed as it was planted, whatever encoding it
                // was found in, so that the parent agent's next request holds
                // it byte for byte and is stopped by the exact search.
                // A hashed manifest holds no token text, so there is nothing to echo.
                let token = hit.token().filter(|_| self.echo).map(|t| t.as_str());
                (deny_reply(id, token), what)
            }
            // The screening budget ran out, or a verdict this build does not know:
            // either way the body was not fully screened.
            _ => match self.on_budget {
                BudgetPolicy::Deny => {
                    let reply = match reference {
                        Some(id) => refusal_reply(UNSCREENED_REASON, id),
                        None => DENY_UNSCREENED.to_string(),
                    };
                    let what = format!("{reply} screening budget exceeded");
                    (reply, what)
                }
                BudgetPolicy::Allow => {
                    let what = format!("{ALLOW} screening budget exceeded, not fully screened");
                    return (ALLOW.into(), what, pending(Outcome::Allowed));
                }
            },
        };
        if self.dry_run {
            let what = format!("dry-run, would have answered {what}");
            (ALLOW.into(), what, pending(Outcome::DryRun))
        } else {
            (reply, what, pending(Outcome::Denied))
        }
    }

    /// Queues the alert `pending` for the request whose body is `body`.
    /// Never waits on the alert targets: an alert that cannot be queued is
    /// dropped, and the log says so.
    ///
    /// Who sent the request is read out of `body` here and nowhere else, on
    /// the thread that served the request and after its reply was sent: a
    /// request that raises no alert does not pay for it, and no reply waits
    /// for it. What is read is screened with the matcher that screened the
    /// body before it is used.
    fn alert(&self, pending: PendingAlert, body: &[u8]) {
        let Some(alerts) = &self.alerts else {
            return;
        };
        let PendingAlert {
            time_ms,
            count,
            token,
            outcome,
            request_id,
            reference,
            matcher,
        } = pending;
        let matcher = &*matcher;
        let caller = Caller::of(body);
        // The operator's labels, then the request's `metadata` in what room
        // they leave.
        let mut labels = self.labels.clone();
        for (key, value) in &caller.metadata {
            labels.offer(matcher, key, value);
        }
        // The hook's request names no agent, run or task, so the alert has
        // none. Each value is screened, and then all of them together.
        let context = AlertContext::new()
            .labels(&labels)
            .actor_id(caller.actor_id.as_deref())
            .source_application(caller.source_application.as_deref())
            .session_id(caller.session_id.as_deref())
            .model(caller.model.as_deref())
            .screened(matcher);
        let alert = Alert {
            time_ms,
            uid: &format!("hook-server-{time_ms}-{count}"),
            enforcement_point: "hook-server",
            // An id that holds a token is left out, so that the alert cannot.
            request_reference: Some(request_id.as_str()).filter(|id| {
                !id.is_empty() && matches!(matcher.scan(id.as_bytes()), Verdict::Allow)
            }),
            finding: match &token {
                Some((token_id, tenant, pass)) => Finding::Token {
                    token_id,
                    tenant,
                    pass: *pass,
                },
                None => Finding::NotFullyScreened,
            },
            outcome,
        };
        if !alerts.send(alert.to_ocsf_with_context(reference.as_deref(), &context)) {
            log_line("alert dropped by at least one target: queue full or writer stopped");
        }
    }

    /// Standard Webhooks check: `signatures` holds space-separated `v1,<base64>`
    /// values; one must be the HMAC-SHA256 of `{id}.{timestamp}.{body}` under one of
    /// our keys, and `timestamp` must be within tolerance of `now` (both Unix seconds).
    /// Keys are tried in order and the body is hashed once per key tried, so list the
    /// current secret first.
    fn verify(&self, id: &str, timestamp: &str, signatures: &str, body: &[u8], now: u64) -> bool {
        let Ok(signed_at) = timestamp.parse::<u64>() else {
            return false;
        };
        if now.abs_diff(signed_at) > TIMESTAMP_TOLERANCE_SECS {
            return false;
        }
        self.keys.iter().any(|key| {
            let expected = mac(key, id, timestamp, body);
            signatures
                .split_whitespace()
                .filter_map(|s| s.strip_prefix("v1,"))
                .filter_map(|s| B64.decode(s).ok())
                .any(|sig| expected.clone().verify_slice(&sig).is_ok()) // constant-time compare
        })
    }
}

/// What a reload of the tokens file does to a running server.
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

fn mac(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An environment variable under its honeyhook name or, failing that, upstream's.
fn env(name: &str) -> Result<String, std::env::VarError> {
    std::env::var(format!("HONEYHOOK_{name}"))
        .or_else(|_| std::env::var(format!("HONEYTOKENS_{name}")))
}

fn main() {
    let config = Config::parse(std::env::args().skip(1).collect()).unwrap_or_else(|e| fail(&e));
    let (path, addr, common) = (config.path.as_str(), config.addr.as_str(), &config.common);
    let secrets = env("SECRET").unwrap_or_default();
    let threads = match env("THREADS") {
        Err(std::env::VarError::NotPresent) => THREADS,
        set => set
            .ok()
            .and_then(|n| n.parse().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| fail("HONEYTOKENS_THREADS must be a whole number, 1 or more")),
    };
    // With --manifest-key: the public key, and the signature next to the manifest.
    let source = common.token_source(path).unwrap_or_else(|e| fail(&e));
    let signed = source.is_signed();
    let (registry, digest) = source.load().unwrap_or_else(|error| {
        fail(&match error {
            LoadError::Signature(e) => format!(
                "{}: {e}\n--manifest-key needs the manifest's signature there; make it with `honeyhook sign`",
                signature_path(path)
            ),
            // What is wrong inside an unsigned tokens file is said without its path.
            LoadError::Rejected(why) if !signed => why,
            error => format!("{path}: {error}"),
        })
    });
    let screener = Screener::build(&registry, &secrets)
        .map_err(|e| if signed { format!("{path}: {e}") } else { e });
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
    screener.audit_reference_ids = config.audit_reference_ids;
    screener.verdict_timeout = config.verdict_timeout;
    screener.labels = config.labels.clone();
    screener.dry_run = common.dry_run;
    screener.on_budget = common.on_budget.unwrap_or(BudgetPolicy::Deny);
    if !common.alerts.is_empty() {
        let secret = env("ALERT_SECRET").ok();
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
    let listener = TcpListener::bind(addr).unwrap_or_else(|e| fail(&format!("{addr}: {e}")));
    let n = screener.matcher().token_count();
    let plural = if n == 1 { "" } else { "s" };
    let hashed = screener.matcher().is_hashed();
    let shown = if hashed {
        "are not shown the token (a hashed manifest holds no token text)"
    } else if config.echo {
        "are shown the token found"
    } else {
        "are not shown the token (--no-echo-token)"
    };
    eprintln!(
        "honeyhook-server: {n} token{plural}, listening on {addr}, threads: {threads}; denied users {shown}"
    );
    if signed {
        eprintln!("honeyhook-server: the manifest's signature checked out");
    }
    eprintln!("honeyhook-server: passes: {:?}", common.passes);
    if common.passes != Passes::EXACT {
        eprintln!(
            "honeyhook-server: decoding limits: {:?}; when exceeded: {:?}",
            common.limits, screener.on_budget
        );
    }
    if let Some(timeout) = config.verdict_timeout {
        eprintln!(
            "honeyhook-server: server-side verdict budget: {} ms",
            timeout.as_millis()
        );
    }
    if common.dry_run {
        eprintln!(
            "honeyhook-server: DRY RUN: every request is allowed; would-be denies are logged"
        );
    }
    for target in &common.alerts {
        let shown = match target {
            Target::Stdout => "stdout".to_string(),
            Target::File(path) => path.display().to_string(),
            Target::Webhook(webhook) => webhook.address(),
        };
        eprintln!("honeyhook-server: alerts are written to {shown}");
    }
    if let Some(every) = common.reload {
        eprintln!(
            "honeyhook-server: {path} is checked every {} s and reloaded when it changes",
            every.as_secs()
        );
    }
    if expiry.is_on() {
        eprintln!(
            "honeyhook-server: expiry warnings start {} days ahead of a token's expiry date; an expired token is still matched",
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
    match reloader {
        None => serve(listener, &screener, threads),
        reloader => serve_reloading(listener, &screener, threads, reloader),
    }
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

/// Accepts connections forever on `threads` threads, one request per connection.
fn serve(listener: TcpListener, screener: &Screener, threads: usize) {
    serve_reloading(listener, screener, threads, None);
}

/// As [`serve`], and also checks the tokens file at the given interval.
fn serve_reloading(
    listener: TcpListener,
    screener: &Screener,
    threads: usize,
    reloader: Option<(Reloader, Duration)>,
) {
    let listener = &listener;
    std::thread::scope(|scope| {
        if let Some(alerts) = &screener.alerts {
            scope.spawn(move || loop {
                std::thread::sleep(ALERT_METRICS_INTERVAL);
                let metrics = alerts.metrics();
                log_line(&format!(
                    "alert_delivery queued_total={} delivered_total={} queue_dropped_total={} delivery_failed_total={}",
                    metrics.queued, metrics.delivered, metrics.queue_dropped, metrics.delivery_failed
                ));
            });
        }
        if let Some((mut reloader, every)) = reloader {
            scope.spawn(move || {
                loop {
                    std::thread::sleep(every);
                    for line in reloader.tick(screener, today_utc()) {
                        log_line(&line);
                    }
                }
            });
        }
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => handle(stream, screener),
                        // Most likely out of file descriptors; wait for some to close.
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            });
        }
    });
}

/// Reads one request, answers it, and closes the connection.
fn handle(mut stream: TcpStream, screener: &Screener) {
    let started = Instant::now();
    let verdict_deadline = screener.verdict_timeout.map(|timeout| started + timeout);
    let deadline = verdict_deadline.map_or(started + TIMEOUT, |end| end.min(started + TIMEOUT));
    let _ = stream.set_write_timeout(Some(TIMEOUT));
    // Headers: read until the blank line, and never past MAX_HEAD. A connection that
    // does not get that far is dropped without an answer.
    let mut head = Vec::new();
    let head_len = loop {
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let full = head.len() >= MAX_HEAD;
        if full || !read_some(&mut stream, &mut head, MAX_HEAD, deadline) {
            let why = if full {
                "dropped: headers over 32 KiB"
            } else {
                "dropped: closed or stalled before the headers ended"
            };
            log(started, None, head.len(), why);
            return;
        }
    };
    // Whatever came after the blank line is the start of the body.
    let mut body = head.split_off(head_len);
    let (status, reply, what, pending) = answer(
        &mut stream,
        &head,
        &mut body,
        deadline,
        verdict_deadline,
        screener,
    );
    // The log gets what the screener says happened, which never holds a token;
    // for a refusal, the first line of our answer.
    let what = what.unwrap_or_else(|| reply.lines().next().unwrap_or_default().to_string());
    log(started, Some(status), body.len(), &what);
    respond(&mut stream, status, &reply);
    if let Some((pending, length)) = pending {
        // The reply is complete: whoever reads it to the end of the stream
        // need not wait for the alert either.
        let _ = stream.shutdown(std::net::Shutdown::Write);
        #[cfg(test)]
        if let Some(after_reply) = &screener.after_reply {
            after_reply();
        }
        screener.alert(pending, &body[..length]);
    }
}

/// The status and reply for the request whose headers are `head`; when the body
/// was screened, a line for the log; and the alert to write once the reply has
/// been sent, if there is one, with the length of the body it is about. The method, the length and the 64 MiB cap are
/// judged from the headers, before waiting for the rest of `body`; the signature is
/// checked before the body is scanned.
fn answer(
    stream: &mut TcpStream,
    head: &[u8],
    body: &mut Vec<u8>,
    deadline: Instant,
    verdict_deadline: Option<Instant>,
    screener: &Screener,
) -> (u16, String, Option<String>, Option<(PendingAlert, usize)>) {
    let refuse = |status, why: &str| (status, format!("{why}\n"), None, None);
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    // The parser must find the end of the headers where we did.
    if request.parse(head) != Ok(httparse::Status::Complete(head.len())) {
        return refuse(400, "malformed request");
    }
    // The values of every header called `name`.
    let all = |name: &'static str| {
        let named = move |h: &&httparse::Header| h.name.eq_ignore_ascii_case(name);
        request.headers.iter().filter(named).map(|h| h.value)
    };
    // The first of them as text: "" when there is none, or it is not UTF-8.
    let first =
        |name| std::str::from_utf8(all(name).next().unwrap_or_default()).unwrap_or_default();
    if request.method != Some("POST") {
        return refuse(405, "POST only");
    }
    if all("transfer-encoding").next().is_some() {
        return refuse(
            411,
            "Transfer-Encoding is not accepted; send Content-Length",
        );
    }
    // A compressed body would be verified and searched as compressed bytes, so a
    // token inside it would be missed.
    if all("content-encoding").any(|v| !v.is_empty() && !v.eq_ignore_ascii_case(b"identity")) {
        return refuse(
            415,
            "Content-Encoding is not accepted; send the body uncompressed",
        );
    }
    // One Content-Length of plain digits, or several that agree; anything else is
    // refused, not guessed.
    let length = first("content-length");
    if length.is_empty()
        || !length.bytes().all(|b| b.is_ascii_digit())
        || all("content-length").any(|v| v != length.as_bytes())
    {
        return refuse(
            411,
            "Content-Length missing, not a number, or repeated with different values",
        );
    }
    // All digits, so parsing fails only when the number is too big for a usize.
    let length = length.parse().unwrap_or(usize::MAX);
    if length > MAX_BODY {
        return refuse(413, "body over 64 MiB");
    }
    // Body: exactly Content-Length bytes; reads stop there.
    body.reserve(length.saturating_sub(body.len()));
    while body.len() < length {
        if !read_some(stream, body, length, deadline) {
            return refuse(
                400,
                "body ended or stalled before Content-Length bytes arrived",
            );
        }
    }
    let body = &body[..length];
    let (id, timestamp, signatures) = (
        first("webhook-id"),
        first("webhook-timestamp"),
        first("webhook-signature"),
    );
    if !screener.verify(id, timestamp, signatures, body, unix_now()) {
        return refuse(
            401,
            "signature or timestamp missing or wrong\ncheck that HONEYTOKENS_SECRET is the current signing secret and that this server's clock is within 5 minutes of the correct time",
        );
    }
    let (reply, what, pending) = screener.decide_then(body, id, verdict_deadline);
    let pending = pending.map(|pending| (pending, length));
    (200, reply, Some(what), pending)
}

/// One line on stderr per connection: the status sent (`-` when the connection was
/// dropped unanswered), the bytes received (of the body, when there was an answer),
/// the time taken, and `what` happened. Never the transcript or a token value.
/// Silent under test.
fn log(started: Instant, status: Option<u16>, bytes: usize, what: &str) {
    let status = status.map_or("-".to_string(), |s| s.to_string());
    log_line(&format!(
        "{status} {bytes}B {}us {what}",
        started.elapsed().as_micros()
    ));
}

/// One line on stderr. Silent under test.
fn log_line(line: &str) {
    if cfg!(test) {
        return;
    }
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// One read into `buf`, never growing it past `limit` bytes, before `deadline`;
/// false once the connection has closed, failed, or run out of time. (True with
/// nothing read when a signal interrupted the read: the caller just reads again.)
fn read_some(stream: &mut TcpStream, buf: &mut Vec<u8>, limit: usize, deadline: Instant) -> bool {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
        return false;
    }
    let mut chunk = [0u8; CHUNK];
    let room = limit.saturating_sub(buf.len()).min(CHUNK);
    match stream.read(&mut chunk[..room]) {
        Ok(n) if n > 0 => {
            buf.extend_from_slice(&chunk[..n]);
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => true,
        _ => false,
    }
}

/// Writes the whole response; the connection closes when the caller returns.
/// After a refusal (any status but 200) it then reads and discards whatever
/// still arrives, for up to a second, because closing with unread bytes would
/// reset the connection and lose the response.
fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        _ => "Error",
    };
    let kind = if status == 200 {
        "application/json"
    } else {
        "text/plain"
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    if status != 200 {
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut sink = Vec::new();
        while read_some(stream, &mut sink, CHUNK, deadline) {
            sink.clear();
        }
    }
}

/// What the tests call on `Screener` that the server itself does not. The
/// server reads its tokens through a `TokenSource`; the tests hand them over
/// as text. And upstream's tests ask which token was found by its position in
/// the file. Kept here so `upstream_tests.rs` can stay byte for byte what
/// upstream ships.
#[cfg(test)]
impl Screener {
    /// `lines`: one token per line; blank lines and lines starting with `#`
    /// are ignored, surrounding whitespace is trimmed. `secrets`: as for `build`.
    ///
    /// Tokens get the ids `canary-1`, `canary-2`, ... in file order, as upstream numbers them.
    fn new(lines: &str, secrets: &str) -> Result<Screener, String> {
        Self::build(&registry_from(lines.as_bytes(), false, None)?, secrets)
    }

    /// `manifest`: the bytes of a honeyhook JSON manifest. Tokens keep the ids it gives them.
    fn from_manifest(manifest: &[u8], secrets: &str) -> Result<Screener, String> {
        Self::build(&registry_from(manifest, true, None)?, secrets)
    }

    /// As `from_manifest`, for a manifest that must carry a good signature.
    fn from_signed_manifest(
        manifest: &[u8],
        signature: &[u8],
        key: &PublicKey,
        secrets: &str,
    ) -> Result<Screener, String> {
        Self::build(
            &registry_from(manifest, true, Some((signature, key)))?,
            secrets,
        )
    }

    /// The position in the tokens file of the first token found in `body`, if any.
    fn scan(&self, body: &[u8]) -> Option<usize> {
        let matcher = self.matcher();
        let id = matcher.scan(body).hit()?.token_id();
        Some(id.strip_prefix("canary-")?.parse::<usize>().ok()? - 1)
    }

    /// The deny reply for the token at position `i`, without the token in it.
    fn deny(&self, i: usize, echo: bool) -> String {
        assert!(
            !echo,
            "upstream's tests only ask for the reply without the token"
        );
        deny_reply(&format!("canary-{}", i + 1), None)
    }
}

/// Upstream's test file, unchanged. It must keep passing.
#[cfg(test)]
#[rustfmt::skip]
#[allow(clippy::all)]
mod upstream_tests;

#[cfg(test)]
mod tests;
