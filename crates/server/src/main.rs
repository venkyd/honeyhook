// Copyright 2026 Anthropic PBC
// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from src/main.rs of https://github.com/anthropics/honeytokens at
// commit 0d5f487 (version 0.2.0). Changes from upstream: token validation and
// the search moved into the honeyhook-core crate; added JSON manifest input,
// optional decoding passes with a decode budget, a fail-open or fail-closed
// choice for an exceeded budget, dry-run mode, reloading the tokens file
// without a restart, alerts, and signed and hashed manifests. The HTTP handling and the signature check
// are upstream's. The HTTP handling and the signature check are upstream's.

//! A Claude Inference hooks endpoint that denies any request whose body
//! contains a planted honeytoken, and allows everything else.
//!
//! It is a drop-in replacement for `anthropics/honeytokens`: the same command
//! line, environment variables, tokens file and replies. See `USAGE` for what
//! it adds.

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
use hmac::Hmac;
use hmac::Mac;
use honeyhook_alert::Alerts;
use honeyhook_alert::Target;
use honeyhook_core::Limits;
use honeyhook_core::ManifestError;
use honeyhook_core::Matcher;
use honeyhook_core::Pass;
use honeyhook_core::Passes;
use honeyhook_core::Registry;
use honeyhook_core::Verdict;
use honeyhook_core::alert::Alert;
use honeyhook_core::alert::Finding;
use honeyhook_core::alert::Outcome;
use honeyhook_core::signature::PublicKey;
use sha2::Digest;
use sha2::Sha256;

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
/// A signed timestamp further than this from our clock is rejected (Standard Webhooks).
const TIMESTAMP_TOLERANCE_SECS: u64 = 300;
/// Connections are served by this many threads, unless HONEYTOKENS_THREADS says
/// otherwise; others wait in the listen backlog.
const THREADS: usize = 16;
/// The decoding passes may take this long per request unless --decode-time-ms
/// says otherwise. Half the longest verdict timeout an organization can set.
const DECODE_TIME: Duration = Duration::from_secs(5);
const ALLOW: &str = r#"{"action":"allow"}"#;
const DENY_REASON: &str = "This request contains a string your organization has blocked";
/// The reply when the decode budget ran out and the policy is to deny.
const DENY_UNSCREENED: &str = r#"{"action":"deny","deny_reason":"This request could not be fully screened for strings your organization has blocked.","reference_id":"budget-exceeded"}"#;
const USAGE: &str = "usage: honeyhook-server [options] <tokens-file> [listen-address]   (default 127.0.0.1:8000)
  When a request is denied, the error message the user sees names the token found; --no-echo-token leaves it out.
  Set the environment variable HONEYTOKENS_SECRET to the whsec_... signing secret (or to the new and the old one, separated by a space, while rotating).
  Set HONEYTOKENS_THREADS to change how many requests are handled at once (default 16).
  HONEYHOOK_SECRET and HONEYHOOK_THREADS are read first if set.

options:
  --no-echo-token            leave the token out of the deny reason
  --manifest                 the tokens file is a honeyhook JSON manifest, not one token per line
  --manifest-key <file>      the manifest must be signed: <file> holds the public key
                             (hhpk_...), and the signature is read from <tokens-file>.sig.
                             A manifest whose signature does not check out is not loaded.
                             Implies --manifest.
  --dry-run                  log what would be denied, but allow every request
  --passes <list>            decoding passes to run besides the exact search: a comma-separated
                             list of json, percent, base64, hex; or all; or exact (the default)
  --on-budget-exceeded <allow|deny>
                             what to answer when the decoding passes hit a limit before they
                             finish. Required when --passes enables any decoding.
  --decode-limit-mib <n>     most bytes the decoding passes may produce per request (default 256)
  --decode-time-ms <n>       most time the decoding passes may take per request (default 5000)
  --decode-depth <n>         layers of base64 or hex decoded (default 2)
  --alerts <target>          write an alert (one line of OCSF JSON) for every request that is
                             denied, would be denied in dry-run, or is not fully screened.
                             The target is stdout, file:<path>, or http://host:port/path;
                             repeat the option for more than one. Set HONEYHOOK_ALERT_SECRET
                             to a whsec_... secret to sign what is sent to an http target.
  --reload-secs <n>          look at the tokens file every n seconds and load it when it has
                             changed, without a restart. A file that does not load leaves the
                             tokens already in force. Replace the file by renaming a new one
                             over it, so a half-written file is never read.";

/// What to answer when the decoding passes could not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BudgetPolicy {
    /// Fail open: let the request through, and log it.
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
    /// How often to look for a changed tokens file; `None` means never.
    reload: Option<Duration>,
    /// Where alerts are written; empty means nowhere.
    alerts: Vec<Target>,
    /// File holding the public key manifests must be signed with, if any.
    manifest_key: Option<String>,
}

impl Config {
    /// Upstream's command line (`[--no-echo-token] <tokens-file> [listen-address]`)
    /// parses as it does there. Every other option is an addition.
    fn parse(args: Vec<String>) -> Result<Config, String> {
        let mut config = Config {
            path: String::new(),
            addr: "127.0.0.1:8000".to_string(),
            echo: true,
            manifest: false,
            dry_run: false,
            passes: Passes::EXACT,
            on_budget: None,
            limits: Limits {
                max_time: Some(DECODE_TIME),
                ..Limits::default()
            },
            reload: None,
            alerts: Vec::new(),
            manifest_key: None,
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
            match name {
                "--no-echo-token" => config.echo = false,
                "--manifest" => config.manifest = true,
                "--manifest-key" => {
                    config.manifest_key = Some(value()?);
                    config.manifest = true;
                }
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
                    let mib = usize::try_from(number(value()?)?).unwrap_or(usize::MAX);
                    config.limits.max_decoded_bytes = mib.saturating_mul(1 << 20);
                }
                "--decode-time-ms" => {
                    config.limits.max_time = Some(Duration::from_millis(number(value()?)?));
                }
                "--alerts" => config.alerts.push(Target::parse(&value()?)?),
                "--reload-secs" => {
                    let secs = number(value()?)?;
                    if secs == 0 {
                        return Err("--reload-secs must be 1 or more".into());
                    }
                    config.reload = Some(Duration::from_secs(secs));
                }
                "--decode-depth" => {
                    config.limits.max_depth = u8::try_from(number(value()?)?).unwrap_or(u8::MAX);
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

/// What every request is checked against: the signing keys, then the tokens.
struct Screener {
    /// The compiled token set. A reload swaps in a new one; a request that is
    /// being screened keeps the one it started with.
    matcher: RwLock<Arc<Matcher>>,
    /// Usually one; the new and the old one while the secret is being rotated.
    keys: Vec<Vec<u8>>,
    /// Whether a deny's reason names the token found (off with --no-echo-token).
    echo: bool,
    /// Whether every request is allowed, with would-be denies only logged.
    dry_run: bool,
    /// What to answer when the decoding passes could not finish.
    on_budget: BudgetPolicy,
    /// Where alerts go, if anywhere.
    alerts: Option<Alerts>,
    /// How many alerts have been raised, for their ids.
    alert_count: AtomicU64,
}

impl Screener {
    /// `lines`: one token per line; blank lines and lines starting with `#`
    /// are ignored, surrounding whitespace is trimmed. `secrets`: the `whsec_...`
    /// signing secret from the Inference hooks settings page, or several separated by spaces.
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

    fn build(registry: &Registry, secrets: &str) -> Result<Screener, String> {
        let matcher = compile(registry)?;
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
            dry_run: false,
            on_budget: BudgetPolicy::Deny,
            alerts: None,
            alert_count: AtomicU64::new(0),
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
    fn reload(
        &self,
        tokens: &[u8],
        manifest: bool,
        signed: Option<(&[u8], &PublicKey)>,
    ) -> Result<(usize, usize), String> {
        let old = self.matcher();
        let new = compile(&registry_from(tokens, manifest, signed)?)?
            .with_passes(old.passes())
            .with_limits(old.limits());
        let counts = (old.token_count(), new.token_count());
        self.swap(new);
        Ok(counts)
    }

    /// Screens a verified body. Returns the reply to send and a line for the
    /// log, which says what was found and never holds a token value.
    #[cfg(test)]
    fn decide(&self, body: &[u8]) -> (String, String) {
        self.decide_for(body, "")
    }

    /// As `decide`, for the request whose `webhook-id` is `request_id`, which
    /// goes into any alert raised.
    fn decide_for(&self, body: &[u8], request_id: &str) -> (String, String) {
        let matcher = self.matcher();
        let verdict = matcher.scan(body);
        let Some(finding) = Finding::from_verdict(&verdict) else {
            return (ALLOW.into(), ALLOW.into());
        };
        let (reply, what) = match verdict {
            Verdict::Deny(hit) => {
                let quiet = deny_reply(hit.token_id(), None);
                let what = match hit.pass() {
                    Pass::Exact => quiet,
                    pass => format!("{quiet} pass={}", pass.name()),
                };
                // The token is echoed as it was planted, whatever encoding it
                // was found in, so that the parent agent's next request holds
                // it byte for byte and is stopped by the exact search.
                // A hashed manifest holds no token text, so there is nothing to echo.
                let token = hit.token().filter(|_| self.echo).map(|t| t.as_str());
                (deny_reply(hit.token_id(), token), what)
            }
            // The decode budget ran out, or a verdict this build does not know:
            // either way the body was not fully screened.
            _ => match self.on_budget {
                BudgetPolicy::Deny => (
                    DENY_UNSCREENED.to_string(),
                    format!("{DENY_UNSCREENED} decode budget exceeded"),
                ),
                BudgetPolicy::Allow => {
                    self.alert(finding, Outcome::Allowed, request_id);
                    let what = format!("{ALLOW} decode budget exceeded, not fully screened");
                    return (ALLOW.into(), what);
                }
            },
        };
        if self.dry_run {
            self.alert(finding, Outcome::DryRun, request_id);
            (ALLOW.into(), format!("dry-run, would have answered {what}"))
        } else {
            self.alert(finding, Outcome::Denied, request_id);
            (reply, what)
        }
    }

    /// Queues an alert, if alerts are on. Never waits: an alert that cannot be
    /// queued is dropped, and the log says so.
    fn alert(&self, finding: Finding<'_>, outcome: Outcome, request_id: &str) {
        let Some(alerts) = &self.alerts else {
            return;
        };
        let time_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let count = self.alert_count.fetch_add(1, Ordering::Relaxed) + 1;
        let alert = Alert {
            time_ms,
            uid: &format!("hook-server-{time_ms}-{count}"),
            enforcement_point: "hook-server",
            // An id that holds a token is left out, so that the alert cannot.
            request_reference: Some(request_id).filter(|id| {
                !id.is_empty() && matches!(self.matcher().scan(id.as_bytes()), Verdict::Allow)
            }),
            finding,
            outcome,
        };
        if !alerts.send(alert.to_ocsf()) {
            log_line("alert dropped: the alert queue is full or the alert writer has stopped");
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

/// Reads a tokens file: one token per line, or a JSON manifest. Errors never
/// hold token text.
fn registry_from(
    tokens: &[u8],
    manifest: bool,
    signed: Option<(&[u8], &PublicKey)>,
) -> Result<Registry, String> {
    if let Some((signature, key)) = signed {
        return Registry::from_signed_manifest(tokens, signature, key)
            .map_err(|error| format!("manifest: {error}"));
    }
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

/// Watches the tokens file and loads it into a running server when it changes.
struct Reloader {
    path: String,
    manifest: bool,
    /// The key the manifest must be signed with, if signatures are required.
    /// The signature is then read from `<path>.sig` at every check.
    key: Option<PublicKey>,
    /// Digest of the file contents now in force (of the manifest and its
    /// signature, when signed). Digests are kept, not the contents, so there
    /// is no second copy of the tokens in memory.
    loaded: [u8; 32],
    /// Digest seen at the last check, if it differed from `loaded`. A change is
    /// acted on only when two checks in a row see the same contents, so a file
    /// that is still being written is not loaded half-way.
    pending: Option<[u8; 32]>,
    /// Digest of contents that failed to load, so the failure is logged once.
    failed: Option<[u8; 32]>,
}

/// One digest for a tokens file and, if there is one, its signature file.
fn digest_of(tokens: &[u8], signature: Option<&[u8]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    // The length keeps the boundary between the two files in the digest.
    hasher.update((tokens.len() as u64).to_le_bytes());
    hasher.update(tokens);
    hasher.update(signature.unwrap_or_default());
    hasher.finalize().into()
}

/// Where the signature of the manifest at `path` is kept.
fn signature_path(path: &str) -> String {
    format!("{path}.sig")
}

impl Reloader {
    /// `loaded`: the file contents the server started with.
    fn new(path: &str, manifest: bool, loaded: &[u8]) -> Reloader {
        Reloader {
            path: path.to_string(),
            manifest,
            key: None,
            loaded: digest_of(loaded, None),
            pending: None,
            failed: None,
        }
    }

    /// For a manifest that must be signed. `loaded` and `signature`: the
    /// manifest and signature the server started with.
    fn signed(path: &str, key: PublicKey, loaded: &[u8], signature: &[u8]) -> Reloader {
        Reloader {
            key: Some(key),
            loaded: digest_of(loaded, Some(signature)),
            ..Reloader::new(path, true, loaded)
        }
    }

    /// Looks at the file once. Returns a line for the log if the token set
    /// changed or a changed file could not be loaded.
    fn check(&mut self, screener: &Screener) -> Option<String> {
        let read = std::fs::read(&self.path).and_then(|tokens| {
            let signature = match &self.key {
                Some(_) => Some(std::fs::read(signature_path(&self.path))?),
                None => None,
            };
            Ok((tokens, signature))
        });
        let digest: [u8; 32] = match &read {
            Ok((tokens, signature)) => digest_of(tokens, signature.as_deref()),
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
            Ok((tokens, signature)) => {
                let signed = signature.as_deref().zip(self.key.as_ref());
                screener.reload(&tokens, self.manifest, signed)
            }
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

/// The deny reply for the token called `id`. Its reason names the token when
/// `token` is given; the token and the id go into the JSON as they are, because
/// neither may hold a character that needs escaping. `reference_id` says which
/// token was found and never the token's value.
fn deny_reply(id: &str, token: Option<&str>) -> String {
    let reason = match token {
        Some(token) => format!("{DENY_REASON}: {token}"),
        None => format!("{DENY_REASON}."),
    };
    format!(r#"{{"action":"deny","deny_reason":"{reason}","reference_id":"{id}"}}"#)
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
    let (path, addr) = (config.path.as_str(), config.addr.as_str());
    let secrets = env("SECRET").unwrap_or_default();
    let threads = match env("THREADS") {
        Err(std::env::VarError::NotPresent) => THREADS,
        set => set
            .ok()
            .and_then(|n| n.parse().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| fail("HONEYTOKENS_THREADS must be a whole number, 1 or more")),
    };
    let tokens = std::fs::read(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    // With --manifest-key: the public key, and the signature next to the manifest.
    let signed = config.manifest_key.as_deref().map(|key_path| {
        let key = std::fs::read_to_string(key_path)
            .map_err(|e| e.to_string())
            .and_then(|text| PublicKey::parse(&text).map_err(|e| e.to_string()))
            .unwrap_or_else(|e| fail(&format!("{key_path}: {e}")));
        let signature_path = signature_path(path);
        let signature = std::fs::read(&signature_path).unwrap_or_else(|e| {
            fail(&format!(
                "{signature_path}: {e}\n--manifest-key needs the manifest's signature there; make it with `honeyhook sign`"
            ))
        });
        (key, signature)
    });
    let screener = match &signed {
        Some((key, signature)) => Screener::from_signed_manifest(&tokens, signature, key, &secrets)
            .map_err(|e| format!("{path}: {e}")),
        None if config.manifest => Screener::from_manifest(&tokens, &secrets),
        None => std::str::from_utf8(&tokens)
            .map_err(|_| format!("{path}: the tokens file is not UTF-8 text"))
            .and_then(|text| Screener::new(text, &secrets)),
    };
    let reloader = config.reload.map(|every| {
        let reloader = match &signed {
            Some((key, signature)) => Reloader::signed(path, key.clone(), &tokens, signature),
            None => Reloader::new(path, config.manifest, &tokens),
        };
        (reloader, every)
    });
    drop(tokens);
    let mut screener = screener
        .unwrap_or_else(|e| fail(&e))
        .decoding(config.passes, config.limits);
    screener.echo = config.echo;
    screener.dry_run = config.dry_run;
    // Without decoding the budget cannot be exceeded, so the fallback is never used.
    screener.on_budget = config.on_budget.unwrap_or(BudgetPolicy::Deny);
    if !config.alerts.is_empty() {
        let secret = env("ALERT_SECRET").ok();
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
    if signed.is_some() {
        eprintln!("honeyhook-server: the manifest's signature checked out");
    }
    eprintln!("honeyhook-server: passes: {:?}", config.passes);
    if config.passes != Passes::EXACT {
        eprintln!(
            "honeyhook-server: decoding limits: {:?}; when exceeded: {:?}",
            config.limits, screener.on_budget
        );
    }
    if config.dry_run {
        eprintln!(
            "honeyhook-server: DRY RUN: every request is allowed; would-be denies are logged"
        );
    }
    for target in &config.alerts {
        let shown = match target {
            Target::Stdout => "stdout".to_string(),
            Target::File(path) => path.display().to_string(),
            Target::Webhook(webhook) => webhook.address(),
        };
        eprintln!("honeyhook-server: alerts are written to {shown}");
    }
    if let Some(every) = config.reload {
        eprintln!(
            "honeyhook-server: {path} is checked every {} s and reloaded when it changes",
            every.as_secs()
        );
    }
    match reloader {
        None => serve(listener, &screener, threads),
        reloader => serve_reloading(listener, &screener, threads, reloader),
    }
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
        if let Some((mut reloader, every)) = reloader {
            scope.spawn(move || {
                loop {
                    std::thread::sleep(every);
                    if let Some(line) = reloader.check(screener) {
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
    let deadline = started + TIMEOUT;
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
    let (status, reply, what) = answer(&mut stream, &head, &mut body, deadline, screener);
    // The log gets what the screener says happened, which never holds a token;
    // for a refusal, the first line of our answer.
    let what = what.unwrap_or_else(|| reply.lines().next().unwrap_or_default().to_string());
    log(started, Some(status), body.len(), &what);
    respond(&mut stream, status, &reply);
}

/// The status and reply for the request whose headers are `head`, and, when the body
/// was screened, a line for the log. The method, the length and the 64 MiB cap are
/// judged from the headers, before waiting for the rest of `body`; the signature is
/// checked before the body is scanned.
fn answer(
    stream: &mut TcpStream,
    head: &[u8],
    body: &mut Vec<u8>,
    deadline: Instant,
    screener: &Screener,
) -> (u16, String, Option<String>) {
    let refuse = |status, why: &str| (status, format!("{why}\n"), None);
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
    let (reply, what) = screener.decide_for(body, id);
    (200, reply, Some(what))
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

/// What upstream's tests call on its `Screener` that this one does differently:
/// they ask which token was found by its position in the file. Kept here so
/// `upstream_tests.rs` can stay byte for byte what upstream ships.
#[cfg(test)]
impl Screener {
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
