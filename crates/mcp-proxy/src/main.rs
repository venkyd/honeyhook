// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! An MCP proxy that scans what an MCP server sends before the agent sees it.
//!
//! The agent starts this program in place of the real MCP server. The proxy
//! starts the real server as a child and passes newline-delimited JSON-RPC
//! messages between the two (the MCP stdio transport, specification revision
//! 2026-07-28; servers and clients of earlier revisions work too). A message
//! from the server that holds a planted honeytoken is withheld, the agent
//! gets an error in its place, an alert is raised, and the session is
//! quarantined until a person releases it. See `README.md` in this crate.
//!
//! The command-line options that the hook server also has (`--manifest`,
//! `--dry-run`, `--passes`, `--on-budget-exceeded`, the decode limits and
//! `--alerts`) are parsed by code copied from `crates/server/src/main.rs`,
//! which is a binary crate and cannot be imported.

mod envelope;
mod relay;
mod state;
#[cfg(test)]
mod tests;

use std::io::BufRead;
use std::io::BufReader;
use std::io::IsTerminal;
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::ExitStatus;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::SyncSender;
use std::time::Duration;
use std::time::Instant;

use honeyhook_alert::Alerts;
use honeyhook_alert::Target;
use honeyhook_core::Limits;
use honeyhook_core::ManifestError;
use honeyhook_core::Matcher;
use honeyhook_core::Passes;
use honeyhook_core::Registry;
use honeyhook_core::signature::PublicKey;

use crate::relay::BudgetPolicy;
use crate::relay::ClientAction;
use crate::relay::Relay;
use crate::relay::ServerAction;
use crate::state::Gate;
use crate::state::Released;
use crate::state::Store;

/// The decoding passes may take this long per scan unless --decode-time-ms
/// says otherwise. The same default as the hook server.
const DECODE_TIME: Duration = Duration::from_secs(5);
/// How long the server gets to exit once its input has been closed, or once
/// it has closed its output, before it is killed.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// How many lines from the client may wait to be written to the server.
const TO_SERVER_QUEUE: usize = 64;
/// The exit status when the proxy itself fails, as distinct from the server's.
const EXIT_FAILURE: i32 = 2;

const USAGE: &str = "usage: honeyhook-mcp-proxy [options] <tokens-file> -- <server command> [args...]
       honeyhook-mcp-proxy status  [--state-dir <dir>] [--session <name>]
       honeyhook-mcp-proxy release [--state-dir <dir>] [--session <name>] [--by <who>] [--yes]

  Runs an MCP server (stdio transport) and scans everything it sends before the agent sees it.
  A message that holds a token is withheld, the agent gets an error in its place, and the session
  is quarantined: every further tool call is refused until a person runs `release`.
  `status` shows which sessions are quarantined and why; it exits with 1 if any is.

options:
  --manifest                 the tokens file is a honeyhook JSON manifest, not one token per line
  --manifest-key <file>      the manifest must be signed: <file> holds the public key, and
                             the signature is read from <tokens-file>.sig. Implies --manifest.
  --dry-run                  log and alert on what would be withheld, but pass every message on
                             and never quarantine
  --passes <list>            decoding passes to run besides the exact search: a comma-separated
                             list of json, percent, base64, hex; or all; or exact (the default)
  --on-budget-exceeded <allow|deny>
                             what to do with a message when the decoding passes hit a limit before
                             they finish: pass it on, or withhold it. Required when --passes
                             enables any decoding. Such a message does not quarantine the session.
                             A line from the server that is not JSON is withheld either way.
  --decode-limit-mib <n>     most bytes the decoding passes may produce per scan (default 256)
  --decode-time-ms <n>       most time the decoding passes may take per scan (default 5000)
  --decode-depth <n>         layers of base64 or hex decoded (default 2)
  --alerts <target>          write an alert (one line of OCSF JSON) for every message that is
                             withheld, would be withheld in dry-run, or is not fully screened.
                             The target is file:<path> or http://host:port/path; repeat the
                             option for more than one. Not stdout: that is the protocol channel.
                             Set HONEYHOOK_ALERT_SECRET to a whsec_... secret to sign what is
                             sent to an http target.
  --state-dir <dir>          where quarantine records are kept (default: $HONEYHOOK_STATE_DIR,
                             else $XDG_STATE_HOME/honeyhook/mcp-proxy, else
                             ~/.local/state/honeyhook/mcp-proxy)
  --session <name>           the session this proxy belongs to. Proxies with the same state
                             directory and session name are quarantined and released together.
                             Default: derived from the directory the proxy is started in.
  --by <who>                 (release) who is releasing, for the record (default: $SUDO_USER or $USER)
                             Run release as the user the proxy runs as, not as root.
  --yes                      (release) do not ask for confirmation at the terminal";

/// The command line of the proxy itself, parsed.
#[derive(Debug, PartialEq, Eq)]
struct Config {
    path: String,
    /// The server program and its arguments.
    command: Vec<String>,
    manifest: bool,
    /// File holding the public key the manifest must be signed with, if any.
    manifest_key: Option<String>,
    dry_run: bool,
    passes: Passes,
    on_budget: Option<BudgetPolicy>,
    limits: Limits,
    /// Where alerts are written; empty means nowhere.
    alerts: Vec<Target>,
    state_dir: Option<PathBuf>,
    session: Option<String>,
}

/// The command line of `status` and `release`, parsed.
#[derive(Debug, PartialEq, Eq, Default)]
struct Admin {
    state_dir: Option<PathBuf>,
    session: Option<String>,
    by: Option<String>,
    yes: bool,
}

/// What the program was asked to do.
#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Proxy(Config),
    Status(Admin),
    Release(Admin),
}

impl Invocation {
    /// A first argument of `status` or `release` picks that subcommand; a
    /// tokens file with one of those names can be given as `./status`.
    fn parse(args: Vec<String>) -> Result<Invocation, String> {
        match args.first().map(String::as_str) {
            Some("status") => Admin::parse(&args[1..], false).map(Invocation::Status),
            Some("release") => Admin::parse(&args[1..], true).map(Invocation::Release),
            _ => Config::parse(args).map(Invocation::Proxy),
        }
    }
}

impl Admin {
    fn parse(args: &[String], release: bool) -> Result<Admin, String> {
        let mut admin = Admin::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (arg.as_str(), None),
            };
            let mut value = || {
                inline
                    .clone()
                    .or_else(|| args.next().cloned())
                    .ok_or(format!("{name} needs a value\n{USAGE}"))
            };
            match name {
                "--state-dir" => admin.state_dir = Some(PathBuf::from(value()?)),
                "--session" => admin.session = Some(session_name(value()?)?),
                "--by" if release => admin.by = Some(value()?),
                "--yes" if release => admin.yes = true,
                _ => return Err(USAGE.into()),
            }
        }
        Ok(admin)
    }
}

impl Config {
    /// Everything before the first `--` is the proxy's own; everything after
    /// it is the server command.
    fn parse(args: Vec<String>) -> Result<Config, String> {
        let mut config = Config {
            path: String::new(),
            command: Vec::new(),
            manifest: false,
            manifest_key: None,
            dry_run: false,
            passes: Passes::EXACT,
            on_budget: None,
            limits: Limits {
                max_time: Some(DECODE_TIME),
                ..Limits::default()
            },
            alerts: Vec::new(),
            state_dir: None,
            session: None,
        };
        let mut positional = Vec::new();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if arg == "--" {
                config.command = args.by_ref().collect();
                break;
            }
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
                "--decode-depth" => {
                    config.limits.max_depth = u8::try_from(number(value()?)?).unwrap_or(u8::MAX);
                }
                "--alerts" => match Target::parse(&value()?)? {
                    Target::Stdout => {
                        return Err(
                            "--alerts stdout cannot be used here: standard output carries the \
                             MCP messages to the agent. Use file:<path> or http://host:port/path"
                                .into(),
                        );
                    }
                    target => config.alerts.push(target),
                },
                "--state-dir" => config.state_dir = Some(PathBuf::from(value()?)),
                "--session" => config.session = Some(session_name(value()?)?),
                _ => return Err(USAGE.into()),
            }
        }
        match <[String; 1]>::try_from(positional) {
            Ok([path]) => config.path = path,
            Err(_) => return Err(USAGE.into()),
        }
        if config.command.is_empty() {
            return Err(format!(
                "the server command is missing: put it after `--`\n{USAGE}"
            ));
        }
        if config.passes != Passes::EXACT && config.on_budget.is_none() {
            return Err(
                "--passes turns on decoding, and decoding can hit its limits before it finishes: \
                 say what happens to such a message with --on-budget-exceeded allow or \
                 --on-budget-exceeded deny"
                    .into(),
            );
        }
        Ok(config)
    }
}

fn session_name(name: String) -> Result<String, String> {
    state::check_session(&name).map_err(|e| format!("--session: {e}"))?;
    Ok(name)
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

/// The state directory: the one named, else the environment's, else the
/// user's own state directory.
fn state_dir(named: Option<PathBuf>) -> Result<PathBuf, String> {
    let env = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    if let Some(dir) = named.or_else(|| env("HONEYHOOK_STATE_DIR").map(PathBuf::from)) {
        return Ok(dir);
    }
    let base = env("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| env("HOME").map(|home| Path::new(&home).join(".local").join("state")))
        .or_else(|| env("LOCALAPPDATA").map(PathBuf::from))
        .ok_or("cannot tell where to keep quarantine records: give --state-dir <dir>")?;
    Ok(base.join("honeyhook").join("mcp-proxy"))
}

/// One line on stderr. Standard output is the protocol channel.
fn log_line(line: &str) {
    let _ = writeln!(std::io::stderr(), "honeyhook-mcp-proxy: {line}");
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(EXIT_FAILURE)
}

fn main() {
    let invocation =
        Invocation::parse(std::env::args().skip(1).collect()).unwrap_or_else(|e| fail(&e));
    let code = match invocation {
        Invocation::Proxy(config) => proxy(config),
        Invocation::Status(admin) => status(admin),
        Invocation::Release(admin) => release(admin),
    };
    std::process::exit(code.unwrap_or_else(|e| fail(&e)));
}

/// `status`: one line per session. Exits with 1 if any is quarantined.
fn status(admin: Admin) -> Result<i32, String> {
    let dir = state_dir(admin.state_dir)?;
    let names = match admin.session {
        Some(name) => vec![name],
        None => state::sessions(&dir)?,
    };
    if names.is_empty() {
        println!("no session has a quarantine record in {}", dir.display());
    }
    let mut code = 0;
    for name in names {
        let shown = match Store::new(&dir, &name)?.read() {
            Ok(None) => "clear; never quarantined".to_string(),
            Ok(Some(record)) => {
                if record.quarantined {
                    code = 1;
                }
                record.describe()
            }
            Err(error) => {
                code = 1;
                format!("QUARANTINED: the record cannot be read ({error})")
            }
        };
        println!("session `{name}`: {shown}");
    }
    Ok(code)
}

/// `release`: clears one session's quarantine, on a person's say-so.
fn release(admin: Admin) -> Result<i32, String> {
    let dir = state_dir(admin.state_dir)?;
    let name = match admin.session {
        Some(name) => name,
        None => {
            let held: Vec<String> = state::sessions(&dir)?
                .into_iter()
                .filter(|name| {
                    Store::new(&dir, name)
                        .and_then(|store| store.read())
                        .map_or(true, |record| record.is_some_and(|r| r.quarantined))
                })
                .collect();
            match <[String; 1]>::try_from(held) {
                Ok([name]) => name,
                Err(held) if held.is_empty() => {
                    println!("no session is quarantined in {}", dir.display());
                    return Ok(0);
                }
                Err(held) => {
                    return Err(format!(
                        "more than one session is quarantined: name one with --session ({})",
                        held.join(", ")
                    ));
                }
            }
        }
    };
    let store = Store::new(&dir, &name)?;
    match store.read() {
        Ok(Some(record)) if record.quarantined => {
            println!("session `{name}`: {}", record.describe())
        }
        Ok(_) => {
            println!("session `{name}` is not quarantined");
            return Ok(0);
        }
        Err(error) => println!("session `{name}`: the record cannot be read ({error})"),
    }
    // Before the person is asked anything: a release by another user (root,
    // under sudo) would leave a record the proxy cannot read.
    store.check_owner()?;
    if !admin.yes {
        confirm(&name)?;
    }
    let by = admin
        .by
        .or_else(|| {
            ["SUDO_USER", "USER", "LOGNAME", "USERNAME"]
                .iter()
                .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        })
        .unwrap_or_else(|| "unknown".to_string());
    match store.release(&by, state::now_ms())? {
        Released::NotQuarantined => println!("session `{name}` is not quarantined"),
        Released::Cleared | Released::Replaced => {
            println!("session `{name}` released by {by}; its proxies accept tool calls again")
        }
    }
    Ok(0)
}

/// Asks the person at the terminal to type the session's name. An agent's
/// shell tool usually has no terminal, so this stops a release that an agent
/// runs because an error message mentioned it. It does not stop an agent that
/// sets out to release itself: see the README.
fn confirm(session: &str) -> Result<(), String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Err(
            "a release is a person's decision: run this in a terminal, outside the agent session"
                .into(),
        );
    }
    eprint!(
        "Look into what the agent read before releasing. Type the session name to release it: "
    );
    let mut typed = String::new();
    stdin
        .lock()
        .read_line(&mut typed)
        .map_err(|e| format!("cannot read the answer: {e}"))?;
    if typed.trim() == session {
        Ok(())
    } else {
        Err("that is not the session name; nothing was released".into())
    }
}

/// What the relay threads tell the main thread.
enum Event {
    /// The client closed its side, or can no longer be written to.
    ClientClosed,
    /// The server closed its output.
    ServerClosed,
}

/// What the thread that writes to the server is sent.
enum ToServer {
    Line(Vec<u8>),
    /// Close the server's input.
    Close,
}

/// Runs the server and relays until either side closes. Returns the exit
/// status to pass on.
fn proxy(config: Config) -> Result<i32, String> {
    let path = config.path.as_str();
    let tokens = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let registry = match &config.manifest_key {
        Some(key_path) => {
            let key = std::fs::read_to_string(key_path)
                .map_err(|e| e.to_string())
                .and_then(|text| PublicKey::parse(&text).map_err(|e| e.to_string()))
                .map_err(|e| format!("{key_path}: {e}"))?;
            let signature_path = format!("{path}.sig");
            let signature =
                std::fs::read(&signature_path).map_err(|e| format!("{signature_path}: {e}"))?;
            Registry::from_signed_manifest(&tokens, &signature, &key)
                .map_err(|e| format!("{path}: manifest: {e}"))?
        }
        None => registry_from(&tokens, config.manifest).map_err(|e| format!("{path}: {e}"))?,
    };
    drop(tokens);
    for warning in registry.warnings() {
        log_line(&format!("warning: {warning}"));
    }
    let matcher = Matcher::for_registry(&registry)
        .map_err(|e| e.to_string())?
        .with_passes(config.passes)
        .with_limits(config.limits);
    let n = matcher.token_count();
    drop(registry);
    // Without decoding the budget cannot be exceeded, so the fallback is never used.
    let on_budget = config.on_budget.unwrap_or(BudgetPolicy::Deny);

    let directory = std::env::current_dir().unwrap_or_default();
    let session = config
        .session
        .clone()
        .unwrap_or_else(|| state::default_session(&directory));
    let dir = state_dir(config.state_dir.clone());
    // Dry-run never quarantines, so it needs no state directory.
    let gate = if config.dry_run {
        None
    } else {
        let store = Store::new(&dir.clone()?, &session)?;
        store.prepare()?;
        for warning in store.warnings() {
            log_line(&format!("warning: {warning}"));
        }
        Some(Gate::new(store))
    };
    let already = gate.as_ref().map(Gate::quarantined);

    let alerts = if config.alerts.is_empty() {
        None
    } else {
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
            .map_err(|e| format!("HONEYHOOK_ALERT_SECRET: {e}"))?;
        Some(Alerts::start(targets, log_line)?)
    };
    let alerts = Arc::new(Mutex::new(alerts));
    let emit = {
        let alerts = Arc::clone(&alerts);
        move |event: String| match &*alerts.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(alerts) => alerts.send(event),
            None => true,
        }
    };

    let program = config.command[0].as_str();
    let server = Path::new(program)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let relay = Arc::new(
        Relay::new(matcher, on_budget, gate)
            .session(&session)
            .described(&server, &directory.to_string_lossy())
            .alerts(emit)
            .logs(log_line),
    );

    // The server's stderr is the proxy's: what it writes there passes through untouched.
    let mut child = Command::new(program)
        .args(&config.command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot start the server `{program}`: {e}"))?;
    let child_in = child.stdin.take().expect("the server's input is piped");
    let child_out = child.stdout.take().expect("the server's output is piped");

    let plural = if n == 1 { "" } else { "s" };
    log_line(&format!(
        "{n} token{plural}, scanning what `{server}` sends; session `{session}`"
    ));
    log_line(&format!("passes: {:?}", config.passes));
    if config.passes != Passes::EXACT {
        log_line(&format!(
            "decoding limits: {:?}; when exceeded: {on_budget:?}",
            config.limits
        ));
    }
    if config.dry_run {
        log_line(
            "DRY RUN: every message is passed on; would-be withholdings are logged; nothing is quarantined",
        );
    } else if let Ok(dir) = &dir {
        log_line(&format!("quarantine records are kept in {}", dir.display()));
    }
    for target in &config.alerts {
        let shown = match target {
            Target::Stdout => "stdout".to_string(),
            Target::File(path) => path.display().to_string(),
            Target::Webhook(webhook) => webhook.address(),
        };
        log_line(&format!("alerts are written to {shown}"));
    }
    match already {
        Some(Ok(true)) => log_line(&format!(
            "session `{session}` is QUARANTINED: tool calls are refused until a person runs `honeyhook-mcp-proxy release`"
        )),
        Some(Err(error)) => log_line(&format!(
            "the quarantine record cannot be read, so session `{session}` is treated as quarantined: {error}"
        )),
        _ => {}
    }

    let (events, happened) = std::sync::mpsc::channel::<Event>();
    let (to_server, for_server) = std::sync::mpsc::sync_channel::<ToServer>(TO_SERVER_QUEUE);
    let spawn = |name: &str, body: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new()
            .name(name.into())
            .spawn(body)
            .map_err(|e| format!("cannot start a thread: {e}"))
    };
    spawn(
        "to-server",
        Box::new(move || write_to_server(child_in, for_server)),
    )?;
    {
        let (relay, events, to_server) = (Arc::clone(&relay), events.clone(), to_server.clone());
        spawn(
            "from-client",
            Box::new(move || {
                read_client(&relay, &to_server, &events);
                // The event first: asking for the server's input to be closed
                // waits for room in the queue, and there is none for as long
                // as the server is not reading. The main thread must hear that
                // the client has gone all the same, to start the clock on the
                // server.
                let _ = events.send(Event::ClientClosed);
                let _ = to_server.send(ToServer::Close);
            }),
        )?;
    }
    {
        let relay = Arc::clone(&relay);
        spawn(
            "from-server",
            Box::new(move || {
                read_server(&relay, child_out, &to_server, &events);
                let _ = events.send(Event::ServerClosed);
            }),
        )?;
    }

    let status = wait_for_end(&mut child, &happened);
    // Every queued alert is written before the proxy exits.
    if let Some(alerts) = alerts.lock().unwrap_or_else(|e| e.into_inner()).take() {
        alerts.close();
    }
    // Standard output is not flushed here. Every line was flushed when it was
    // written, and a client that has stopped reading holds the thread that
    // writes to it inside the lock a flush would wait for, for ever.
    Ok(exit_code(status))
}

/// Waits until one side closes, lets the server finish, and returns its exit
/// status. The server is killed if it does not exit in time, whatever the
/// relay threads are waiting on by then, so it is never left behind, and it
/// is always waited for, so it is never left a zombie.
fn wait_for_end(child: &mut Child, happened: &Receiver<Event>) -> Option<ExitStatus> {
    let deadline = match happened.recv() {
        // The server's input has been closed, which asks it to exit. What it
        // still writes is relayed until it closes its output.
        Ok(Event::ClientClosed) => {
            let deadline = Instant::now() + SHUTDOWN_GRACE;
            while let Ok(Event::ClientClosed) =
                happened.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
            }
            deadline
        }
        // The server closed its output: it is exiting, or should be.
        _ => Instant::now() + SHUTDOWN_GRACE,
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => {
                log_line("the server did not exit in time and was killed");
                let _ = child.kill();
                return child.wait().ok();
            }
            Err(_) => return None,
        }
    }
}

/// The server's exit status as the proxy's own: its exit code, or 128 plus
/// the signal that ended it, as a shell reports it.
fn exit_code(status: Option<ExitStatus>) -> i32 {
    let Some(status) = status else {
        return EXIT_FAILURE;
    };
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    EXIT_FAILURE
}

/// Reads one line, with its line ending, into `line`. Returns `false` at the
/// end of the stream or on an error. A last line without a line ending is
/// still a line.
fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> bool {
    line.clear();
    loop {
        match reader.read_until(b'\n', line) {
            Ok(0) => return !line.is_empty(),
            Ok(_) => return true,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// Writes one line to the client. Returns `false` if the client is gone.
fn write_to_client(line: &[u8]) -> bool {
    let mut out = std::io::stdout().lock();
    out.write_all(line).and_then(|()| out.flush()).is_ok()
}

/// Owns the server's input. One writer, so that a line from the client and an
/// answer from the proxy never interleave, and so that the thread that reads
/// the server never waits on the server's input.
fn write_to_server(mut child_in: impl Write, lines: Receiver<ToServer>) {
    for message in lines {
        match message {
            // If the server has stopped reading, the write fails. Its output
            // closing is what ends the proxy; lines are still taken here so
            // that no sender waits.
            ToServer::Line(line) => {
                let _ = child_in.write_all(&line).and_then(|()| child_in.flush());
            }
            ToServer::Close => break,
        }
    }
    // Dropping `child_in` closes the server's input.
}

/// Client to server: until the client closes its side.
fn read_client(
    relay: &Relay,
    to_server: &SyncSender<ToServer>,
    events: &std::sync::mpsc::Sender<Event>,
) {
    let mut reader = BufReader::with_capacity(64 << 10, std::io::stdin().lock());
    let mut line = Vec::new();
    while read_line(&mut reader, &mut line) {
        match relay.on_client_line(&line) {
            ClientAction::Forward => {
                if to_server
                    .send(ToServer::Line(std::mem::take(&mut line)))
                    .is_err()
                {
                    return;
                }
            }
            ClientAction::Refuse(reply) => {
                if !write_to_client(&reply) {
                    let _ = events.send(Event::ClientClosed);
                    return;
                }
            }
            ClientAction::Drop => {}
        }
    }
}

/// Server to client: until the server closes its output.
fn read_server(
    relay: &Relay,
    child_out: impl Read,
    to_server: &SyncSender<ToServer>,
    events: &std::sync::mpsc::Sender<Event>,
) {
    let mut reader = BufReader::with_capacity(64 << 10, child_out);
    let mut line = Vec::new();
    let mut client_gone = false;
    while read_line(&mut reader, &mut line) {
        let written = match relay.on_server_line(&line) {
            ServerAction::Relay => write_to_client(&line),
            ServerAction::Replace(reply) => write_to_client(&reply),
            ServerAction::Drop => true,
            ServerAction::Answer(reply) => {
                // Never wait here: a server that is not reading must not stop
                // the proxy from reading it.
                if to_server.try_send(ToServer::Line(reply)).is_err() {
                    log_line(
                        "the server was not told that its request was withheld: it is not reading",
                    );
                }
                true
            }
        };
        // With the client gone the server's output is still read, and still
        // scanned, so the server is not blocked while it shuts down.
        if !written && !client_gone {
            client_gone = true;
            let _ = to_server.try_send(ToServer::Close);
            let _ = events.send(Event::ClientClosed);
        }
    }
}
