// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Tests for what honeyhook adds to upstream's server: decoding passes, the
//! decode budget policy, dry-run mode, manifest input and the new options.
//! Upstream's own behaviour is covered by `upstream_tests.rs`.

use std::io::Read;
use std::io::Write;

use honeyhook_enforce::Digest;
use honeyhook_enforce::TokenSource;

use super::*;

const KEY: &[u8] = b"my-secret-key";
const SECRET: &str = "whsec_bXktc2VjcmV0LWtleQ=="; // base64 of KEY
const TOKEN: &str = "8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e61";
const TOKENS: &str = "8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e61\nsecond-canary.txt\n";

/// A request body with `content` as the output of one tool.
fn frame(content: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"prompt","messages":[{{"role":"user","content":[{{"type":"tool_result","content":"{content}"}}]}}]}}"#
    )
    .into_bytes()
}

fn start(screener: Screener) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || serve(listener, &screener, 2));
    port
}

/// A correctly signed POST; returns the status and the reply body.
fn post(port: u16, body: &[u8]) -> (u16, String) {
    let timestamp = unix_now().to_string();
    let signature = B64.encode(mac(KEY, "req_1", &timestamp, body).finalize().into_bytes());
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        stream,
        "POST /hook HTTP/1.1\r\nHost: localhost\r\nwebhook-id: req_1\r\nwebhook-timestamp: {timestamp}\r\nwebhook-signature: v1,{signature}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, reply) = response.split_once("\r\n\r\n").unwrap();
    (
        head.split(' ').nth(1).unwrap().parse().unwrap(),
        reply.to_string(),
    )
}

fn screener() -> Screener {
    Screener::new(TOKENS, SECRET).unwrap()
}

fn decoding(max_decoded_bytes: usize) -> Screener {
    screener().decoding(
        Passes::ALL,
        Limits {
            max_decoded_bytes,
            ..Limits::default()
        },
    )
}

fn args(line: &str) -> Result<Config, String> {
    Config::parse(line.split_whitespace().map(str::to_string).collect())
}

// Decoding.

#[test]
fn an_encoded_token_is_allowed_by_default_and_denied_with_decoding_on() {
    let encoded = frame(&B64.encode(format!("API_KEY={TOKEN}\n")));

    assert_eq!(post(start(screener()), &encoded), (200, ALLOW.to_string()));

    let (status, reply) = post(start(decoding(usize::MAX)), &encoded);
    assert_eq!(status, 200);
    assert_eq!(
        reply,
        format!(
            r#"{{"action":"deny","deny_reason":"{DENY_REASON}: {TOKEN}","reference_id":"canary-1"}}"#
        ),
        "the reply has upstream's shape, and echoes the token as planted, not as found"
    );
}

#[test]
fn the_log_line_for_a_deny_names_the_pass_and_never_the_token() {
    let screener = decoding(usize::MAX);
    for (body, pass) in [
        (frame(TOKEN), None),
        (frame(&B64.encode(TOKEN)), Some("pass=base64")),
        (
            frame("7365636f6e642d63616e6172792e747874"),
            Some("pass=hex"),
        ),
    ] {
        let (reply, what) = screener.decide(&body);
        assert!(reply.starts_with(r#"{"action":"deny""#), "{reply}");
        assert!(
            !what.contains(TOKEN) && !what.contains("second-canary"),
            "{what}"
        );
        assert!(what.contains(r#""reference_id":"canary-"#), "{what}");
        assert_eq!(
            what.split(' ').find(|w| w.starts_with("pass=")),
            pass,
            "{what}"
        );
    }
}

// The decode budget.

#[test]
fn an_exceeded_budget_is_denied_or_allowed_as_configured() {
    let padded = frame(&B64.encode("padding ".repeat(200)));

    let closed = decoding(100);
    assert_eq!(closed.on_budget, BudgetPolicy::Deny);
    let port = start(closed);
    assert_eq!(post(port, &padded), (200, DENY_UNSCREENED.to_string()));
    assert_eq!(
        post(port, &frame("nothing to decode here.")),
        (200, ALLOW.to_string()),
        "a request that needs no decoding is unaffected"
    );
    assert!(
        post(port, &frame(TOKEN)).1.contains("canary-1"),
        "and a token present byte for byte is still named"
    );

    let mut open = decoding(100);
    open.on_budget = BudgetPolicy::Allow;
    let (reply, what) = open.decide(&padded);
    assert_eq!(reply, ALLOW);
    assert!(
        what.contains("not fully screened"),
        "the log says so: {what}"
    );
}

#[test]
fn the_unscreened_reply_is_valid_json_of_the_deny_shape() {
    assert!(DENY_UNSCREENED.starts_with(r#"{"action":"deny","deny_reason":""#));
    assert!(DENY_UNSCREENED.ends_with(r#"","reference_id":"budget-exceeded"}"#));
    assert_eq!(DENY_UNSCREENED.matches('"').count(), 12);
}

#[test]
fn an_expired_verdict_deadline_uses_the_screening_policy_in_exact_mode() {
    let mut screener = screener();
    let body = frame("clean");
    let deadline = Some(Instant::now());
    let (reply, _) = screener.decide_before(&body, "req_timeout", deadline);
    assert_eq!(reply, DENY_UNSCREENED);

    screener.on_budget = BudgetPolicy::Allow;
    let (reply, log) = screener.decide_before(&body, "req_timeout", deadline);
    assert_eq!(reply, ALLOW);
    assert!(log.contains("not fully screened"));
}

// Dry run.

#[test]
fn dry_run_allows_everything_and_logs_what_it_would_have_answered() {
    let mut dry = decoding(100);
    dry.dry_run = true;

    for body in [
        frame(TOKEN),
        frame(&B64.encode("padding ".repeat(200))),
        frame("clean"),
    ] {
        assert_eq!(dry.decide(&body).0, ALLOW);
    }
    let (_, what) = dry.decide(&frame(TOKEN));
    assert!(
        what.starts_with("dry-run, would have answered {\"action\":\"deny\""),
        "{what}"
    );
    assert!(what.contains("canary-1") && !what.contains(TOKEN), "{what}");
    let (_, what) = dry.decide(&frame(&B64.encode("padding ".repeat(200))));
    assert!(
        what.contains("dry-run") && what.contains("budget"),
        "{what}"
    );
    assert_eq!(dry.decide(&frame("clean")).1, ALLOW);

    let port = start(dry);
    assert_eq!(post(port, &frame(TOKEN)), (200, ALLOW.to_string()));
}

#[test]
fn dry_run_still_checks_the_signature() {
    let mut dry = screener();
    dry.dry_run = true;
    let port = start(dry);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .write_all(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
}

// Manifest input.

#[test]
fn a_manifest_gives_tokens_their_own_ids() {
    let manifest = format!(
        r#"{{"version": 1, "tokens": [
            {{"id": "env-prod-01", "tenant": "payments", "token": "{TOKEN}"}},
            {{"id": "k8s-secret-02", "state": "retired", "token": "second-canary.txt"}}]}}"#
    );
    let port = start(Screener::from_manifest(manifest.as_bytes(), SECRET).unwrap());
    assert_eq!(
        post(port, &frame("ls: second-canary.txt")).1,
        format!(
            r#"{{"action":"deny","deny_reason":"{DENY_REASON}: second-canary.txt","reference_id":"k8s-secret-02"}}"#
        ),
        "a retired token still matches"
    );
    assert!(
        post(port, &frame(TOKEN))
            .1
            .ends_with(r#""reference_id":"env-prod-01"}"#)
    );
}

#[test]
fn a_bad_manifest_is_rejected_at_startup_without_showing_tokens() {
    let error = |manifest: &str| {
        Screener::from_manifest(manifest.as_bytes(), SECRET)
            .err()
            .unwrap()
    };
    assert!(error("not json").starts_with("manifest: not valid JSON"));
    assert!(error(r#"{"version": 2, "tokens": []}"#).starts_with("manifest: version"));
    let bad = error(&format!(
        r#"{{"version": 1, "tokens": [{{"id": "a", "token": "{TOKEN} oops"}}]}}"#
    ));
    assert!(
        bad.starts_with("manifest: tokens[0]:") && !bad.contains(TOKEN),
        "{bad}"
    );
    assert!(
        Screener::from_manifest(
            format!(r#"{{"version":1,"tokens":[{{"id":"a","token":"{TOKEN}"}}]}}"#).as_bytes(),
            ""
        )
        .is_err(),
        "the secret is still required"
    );
}

// The command line.

#[test]
fn upstreams_command_lines_parse_as_they_do_upstream() {
    let plain = args("tokens.txt").unwrap();
    assert_eq!(
        (plain.path.as_str(), plain.addr.as_str(), plain.echo),
        ("tokens.txt", "127.0.0.1:8000", true)
    );
    assert_eq!(
        (
            plain.common.passes,
            plain.common.dry_run,
            plain.common.manifest,
            plain.common.on_budget
        ),
        (Passes::EXACT, false, false, None),
        "nothing honeyhook adds is on unless asked for"
    );

    let full = args("--no-echo-token tokens.txt 0.0.0.0:8000").unwrap();
    assert_eq!(
        (full.path.as_str(), full.addr.as_str(), full.echo),
        ("tokens.txt", "0.0.0.0:8000", false)
    );
    assert!(
        !args("tokens.txt --no-echo-token").unwrap().echo,
        "the flag may come last"
    );

    for bad in ["", "a b c", "--unknown tokens.txt", "--no-echo-token"] {
        assert!(args(bad).unwrap_err().starts_with("usage:"), "{bad:?}");
    }
}

#[test]
fn the_new_options_parse() {
    let config = args(
        "--manifest --dry-run --passes json,base64 --on-budget-exceeded allow \
         --decode-limit-mib 8 --decode-time-ms=250 --decode-depth 3 m.json",
    )
    .unwrap();
    assert!(config.common.manifest && config.common.dry_run);
    assert_eq!(config.common.passes, Passes::JSON | Passes::BASE64);
    assert_eq!(config.common.on_budget, Some(BudgetPolicy::Allow));
    assert_eq!(
        config.common.limits,
        Limits {
            max_depth: 3,
            max_decoded_bytes: 8 << 20,
            max_time: Some(Duration::from_millis(250)),
        }
    );

    assert_eq!(
        args("--passes all --on-budget-exceeded deny t")
            .unwrap()
            .common
            .passes,
        Passes::ALL
    );
    assert_eq!(
        args("--passes=exact t").unwrap().common.passes,
        Passes::EXACT
    );
    assert_eq!(
        args("t").unwrap().common.limits.max_time,
        Some(HOOK_DECODE_TIME),
        "decoding is time-limited by default"
    );
    let config = args("--verdict-timeout-ms 4000 --audit-reference-ids t").unwrap();
    assert_eq!(config.verdict_timeout, Some(Duration::from_secs(4)));
    assert!(config.audit_reference_ids);
}

#[test]
fn decoding_needs_an_explicit_budget_policy() {
    let error = args("--passes base64 tokens.txt").unwrap_err();
    assert!(error.contains("--on-budget-exceeded"), "{error}");
    assert!(args("--passes base64 --on-budget-exceeded deny tokens.txt").is_ok());
    assert!(
        args("--passes exact tokens.txt").is_ok(),
        "no decoding, no policy needed"
    );
}

#[test]
fn bad_option_values_are_refused() {
    for bad in [
        "--passes rot13 --on-budget-exceeded deny t",
        "--passes",
        "--on-budget-exceeded maybe t",
        "--decode-limit-mib lots t",
        "--decode-time-ms -5 t",
        "--verdict-timeout-ms 0 t",
        "--verdict-timeout-ms 10001 t",
        "--decode-depth t",
    ] {
        assert!(args(bad).is_err(), "{bad}");
    }
}

// Reloading the tokens file.

const OTHER_TOKEN: &str = "c41d7e90a2b85f36d1e04c7a9b3f6e25";

/// A file in a directory of its own, removed when dropped.
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn new(name: &str, contents: &str) -> TempFile {
        let dir = std::env::temp_dir().join(format!(
            "honeyhook-server-test-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = TempFile(dir.join("tokens"));
        file.write(contents);
        file
    }

    fn write(&self, contents: &str) {
        std::fs::write(&self.0, contents).unwrap();
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// A reloader for the tokens file at `path`, for a server that started with
/// the contents `loaded`.
fn watching(path: &str, manifest: bool, loaded: &[u8]) -> Reloader {
    Reloader::new(TokenSource::new(path, manifest), Digest::of(loaded, None))
}

/// As `watching`, for a manifest that must be signed. `loaded` and
/// `signature`: the manifest and signature the server started with.
fn watching_signed(path: &str, key: PublicKey, loaded: &[u8], signature: &[u8]) -> Reloader {
    Reloader::new(
        TokenSource::signed(path, key),
        Digest::of(loaded, Some(signature)),
    )
}

fn denies(screener: &Screener, token: &str) -> bool {
    screener.decide(&frame(token)).0 != ALLOW
}

#[test]
fn a_changed_tokens_file_is_loaded_once_it_has_settled() {
    let file = TempFile::new("settled", TOKENS);
    let screener = screener();
    let mut reloader = watching(file.path(), false, TOKENS.as_bytes());

    // Nothing changed: nothing happens.
    assert_eq!(reloader.check(&screener), None);

    file.write(&format!("{TOKENS}{OTHER_TOKEN}\n"));
    // The first sighting of a change only notes it.
    assert_eq!(reloader.check(&screener), None);
    assert!(!denies(&screener, OTHER_TOKEN));
    // The second, with the same contents, loads it.
    let line = reloader.check(&screener).unwrap();
    assert!(line.ends_with("3 tokens in force (was 2)"), "{line}");
    assert!(denies(&screener, OTHER_TOKEN));
    assert!(denies(&screener, TOKEN));
    assert_eq!(reloader.check(&screener), None);
}

#[test]
fn a_file_still_being_written_is_not_loaded() {
    let file = TempFile::new("writing", TOKENS);
    let screener = screener();
    let mut reloader = watching(file.path(), false, TOKENS.as_bytes());

    // Each check sees different contents, as it would during a slow write.
    file.write(&format!("{TOKENS}{}", &OTHER_TOKEN[..10]));
    assert_eq!(reloader.check(&screener), None);
    file.write(&format!("{TOKENS}{}", &OTHER_TOKEN[..20]));
    assert_eq!(reloader.check(&screener), None);
    assert!(!denies(&screener, &OTHER_TOKEN[..10]));
    file.write(&format!("{TOKENS}{OTHER_TOKEN}\n"));
    assert_eq!(reloader.check(&screener), None);
    assert!(reloader.check(&screener).is_some());
    assert!(denies(&screener, OTHER_TOKEN));
}

#[test]
fn a_file_that_does_not_load_leaves_the_old_tokens_in_force() {
    let file = TempFile::new("bad", TOKENS);
    let screener = screener();
    let mut reloader = watching(file.path(), false, TOKENS.as_bytes());

    // A token with a forbidden character, then an empty file, then no file.
    let bad_token = "bad/token-0123456789abcdef";
    for contents in [Some(format!("{bad_token}\n")), Some(String::new()), None] {
        match &contents {
            Some(text) => file.write(text),
            None => std::fs::remove_file(&file.0).unwrap(),
        }
        assert_eq!(reloader.check(&screener), None);
        let line = reloader.check(&screener).unwrap();
        assert!(
            line.contains("failed, the tokens loaded before stay in force (2)"),
            "{line}"
        );
        assert!(!line.contains(bad_token), "the log never holds token text");
        // The failure is reported once, not at every check.
        assert_eq!(reloader.check(&screener), None);
        assert!(denies(&screener, TOKEN));
    }

    // Putting a good file back recovers.
    file.write(&format!("{OTHER_TOKEN}\n"));
    reloader.check(&screener);
    let line = reloader.check(&screener).unwrap();
    assert!(line.ends_with("1 token in force (was 2)"), "{line}");
    assert!(denies(&screener, OTHER_TOKEN));
    assert!(!denies(&screener, TOKEN));
}

#[test]
fn putting_the_loaded_file_back_clears_a_reported_failure() {
    let file = TempFile::new("back", TOKENS);
    let screener = screener();
    let mut reloader = watching(file.path(), false, TOKENS.as_bytes());

    file.write("");
    reloader.check(&screener);
    assert!(reloader.check(&screener).is_some());
    file.write(TOKENS);
    assert_eq!(reloader.check(&screener), None);
    // The same bad file again is a new event and is reported again.
    file.write("");
    reloader.check(&screener);
    assert!(reloader.check(&screener).is_some());
}

#[test]
fn a_reload_keeps_the_decoding_settings() {
    let file = TempFile::new("decoding", TOKENS);
    let screener = decoding(usize::MAX);
    let mut reloader = watching(file.path(), false, TOKENS.as_bytes());
    file.write(&format!("{OTHER_TOKEN}\n"));
    reloader.check(&screener);
    reloader.check(&screener).unwrap();

    let encoded = B64.encode(format!("KEY={OTHER_TOKEN}"));
    assert!(denies(&screener, &encoded));
    assert_eq!(screener.matcher().passes(), Passes::ALL);
}

#[test]
fn a_manifest_reloads_as_a_manifest() {
    let manifest = |id: &str, token: &str| {
        format!(r#"{{"version":1,"tokens":[{{"id":"{id}","token":"{token}"}}]}}"#)
    };
    let first = manifest("first", TOKEN);
    let file = TempFile::new("manifest", &first);
    let screener = Screener::from_manifest(first.as_bytes(), SECRET).unwrap();
    let mut reloader = watching(file.path(), true, first.as_bytes());

    file.write(&manifest("second", OTHER_TOKEN));
    reloader.check(&screener);
    reloader.check(&screener).unwrap();
    let (reply, _) = screener.decide(&frame(OTHER_TOKEN));
    assert!(reply.contains(r#""reference_id":"second""#), "{reply}");
}

#[test]
fn a_running_server_picks_up_a_changed_file() {
    let file = TempFile::new("running", TOKENS);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let reloader = watching(file.path(), false, TOKENS.as_bytes());
    let every = Duration::from_millis(20);
    std::thread::spawn(move || {
        serve_reloading(listener, &screener(), 2, Some((reloader, every)));
    });

    assert_eq!(post(port, &frame(OTHER_TOKEN)).1, ALLOW);
    file.write(&format!("{OTHER_TOKEN}\n"));
    let deadline = Instant::now() + Duration::from_secs(5);
    while post(port, &frame(OTHER_TOKEN)).1 == ALLOW {
        assert!(Instant::now() < deadline, "the new token was never loaded");
        std::thread::sleep(every);
    }
    // The token that was removed is no longer denied.
    assert_eq!(post(port, &frame(TOKEN)).1, ALLOW);
}

#[test]
fn the_reload_option_parses() {
    assert_eq!(args("tokens.txt").unwrap().common.reload, None);
    let config = args("--reload-secs 5 tokens.txt").unwrap();
    assert_eq!(config.common.reload, Some(Duration::from_secs(5)));
    assert!(args("--reload-secs 0 tokens.txt").is_err());
    assert!(args("--reload-secs soon tokens.txt").is_err());
}

// Alerts.

/// Gives `screener` an alert file, runs `requests` against it, and returns the
/// alerts written, parsed.
fn alerts_for(
    name: &str,
    mut screener: Screener,
    requests: &[(&[u8], &str)],
) -> Vec<serde_json::Value> {
    let file = TempFile::new(name, "");
    let target = Target::File(file.0.clone());
    screener.alerts = Some(Alerts::start(vec![target], |_| {}).unwrap());
    for (body, id) in requests {
        screener.decide_for(body, id);
    }
    // Closing writes everything queued.
    screener.alerts.take().unwrap().close();
    let written = std::fs::read_to_string(&file.0).unwrap();
    assert!(!written.contains(TOKEN), "an alert never holds token text");
    written
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn a_deny_raises_one_alert_and_an_allow_raises_none() {
    let clean = frame("nothing here");
    let found = frame(TOKEN);
    let events = alerts_for(
        "deny",
        screener(),
        &[(&clean, "req_clean"), (&found, "req_found")],
    );
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event["class_uid"], 2004);
    assert_eq!(event["disposition"], "Blocked");
    assert_eq!(event["metadata"]["correlation_uid"], "req_found");
    assert_eq!(event["unmapped"]["token_id"], "canary-1");
    assert_eq!(event["unmapped"]["pass"], "exact");
    assert_eq!(event["unmapped"]["enforcement_point"], "hook-server");
}

#[test]
fn audit_verdict_references_match_alerts_and_fit_claudes_limit() {
    let id = "a".repeat(64);
    let manifest = serde_json::json!({"version": 1, "tokens": [{"id": id, "token": TOKEN}]});
    let manifest = serde_json::to_vec(&manifest).unwrap();
    let mut screener = Screener::from_manifest(&manifest, SECRET).unwrap();
    screener.audit_reference_ids = true;
    screener.echo = false;
    let body = frame(TOKEN);
    let reply = |request_id| {
        serde_json::from_str::<serde_json::Value>(&screener.decide_for(&body, request_id).0)
            .unwrap()
    };
    let first = reply("req_one");
    let reference = first["reference_id"].as_str().unwrap();
    assert_eq!(first["action"], "deny");
    assert_eq!(first["deny_reason"], format!("{DENY_REASON}."));
    assert!(reference.len() <= 50);
    assert!(
        reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    );
    assert_eq!(reply("req_one")["reference_id"], reference);
    assert_ne!(reply("req_two")["reference_id"], reference);

    let alerts = alerts_for("audit-ref", screener, &[(&body, "req_one")]);
    assert_eq!(alerts[0]["metadata"]["correlation_uid"], "req_one");
    assert_eq!(alerts[0]["unmapped"]["verdict_reference_id"], reference);
    assert_eq!(alerts[0]["unmapped"]["token_id"], "a".repeat(64));
}

#[test]
fn each_alert_has_its_own_id() {
    let found = frame(TOKEN);
    let events = alerts_for("ids", screener(), &[(&found, "a"), (&found, "b")]);
    assert_eq!(events.len(), 2);
    assert_ne!(events[0]["metadata"]["uid"], events[1]["metadata"]["uid"]);
}

#[test]
fn dry_run_raises_an_alert_marked_as_logged_only() {
    let mut dry = screener();
    dry.dry_run = true;
    let found = frame(TOKEN);
    let events = alerts_for("dry", dry, &[(&found, "req_1")]);
    assert_eq!(events[0]["action"], "Allowed");
    assert_eq!(events[0]["disposition"], "Logged");
    assert_eq!(events[0]["unmapped"]["dry_run"], true);
}

#[test]
fn an_exceeded_budget_raises_an_alert_whichever_way_it_is_answered() {
    let padded = frame(&B64.encode("padding ".repeat(200)));
    for (policy, disposition) in [
        (BudgetPolicy::Deny, "Blocked"),
        (BudgetPolicy::Allow, "Allowed"),
    ] {
        let mut tight = decoding(64);
        tight.on_budget = policy;
        let events = alerts_for("budget", tight, &[(&padded, "req_1")]);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["severity"], "Medium");
        assert_eq!(events[0]["disposition"], disposition);
        assert!(events[0]["unmapped"].get("token_id").is_none());
    }
}

#[test]
fn an_encoded_token_is_named_with_the_pass_that_found_it() {
    let encoded = frame(&B64.encode(format!("KEY={TOKEN}")));
    let events = alerts_for("pass", decoding(usize::MAX), &[(&encoded, "req_1")]);
    assert_eq!(events[0]["unmapped"]["pass"], "base64");
}

#[test]
fn a_served_request_puts_its_webhook_id_in_the_alert() {
    let file = TempFile::new("served", "");
    let mut screener = screener();
    let target = Target::File(file.0.clone());
    screener.alerts = Some(Alerts::start(vec![target], |_| {}).unwrap());
    let port = start(screener);
    assert_ne!(post(port, &frame(TOKEN)).1, ALLOW);

    let deadline = Instant::now() + Duration::from_secs(5);
    let written = loop {
        let written = std::fs::read_to_string(&file.0).unwrap();
        if written.ends_with('\n') {
            break written;
        }
        assert!(Instant::now() < deadline, "no alert was written");
        std::thread::sleep(Duration::from_millis(10));
    };
    let event: serde_json::Value = serde_json::from_str(written.trim()).unwrap();
    assert_eq!(event["metadata"]["correlation_uid"], "req_1");
}

#[test]
fn the_alerts_option_parses() {
    assert!(args("tokens.txt").unwrap().common.alerts.is_empty());
    let config = args("--alerts stdout --alerts file:/tmp/a.jsonl tokens.txt").unwrap();
    assert_eq!(
        config.common.alerts,
        vec![
            Target::Stdout,
            Target::File(std::path::PathBuf::from("/tmp/a.jsonl"))
        ]
    );
    assert!(matches!(
        args("--alerts http://127.0.0.1:9000/a tokens.txt")
            .unwrap()
            .common
            .alerts[..],
        [Target::Webhook(_)]
    ));
    assert!(args("--alerts https://example.com/a tokens.txt").is_err());
    assert!(args("--alerts syslog tokens.txt").is_err());
}

// Hashed manifests.

use honeyhook_core::hashed::Salt;
use honeyhook_core::signature::SecretKey;

fn plain_manifest(id: &str, token: &str) -> String {
    format!(r#"{{"version":1,"tokens":[{{"id":"{id}","token":"{token}"}}]}}"#)
}

fn hashed_manifest(id: &str, token: &str) -> String {
    Registry::from_manifest(plain_manifest(id, token).as_bytes())
        .unwrap()
        .to_hashed_manifest(&Salt::new([9; 32]))
        .unwrap()
}

#[test]
fn a_hashed_manifest_denies_without_ever_holding_or_echoing_the_token() {
    let manifest = hashed_manifest("decoy-1", TOKEN);
    assert!(!manifest.contains(TOKEN));
    let screener = Screener::from_manifest(manifest.as_bytes(), SECRET)
        .unwrap()
        .decoding(Passes::ALL, Limits::default());
    assert!(screener.matcher().is_hashed());

    for body in [frame(TOKEN), frame(&B64.encode(format!("KEY={TOKEN}")))] {
        let (reply, what) = screener.decide(&body);
        // Echo is on, but there is no token text to echo.
        assert_eq!(reply, deny_reply("decoy-1", None));
        assert!(!what.contains(TOKEN));
    }
    assert_eq!(screener.decide(&frame("clean")).0, ALLOW);
    assert_eq!(screener.decide(&frame(&TOKEN[1..])).0, ALLOW);
}

#[test]
fn a_served_hashed_manifest_answers_like_a_plain_one_minus_the_echo() {
    let port = start(
        Screener::from_manifest(hashed_manifest("decoy-1", TOKEN).as_bytes(), SECRET).unwrap(),
    );
    assert_eq!(
        post(port, &frame(TOKEN)),
        (200, deny_reply("decoy-1", None))
    );
    assert_eq!(post(port, &frame("clean")), (200, ALLOW.to_string()));
}

#[test]
fn a_hashed_manifest_reloads() {
    let first = hashed_manifest("first", TOKEN);
    let file = TempFile::new("hashed-reload", &first);
    let screener = Screener::from_manifest(first.as_bytes(), SECRET).unwrap();
    let mut reloader = watching(file.path(), true, first.as_bytes());
    file.write(&hashed_manifest("second", OTHER_TOKEN));
    reloader.check(&screener);
    reloader.check(&screener).unwrap();
    assert!(denies(&screener, OTHER_TOKEN));
    assert!(!denies(&screener, TOKEN));
}

// Signed manifests.

fn signing_key() -> SecretKey {
    SecretKey::from_seed([4; 32])
}

#[test]
fn a_signed_manifest_loads_and_a_changed_one_does_not() {
    let manifest = plain_manifest("decoy-1", TOKEN);
    let secret = signing_key();
    let signature = secret.sign(manifest.as_bytes());
    let key = secret.public();
    let screener =
        Screener::from_signed_manifest(manifest.as_bytes(), signature.as_bytes(), &key, SECRET)
            .unwrap();
    assert!(denies(&screener, TOKEN));

    // The same signature over a manifest with another token.
    let changed = plain_manifest("decoy-1", OTHER_TOKEN);
    let error =
        Screener::from_signed_manifest(changed.as_bytes(), signature.as_bytes(), &key, SECRET)
            .err()
            .unwrap();
    assert!(error.contains("does not match its signature"), "{error}");
    assert!(!error.contains(OTHER_TOKEN));

    // A signature by some other key.
    let other = SecretKey::from_seed([5; 32]).sign(manifest.as_bytes());
    assert!(
        Screener::from_signed_manifest(manifest.as_bytes(), other.as_bytes(), &key, SECRET)
            .is_err()
    );
}

#[test]
fn a_reload_needs_a_signature_that_fits_the_new_manifest() {
    let secret = signing_key();
    let first = plain_manifest("first", TOKEN);
    let first_signature = secret.sign(first.as_bytes());
    let file = TempFile::new("signed-reload", &first);
    let signature_file = signature_path(file.path());
    std::fs::write(&signature_file, &first_signature).unwrap();
    let screener = Screener::from_signed_manifest(
        first.as_bytes(),
        first_signature.as_bytes(),
        &secret.public(),
        SECRET,
    )
    .unwrap();
    let mut reloader = watching_signed(
        file.path(),
        secret.public(),
        first.as_bytes(),
        first_signature.as_bytes(),
    );
    assert_eq!(reloader.check(&screener), None);

    // Someone swaps the manifest but cannot sign it.
    let second = plain_manifest("second", OTHER_TOKEN);
    file.write(&second);
    assert_eq!(reloader.check(&screener), None);
    let line = reloader.check(&screener).unwrap();
    assert!(
        line.contains("failed") && line.contains("does not match its signature"),
        "{line}"
    );
    assert!(denies(&screener, TOKEN), "the signed tokens stay in force");
    assert!(!denies(&screener, OTHER_TOKEN));

    // The owner signs the new manifest: now it loads.
    std::fs::write(&signature_file, secret.sign(second.as_bytes())).unwrap();
    assert_eq!(reloader.check(&screener), None);
    let line = reloader.check(&screener).unwrap();
    assert!(line.contains("reloaded"), "{line}");
    assert!(denies(&screener, OTHER_TOKEN));

    // A missing signature file is a failure, not a pass.
    file.write(&plain_manifest("third", TOKEN));
    std::fs::remove_file(&signature_file).unwrap();
    reloader.check(&screener);
    let line = reloader.check(&screener).unwrap();
    assert!(line.contains("failed"), "{line}");
    assert!(denies(&screener, OTHER_TOKEN));
}

#[test]
fn the_manifest_key_option_parses_and_implies_a_manifest() {
    let config = args("--manifest-key signing.pub manifest.json").unwrap();
    assert_eq!(config.common.manifest_key.as_deref(), Some("signing.pub"));
    assert!(config.common.manifest);
    assert_eq!(args("manifest.json").unwrap().common.manifest_key, None);
    assert!(args("--manifest-key").is_err());
}

#[test]
fn a_request_id_that_holds_a_token_is_left_out_of_the_alert() {
    let found = frame(TOKEN);
    // `alerts_for` itself checks that nothing written holds the token.
    let events = alerts_for("id-token", screener(), &[(&found, TOKEN)]);
    assert_eq!(events.len(), 1);
    assert!(events[0]["metadata"].get("correlation_uid").is_none());
}

// Expiry warnings.

/// A manifest with one token that expired on 2026-12-01 and, with `soon`, one
/// that expires on 2027-01-06.
fn dated_manifest(soon: bool) -> String {
    let past =
        format!(r#"{{"id":"past","tenant":"acme","expires":"2026-12-01","token":"{TOKEN}"}}"#);
    let soon = if soon {
        format!(r#",{{"id":"soon","expires":"2027-01-06","token":"{OTHER_TOKEN}"}}"#)
    } else {
        String::new()
    };
    format!(r#"{{"version":1,"tokens":[{past}{soon}]}}"#)
}

/// The watch a program would hold after starting with `manifest`.
fn expiry_watch(manifest: &str, within_days: u32) -> ExpiryWatch {
    let registry = honeyhook_core::Registry::from_manifest(manifest.as_bytes()).unwrap();
    let mut watch = ExpiryWatch::new(within_days);
    watch.load(&registry);
    watch
}

#[test]
fn the_expiry_warning_option_parses() {
    assert_eq!(args("tokens.txt").unwrap().common.expiry_warning_days, 30);
    let config = args("--expiry-warning-days 7 tokens.txt").unwrap();
    assert_eq!(config.common.expiry_warning_days, 7);
    let config = args("--expiry-warning-days=0 tokens.txt").unwrap();
    assert_eq!(config.common.expiry_warning_days, 0);
    assert!(args("--expiry-warning-days soon tokens.txt").is_err());
    assert!(args("--expiry-warning-days").is_err());
    assert!(USAGE.contains("--expiry-warning-days <n>"));
}

#[test]
fn a_reload_warns_of_expiry_and_an_expired_token_is_still_denied() {
    let first = dated_manifest(false);
    let file = TempFile::new("expiry", &first);
    let screener = Screener::from_manifest(first.as_bytes(), SECRET).unwrap();
    let mut watch = expiry_watch(&first, 30);
    let today = honeyhook_core::Date::parse("2026-12-07").unwrap();
    let at_start = watch.lines(today);
    assert_eq!(
        at_start,
        [
            "expiry warning: token past (tenant acme), expiry date 2026-12-01, 6 days ago: \
          expired; still matched, as a retired token is"
        ]
    );
    assert!(denies(&screener, TOKEN), "an expired token is still denied");

    let mut reloader = watching(file.path(), true, first.as_bytes()).with_expiry(watch);
    assert!(reloader.tick(&screener, Some(today)).is_empty());
    file.write(&dated_manifest(true));
    assert!(reloader.tick(&screener, Some(today)).is_empty());
    let lines = reloader.tick(&screener, Some(today));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("reloaded "), "{lines:?}");
    assert_eq!(
        lines[1],
        "expiry warning: token soon (tenant default), expiry date 2027-01-06, 30 days left: \
         expires soon; it stays matched after that date"
    );
    assert!(denies(&screener, TOKEN) && denies(&screener, OTHER_TOKEN));
    // Later the same day: nothing. The next day: both again, once.
    assert!(reloader.tick(&screener, Some(today)).is_empty());
    let tomorrow = today.plus_days(1);
    let lines = reloader.tick(&screener, tomorrow);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(reloader.tick(&screener, tomorrow).is_empty());
    for line in at_start.iter().chain(&lines) {
        assert!(!line.contains(TOKEN) && !line.contains(OTHER_TOKEN));
    }
}

// Who sent the request, in the alert.

/// A hook request body with the caller's members and `content` as the
/// output of one tool. `members` is JSON text, put before `messages`.
fn frame_from(members: &str, content: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"prompt",{members},"messages":[{{"role":"user","content":[{{"type":"tool_result","content":"{content}"}}]}}]}}"#
    )
    .into_bytes()
}

const CALLER: &str = r#""request_id":"req_1","tenant_id":null,"actor":{"type":"user","id":"user_made_up_01"},"source":{"application":"claude-code"},"session_id":"session-41","model":"example-model","metadata":{}"#;

#[test]
fn an_alert_says_who_sent_the_request() {
    let found = frame_from(CALLER, TOKEN);
    let events = alerts_for("caller", screener(), &[(&found, "req_1")]);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0]["unmapped"],
        serde_json::json!({
            "enforcement_point": "hook-server",
            "dry_run": false,
            "token_id": "canary-1",
            "tenant": "default",
            "pass": "exact",
            "actor_id": "user_made_up_01",
            "source_application": "claude-code",
            "session_id": "session-41",
            "model": "example-model",
        })
    );
    // The hook's request names no agent, run or task.
    for absent in ["agent_id", "run_id", "task_id"] {
        assert!(events[0]["unmapped"].get(absent).is_none(), "{absent}");
    }
}

#[test]
fn the_caller_is_in_dry_run_and_not_fully_screened_alerts_too() {
    let mut dry = screener();
    dry.dry_run = true;
    let found = frame_from(CALLER, TOKEN);
    let events = alerts_for("caller-dry", dry, &[(&found, "req_1")]);
    assert_eq!(events[0]["unmapped"]["dry_run"], true);
    assert_eq!(events[0]["unmapped"]["session_id"], "session-41");
    assert_eq!(events[0]["unmapped"]["actor_id"], "user_made_up_01");

    for policy in [BudgetPolicy::Allow, BudgetPolicy::Deny] {
        // Enough for the caller's values, which are screened with the same
        // limits; not enough for the body.
        let mut tight = decoding(1024);
        tight.on_budget = policy;
        let padded = frame_from(CALLER, &"QUJD".repeat(1024));
        let events = alerts_for("caller-budget", tight, &[(&padded, "req_1")]);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["severity"], "Medium");
        assert_eq!(events[0]["unmapped"]["source_application"], "claude-code");
        assert_eq!(events[0]["unmapped"]["model"], "example-model");
    }
}

#[test]
fn a_request_without_the_caller_members_alerts_as_before() {
    let found = frame(TOKEN);
    let events = alerts_for("no-caller", screener(), &[(&found, "req_1")]);
    assert_eq!(
        events[0]["unmapped"],
        serde_json::json!({
            "enforcement_point": "hook-server",
            "dry_run": false,
            "token_id": "canary-1",
            "tenant": "default",
            "pass": "exact",
        })
    );
    // Null, missing and wrong-typed members are absent and fail nothing.
    let odd = r#""actor":{"type":"user","id":null},"source":"claude-code","session_id":41,"model":null,"metadata":["a"]"#;
    let found = frame_from(odd, TOKEN);
    let screener = screener();
    let (reply, _) = screener.decide(&found);
    assert!(reply.contains(r#""action":"deny""#));
    let events = alerts_for("odd-caller", screener, &[(&found, "req_1")]);
    assert_eq!(events[0]["unmapped"].as_object().unwrap().len(), 5);
}

#[test]
fn a_caller_value_that_holds_a_token_is_left_out_and_still_denies() {
    // The token is nowhere but in `session_id`: the whole body is still
    // screened, so the request is denied; the alert leaves the member out.
    // `alerts_for` itself checks that nothing written holds the token.
    let members = format!(
        r#""actor":{{"id":"user_made_up_01"}},"source":{{"application":"app-{TOKEN}"}},"session_id":"{TOKEN}","model":"example-model","metadata":{{"note":"{TOKEN}","team":"payments","{TOKEN}":"v"}}"#
    );
    let body = frame_from(&members, "nothing here");
    let screener = screener();
    let (reply, _) = screener.decide(&body);
    assert!(reply.contains(r#""action":"deny""#));
    let events = alerts_for("caller-token", screener, &[(&body, "req_1")]);
    let unmapped = &events[0]["unmapped"];
    assert_eq!(unmapped["actor_id"], "user_made_up_01");
    assert_eq!(unmapped["model"], "example-model");
    assert!(unmapped.get("session_id").is_none());
    assert!(unmapped.get("source_application").is_none());
    // `assert!`, so that a failure does not print what a label holds.
    assert!(
        unmapped["labels"] == serde_json::json!({"team": "payments"}),
        "only the clean label is written"
    );

    // With decoding on, a value that holds the token encoded is left out too.
    let encoded = B64.encode(format!("x{TOKEN}"));
    let members = format!(r#""session_id":"{encoded}","model":"example-model""#);
    let body = frame_from(&members, TOKEN);
    let events = alerts_for("caller-encoded", decoding(usize::MAX), &[(&body, "req_1")]);
    assert!(events[0]["unmapped"].get("session_id").is_none());
    assert_eq!(events[0]["unmapped"]["model"], "example-model");
    // The same passes as the request: the exact search does not see it.
    let events = alerts_for(
        "caller-encoded-exact",
        self::screener(),
        &[(&body, "req_1")],
    );
    // `assert!`, so that a failure does not print the encoded token.
    assert!(events[0]["unmapped"]["session_id"] == encoded.as_str());
}

#[test]
fn a_caller_value_that_is_too_long_or_has_a_control_character_is_left_out() {
    let long = "s".repeat(257);
    let members = format!(
        r#""actor":{{"id":""}},"source":{{"application":"two\nlines"}},"session_id":"{long}","model":"{}""#,
        "m".repeat(256)
    );
    let body = frame_from(&members, TOKEN);
    let events = alerts_for("caller-long", screener(), &[(&body, "req_1")]);
    let unmapped = &events[0]["unmapped"];
    for absent in ["actor_id", "source_application", "session_id"] {
        assert!(unmapped.get(absent).is_none(), "{absent}");
    }
    assert_eq!(unmapped["model"], "m".repeat(256).as_str());
}

#[test]
fn labels_come_from_the_option_and_from_the_request_metadata() {
    let config = args("--alert-label env=prod --alert-label=team=payments t").unwrap();
    let mut screener = screener();
    screener.labels = config.labels;
    let members = r#""metadata":{"ticket":"made-up-41","env":"from-the-request","count":7,"Bad Key":"v"},"model":"example-model""#;
    let body = frame_from(members, TOKEN);
    let events = alerts_for("labels", screener, &[(&body, "req_1")]);
    assert_eq!(
        events[0]["unmapped"]["labels"],
        serde_json::json!({"env": "prod", "team": "payments", "ticket": "made-up-41"})
    );

    // Without the option and without metadata there is no `labels` member.
    let events = alerts_for("no-labels", self::screener(), &[(&frame(TOKEN), "req_1")]);
    assert!(events[0]["unmapped"].get("labels").is_none());

    // Never more than 16: the operator's, then the request's in order of key.
    let mut screener = self::screener();
    screener.labels = args("--alert-label zz=1 t").unwrap().labels;
    let many: Vec<String> = (0..40).rev().map(|n| format!(r#""k{n:02}":"v""#)).collect();
    let body = frame_from(&format!(r#""metadata":{{{}}}"#, many.join(",")), TOKEN);
    let events = alerts_for("many-labels", screener, &[(&body, "req_1")]);
    let labels = events[0]["unmapped"]["labels"].as_object().unwrap();
    let keys: Vec<&str> = labels.keys().map(String::as_str).collect();
    let mut expected: Vec<String> = (0..15).map(|n| format!("k{n:02}")).collect();
    expected.push("zz".into());
    assert_eq!(keys, expected);
}

#[test]
fn the_alert_label_option_parses_and_refuses_bad_labels() {
    assert!(args("t").unwrap().labels.is_empty());
    let config = args("--alert-label env=prod --alert-label team=pay=ments t").unwrap();
    assert_eq!(
        config.labels.iter().collect::<Vec<_>>(),
        [("env", "prod"), ("team", "pay=ments")]
    );
    for bad in [
        "--alert-label env t",
        "--alert-label Env=prod t",
        "--alert-label env= t",
        "--alert-label env=a --alert-label env=b t",
        "--alert-label",
        // A forgotten value does not take the next option for one.
        "--alert-label --dry-run t",
        "--alert-label --alert-label=env=prod t",
    ] {
        assert!(args(bad).is_err(), "{bad}");
    }
    let seventeen: Vec<String> = (0..17).map(|n| format!("--alert-label k{n}=v")).collect();
    assert!(args(&format!("{} t", seventeen.join(" "))).is_err());
}

#[test]
fn a_token_split_across_caller_values_takes_them_all_out() {
    // Each half alone is no token. The body is denied for the token in the
    // tool output; `alerts_for` checks that no alert holds the token.
    let (first, second) = TOKEN.split_at(16);
    let absent = |unmapped: &serde_json::Value| {
        ["actor_id", "source_application", "session_id", "model"]
            .iter()
            .all(|name| unmapped.get(name).is_none())
    };
    let mut labelled = screener();
    labelled.labels = args("--alert-label env=prod t").unwrap().labels;

    // Across two members.
    let members = format!(
        r#""actor":{{"id":"user_made_up_01"}},"session_id":"{first}","model":"{second}","metadata":{{"team":"payments"}}"#
    );
    let body = frame_from(&members, TOKEN);
    let events = alerts_for("split-members", labelled, &[(&body, "req_1")]);
    let unmapped = &events[0]["unmapped"];
    assert!(absent(unmapped), "split across two members");
    // What the operator set stays; what the request sent goes.
    assert!(
        unmapped["labels"] == serde_json::json!({"env": "prod"}),
        "only the operator's label"
    );

    // Across a label's key and its value, and across two labels.
    for (case, metadata) in [
        ("key and value", format!(r#"{{"{first}":"{second}"}}"#)),
        (
            "two labels",
            format!(r#"{{"0":"{first}","{}":"{}"}}"#, &second[..4], &second[4..]),
        ),
    ] {
        let members = format!(r#""session_id":"session-41","metadata":{metadata}"#);
        let body = frame_from(&members, TOKEN);
        let events = alerts_for("split-labels", screener(), &[(&body, "req_1")]);
        let unmapped = &events[0]["unmapped"];
        assert!(absent(unmapped), "{case}: the members go too");
        assert!(unmapped.get("labels").is_none(), "{case}");
    }

    // Halves that do not meet: nothing is left out.
    let members = format!(
        r#""session_id":"{first}","model":"example-model","metadata":{{"note":"{second}"}}"#
    );
    let body = frame_from(&members, TOKEN);
    let events = alerts_for("not-split", screener(), &[(&body, "req_1")]);
    let unmapped = &events[0]["unmapped"];
    assert!(unmapped.get("session_id").is_some() && unmapped.get("model").is_some());
    assert!(unmapped["labels"].as_object().unwrap().len() == 1);
}

#[test]
fn characters_that_break_a_line_or_hide_text_never_reach_the_alert_file() {
    // Sent as JSON escapes, as a request would send them.
    let members = r#""actor":{"id":"nul\u0000"},"source":{"application":"two\nlines"},"session_id":"line\u2028separator","model":"rtl\u202eoverride","metadata":{"a":"bom\ufeff","b":"zero\u200bwidth","c":"cr\r","d":"caf\u00e9","e":"no-break\u00a0space"}"#;
    let body = frame_from(members, TOKEN);
    let file = TempFile::new("hidden", "");
    let mut screener = screener();
    screener.alerts = Some(Alerts::start(vec![Target::File(file.0.clone())], |_| {}).unwrap());
    screener.decide_for(&body, "req_1");
    screener.alerts.take().unwrap().close();
    let written = std::fs::read_to_string(&file.0).unwrap();
    // One alert on one line, whatever splits lines: Python's `splitlines`
    // and some log shippers split on more than a line feed.
    assert_eq!(written.matches('\n').count(), 1);
    assert!(written.ends_with('\n'));
    assert!(
        !written
            .trim_end_matches('\n')
            .chars()
            .any(honeyhook_core::alert::breaks_a_line_or_hides)
    );
    let event: serde_json::Value = serde_json::from_str(&written).unwrap();
    let unmapped = &event["unmapped"];
    for absent in ["actor_id", "source_application", "session_id", "model"] {
        assert!(unmapped.get(absent).is_none(), "{absent}");
    }
    assert_eq!(
        unmapped["labels"],
        serde_json::json!({"d": "caf\u{e9}", "e": "no-break\u{a0}space"})
    );
}

#[test]
fn a_hashed_manifest_screens_what_the_alert_says_about_the_caller() {
    let registry = honeyhook_core::Registry::from_token_list(TOKEN).unwrap();
    let manifest = registry
        .to_hashed_manifest(&honeyhook_core::hashed::Salt::new([7; 32]))
        .unwrap();
    let members = format!(
        r#""actor":{{"id":"user_made_up_01"}},"session_id":"s-{TOKEN}","metadata":{{"note":"{TOKEN}","team":"payments"}}"#
    );
    let body = frame_from(&members, "nothing here");
    let screener = Screener::from_manifest(manifest.as_bytes(), SECRET).unwrap();
    let events = alerts_for("caller-hashed", screener, &[(&body, "req_1")]);
    assert_eq!(events.len(), 1, "the token in the member is found");
    let unmapped = &events[0]["unmapped"];
    assert_eq!(unmapped["actor_id"], "user_made_up_01");
    assert!(unmapped.get("session_id").is_none());
    assert!(
        unmapped["labels"] == serde_json::json!({"team": "payments"}),
        "only the clean label is written"
    );
}

#[test]
fn the_reply_does_not_wait_for_the_alert() {
    use std::sync::mpsc;

    // The caller's members come after a megabyte of messages, so reading
    // them means going through the whole body.
    let filler = "A line of a transcript. ".repeat(1 << 16);
    let body = format!(
        r#"{{"type":"prompt","messages":[{{"role":"user","content":"{filler} {TOKEN}"}}],"session_id":"session-41","model":"example-model"}}"#
    );
    let file = TempFile::new("reply-first", "");
    let mut screener = screener();
    screener.alerts = Some(Alerts::start(vec![Target::File(file.0.clone())], |_| {}).unwrap());
    // The server stops here, after the reply and before it reads the caller
    // out of the body, until the test has the whole reply.
    let (reached, at_hook) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    screener.after_reply = Some(Box::new(move || {
        let _ = reached.send(());
        let _ = released
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30));
    }));
    let port = start(screener);

    // The whole reply arrives, and the connection ends, while the alert is
    // still to be made. Were the reply to wait for the alert, this would
    // wait on the hook, which waits on this.
    let (status, reply) = post(port, body.as_bytes());
    assert_eq!(status, 200);
    assert!(reply.contains(r#""action":"deny""#));
    at_hook
        .recv_timeout(Duration::from_secs(30))
        .expect("the server reaches the point after the reply");
    assert_eq!(std::fs::read_to_string(&file.0).unwrap(), "");

    // Then the alert is written, and it says who sent the request.
    release.send(()).unwrap();
    let wait_until = Instant::now() + Duration::from_secs(30);
    let written = loop {
        let written = std::fs::read_to_string(&file.0).unwrap();
        if written.ends_with('\n') || Instant::now() > wait_until {
            break written;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(!written.contains(TOKEN));
    let event: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(event["unmapped"]["session_id"], "session-41");
    assert_eq!(event["unmapped"]["model"], "example-model");
}

#[test]
fn an_alert_has_the_time_of_the_verdict() {
    let file = TempFile::new("verdict-time", "");
    let mut screener = screener();
    screener.alerts = Some(Alerts::start(vec![Target::File(file.0.clone())], |_| {}).unwrap());
    let body = frame_from(CALLER, TOKEN);
    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let (_, _, pending) = screener.decide_then(&body, "req_1", None);
    let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    screener.alert(pending.expect("an alert for a deny"), &body);
    screener.alerts.take().unwrap().close();
    let written = std::fs::read_to_string(&file.0).unwrap();
    let event: serde_json::Value = serde_json::from_str(&written).unwrap();
    let time = u128::from(event["time"].as_u64().unwrap());
    assert!(before.as_millis() <= time && time <= after.as_millis());
    // With alerts off there is nothing pending.
    let (_, _, pending) = self::screener().decide_then(&body, "req_1", None);
    assert!(pending.is_none());
}
