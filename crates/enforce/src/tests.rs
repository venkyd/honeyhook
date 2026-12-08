// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Tests for what the enforcement points share. Each program also tests the
//! same things through its own token storage and its own replies.

use std::sync::RwLock;
use std::time::Duration;

use honeyhook_alert::Target;
use honeyhook_core::Date;
use honeyhook_core::Limits;
use honeyhook_core::Matcher;
use honeyhook_core::Passes;
use honeyhook_core::Registry;
use honeyhook_core::Verdict;
use honeyhook_core::hashed::Salt;
use honeyhook_core::signature::SecretKey;

use super::*;

const TOKEN: &str = "8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e61";
const OTHER_TOKEN: &str = "c41d7e90a2b85f36d1e04c7a9b3f6e25";
const TOKENS: &str = "8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e61\nsecond-canary.txt\n";

/// A tokens file in a directory of its own, removed when dropped.
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn new(name: &str, contents: &str) -> TempFile {
        let dir = std::env::temp_dir().join(format!(
            "honeyhook-enforce-test-{}-{name}",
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

    fn remove(&self) {
        std::fs::remove_file(&self.0).unwrap();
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

/// A program's token storage, the simplest there can be.
struct Running(RwLock<Matcher>);

impl Running {
    fn start(source: &TokenSource) -> (Running, Reloader) {
        let (registry, digest) = source.load().unwrap();
        let matcher = compile(&registry, |_| {}).unwrap();
        (
            Running(RwLock::new(matcher)),
            Reloader::new(source.clone(), digest),
        )
    }

    fn denies(&self, text: &str) -> bool {
        !matches!(self.0.read().unwrap().scan(text.as_bytes()), Verdict::Allow)
    }
}

impl Reloadable for Running {
    fn install(&self, registry: &Registry) -> Result<(usize, usize), String> {
        let mut matcher = self.0.write().unwrap();
        let new = compile(registry, |_| {})?
            .with_passes(matcher.passes())
            .with_limits(matcher.limits());
        let counts = (matcher.token_count(), new.token_count());
        *matcher = new;
        Ok(counts)
    }

    fn token_count(&self) -> usize {
        self.0.read().unwrap().token_count()
    }
}

fn manifest(id: &str, token: &str) -> String {
    format!(r#"{{"version":1,"tokens":[{{"id":"{id}","token":"{token}"}}]}}"#)
}

fn signing_key() -> SecretKey {
    SecretKey::from_seed([4; 32])
}

// The options.

#[test]
fn passes_are_a_list_and_the_exact_search_is_always_on() {
    assert_eq!(parse_passes("exact"), Ok(Passes::EXACT));
    assert_eq!(parse_passes("all"), Ok(Passes::ALL));
    assert_eq!(
        parse_passes("json, hex"),
        Ok(Passes::EXACT | Passes::JSON | Passes::HEX)
    );
    assert_eq!(
        parse_passes("percent,base64"),
        Ok(Passes::EXACT | Passes::PERCENT | Passes::BASE64)
    );
    assert_eq!(
        parse_passes("json,rot13").unwrap_err(),
        "--passes: `rot13` is not a pass; the passes are exact, json, percent, base64, hex, and all"
    );
    assert!(parse_passes("").is_err());
}

/// Parses a command line as a program with one option of its own, `--own`,
/// would. Returns the shared options and the other arguments.
fn parse(line: &str) -> Result<(Options, Vec<String>), String> {
    let mut options = Options::new();
    let mut others = Vec::new();
    let mut args = line.split_whitespace().map(str::to_string);
    while let Some(arg) = args.next() {
        if !arg.starts_with("--") {
            others.push(arg);
            continue;
        }
        let mut flag = Flag::new(&arg, &mut args, "USAGE");
        match flag.name() {
            "--own" => others.push(format!("own:{}", flag.value()?)),
            _ if options.accept(&mut flag)? => {}
            _ => return Err("USAGE".into()),
        }
    }
    Ok((options, others))
}

#[test]
fn nothing_given_means_a_token_list_and_the_exact_search() {
    let (options, others) = parse("tokens.txt").unwrap();
    assert_eq!(options, Options::default());
    assert_eq!(others, ["tokens.txt"]);
    assert!(!options.manifest && !options.dry_run);
    assert_eq!(options.manifest_key, None);
    assert_eq!(options.passes, Passes::EXACT);
    assert_eq!(options.on_budget, None);
    assert_eq!(options.limits.max_time, Some(DECODE_TIME));
    assert!(options.alerts.is_empty());
    assert_eq!(options.reload, None);
    assert_eq!(options.expiry_warning_days, 30);
    assert_eq!(EXPIRY_WARNING_DAYS, 30);
}

#[test]
fn the_expiry_warning_window_is_an_option() {
    let window = |line: &str| parse(line).map(|(options, _)| options.expiry_warning_days);
    assert_eq!(window("--expiry-warning-days 7 t"), Ok(7));
    assert_eq!(window("--expiry-warning-days=90 t"), Ok(90));
    // 0 turns the warnings off.
    assert_eq!(window("--expiry-warning-days 0 t"), Ok(0));
    assert!(!ExpiryWatch::new(0).is_on());
    assert!(ExpiryWatch::new(1).is_on());
    // A number too big for the window is the widest window.
    assert_eq!(
        window("--expiry-warning-days 18446744073709551615 t"),
        Ok(u32::MAX)
    );
    assert_eq!(
        window("--expiry-warning-days soon t").unwrap_err(),
        "--expiry-warning-days needs a whole number, not `soon`"
    );
    assert_eq!(
        window("--expiry-warning-days -1 t").unwrap_err(),
        "--expiry-warning-days needs a whole number, not `-1`"
    );
    assert_eq!(
        window("t --expiry-warning-days").unwrap_err(),
        "--expiry-warning-days needs a value\nUSAGE"
    );
}

#[test]
fn the_shared_options_parse_and_the_rest_are_left_to_the_program() {
    let (options, others) = parse(
        "--manifest --dry-run --passes json,base64 --on-budget-exceeded=allow \
         --decode-limit-mib 8 --decode-time-ms=250 --decode-depth 3 --own=mine \
         --alerts stdout --alerts file:/tmp/alerts --reload-secs 5 tokens.json addr",
    )
    .unwrap();
    assert!(options.manifest && options.dry_run);
    assert_eq!(
        options.passes,
        Passes::EXACT | Passes::JSON | Passes::BASE64
    );
    assert_eq!(options.on_budget, Some(BudgetPolicy::Allow));
    assert_eq!(
        options.limits,
        Limits {
            max_decoded_bytes: 8 << 20,
            max_time: Some(Duration::from_millis(250)),
            max_depth: 3,
        }
    );
    assert_eq!(
        options.alerts,
        [Target::Stdout, Target::File("/tmp/alerts".into())]
    );
    assert_eq!(options.reload, Some(Duration::from_secs(5)));
    assert_eq!(others, ["own:mine", "tokens.json", "addr"]);

    let (options, _) = parse("--manifest-key signing.pub manifest.json").unwrap();
    assert_eq!(options.manifest_key.as_deref(), Some("signing.pub"));
    assert!(options.manifest, "a signed tokens file is a manifest");
}

#[test]
fn bad_option_values_are_refused() {
    assert_eq!(parse("--frobnicate t").unwrap_err(), "USAGE");
    assert_eq!(
        parse("t --passes").unwrap_err(),
        "--passes needs a value\nUSAGE"
    );
    assert_eq!(
        parse("--decode-depth two t").unwrap_err(),
        "--decode-depth needs a whole number, not `two`"
    );
    assert_eq!(
        parse("--on-budget-exceeded maybe t").unwrap_err(),
        "--on-budget-exceeded must be allow or deny"
    );
    assert_eq!(
        parse("--reload-secs 0 t").unwrap_err(),
        "--reload-secs must be 1 or more"
    );
    assert!(parse("--reload-secs soon t").is_err());
    assert!(parse("--alerts carrier-pigeon t").is_err());
    assert!(parse("--manifest-key").is_err());
    // Numbers too big for the limit they set are the largest it can be.
    let (options, _) =
        parse("--decode-depth 999 --decode-limit-mib 18446744073709551615 t").unwrap();
    assert_eq!(options.limits.max_depth, u8::MAX);
    assert_eq!(options.limits.max_decoded_bytes, usize::MAX);
}

#[test]
fn decoding_needs_an_explicit_budget_policy() {
    let (exact, _) = parse("t").unwrap();
    assert_eq!(exact.require_budget_policy("request"), Ok(()));
    let (decoding, _) = parse("--passes all t").unwrap();
    let error = decoding.require_budget_policy("message").unwrap_err();
    assert!(
        error.contains("say what happens to such a message with --on-budget-exceeded allow"),
        "{error}"
    );
    let (decided, _) = parse("--passes all --on-budget-exceeded deny t").unwrap();
    assert_eq!(decided.require_budget_policy("request"), Ok(()));
}

#[test]
fn the_options_say_how_the_tokens_file_is_read() {
    let plain = Options::new();
    assert_eq!(
        plain.token_source("tokens.txt"),
        Ok(TokenSource::new("tokens.txt", false))
    );

    let key_file = TempFile::new("key", &signing_key().public().to_text());
    let mut signed = Options::new();
    signed.manifest_key = Some(key_file.path().to_string());
    let source = signed.token_source("manifest.json").unwrap();
    assert!(source.is_signed());
    assert_eq!(source.path(), "manifest.json");

    key_file.write("not a key");
    let error = signed.token_source("manifest.json").unwrap_err();
    assert!(error.starts_with(key_file.path()), "{error}");
    key_file.remove();
    let error = signed.token_source("manifest.json").unwrap_err();
    assert!(error.starts_with(key_file.path()), "{error}");
}

// The tokens file.

#[test]
fn a_token_list_and_a_manifest_load_with_their_ids() {
    let list = TempFile::new("list", TOKENS);
    let (registry, digest) = TokenSource::new(list.path(), false).load().unwrap();
    assert_eq!(registry.len(), 2);
    assert!(registry.get("canary-2").is_some());
    assert!(digest == Digest::of(TOKENS.as_bytes(), None));

    let text = manifest("decoy-1", TOKEN);
    let file = TempFile::new("manifest", &text);
    let (registry, digest) = TokenSource::new(file.path(), true).load().unwrap();
    assert!(registry.get("decoy-1").is_some());
    assert!(digest == Digest::of(text.as_bytes(), None));
}

#[test]
fn a_file_that_does_not_load_says_why_without_showing_tokens() {
    let file = TempFile::new("bad", "");
    let list = TokenSource::new(file.path(), false);
    let error = |source: &TokenSource| source.load().unwrap_err();

    assert!(
        matches!(error(&list), LoadError::Rejected(why) if why.starts_with("the tokens file has no tokens"))
    );
    file.write(&format!("{TOKEN}\nbad/token-0123456789abcdef\n"));
    let bad = error(&list).to_string();
    assert!(bad.starts_with("tokens file "), "{bad}");
    assert!(!bad.contains("bad/token") && !bad.contains(TOKEN), "{bad}");
    std::fs::write(&file.0, [0xff, 0xfe]).unwrap();
    assert!(matches!(error(&list), LoadError::NotUtf8));
    assert_eq!(
        error(&list).to_string(),
        "the tokens file is not UTF-8 text"
    );

    let as_manifest = TokenSource::new(file.path(), true);
    file.write(TOKENS);
    let bad = error(&as_manifest).to_string();
    assert!(bad.starts_with("manifest: not valid JSON"), "{bad}");
    assert!(!bad.contains(TOKEN), "{bad}");
    file.write(&format!(
        r#"{{"version": 1, "tokens": [{{"id": "a", "token": "{TOKEN} oops"}}]}}"#
    ));
    let bad = error(&as_manifest).to_string();
    assert!(
        bad.starts_with("manifest: tokens[0]:") && !bad.contains(TOKEN),
        "{bad}"
    );

    file.remove();
    assert!(matches!(error(&list), LoadError::Tokens(_)));
}

#[test]
fn the_same_bytes_give_the_same_registry_without_a_file() {
    assert_eq!(
        registry_from(TOKENS.as_bytes(), false, None).unwrap().len(),
        2
    );
    assert_eq!(
        registry_from(b"# nothing\n", false, None).unwrap_err(),
        "the tokens file has no tokens: put one token per line (blank lines and lines starting with # are skipped)"
    );
    assert!(
        registry_from(TOKENS.as_bytes(), true, None)
            .unwrap_err()
            .starts_with("manifest: ")
    );
}

#[test]
fn a_signed_manifest_loads_only_with_a_signature_that_fits() {
    let secret = signing_key();
    let text = manifest("decoy-1", TOKEN);
    let file = TempFile::new("signed", &text);
    let signature_file = signature_path(file.path());
    assert_eq!(signature_file, format!("{}.sig", file.path()));
    let source = TokenSource::signed(file.path(), secret.public());

    // No signature file: nothing is loaded.
    assert!(matches!(
        source.load().unwrap_err(),
        LoadError::Signature(_)
    ));

    let signature = secret.sign(text.as_bytes());
    std::fs::write(&signature_file, &signature).unwrap();
    let (registry, digest) = source.load().unwrap();
    assert!(registry.get("decoy-1").is_some());
    assert!(digest == Digest::of(text.as_bytes(), Some(signature.as_bytes())));
    assert!(digest != Digest::of(text.as_bytes(), None));

    // The same signature over a manifest with another token.
    file.write(&manifest("decoy-1", OTHER_TOKEN));
    let error = source.load().unwrap_err().to_string();
    assert!(error.contains("does not match its signature"), "{error}");
    assert!(!error.contains(OTHER_TOKEN), "{error}");

    // A signature by some other key.
    file.write(&text);
    let other = SecretKey::from_seed([5; 32]).sign(text.as_bytes());
    std::fs::write(&signature_file, other).unwrap();
    assert!(matches!(source.load().unwrap_err(), LoadError::Rejected(_)));

    // An unsigned source does not look at the signature at all.
    assert!(TokenSource::new(file.path(), true).load().is_ok());
}

#[test]
fn a_digest_tells_the_two_files_apart_and_shows_nothing() {
    assert!(Digest::of(b"ab", Some(b"c")) != Digest::of(b"a", Some(b"bc")));
    assert!(Digest::of(b"ab", None) == Digest::of(b"ab", Some(b"")));
    let shown = format!("{:?}", Digest::of(TOKEN.as_bytes(), None));
    assert_eq!(shown, "Digest(..)");
}

#[test]
fn compiling_hands_on_the_warnings_and_never_token_text() {
    let twice = format!("{TOKEN}\n{TOKEN}\n");
    let registry = registry_from(twice.as_bytes(), false, None).unwrap();
    let mut lines = Vec::new();
    let matcher = compile(&registry, |line| lines.push(line.to_string())).unwrap();
    assert_eq!(matcher.token_count(), 1);
    assert_eq!(matcher.passes(), Passes::EXACT);
    assert_eq!(
        lines,
        ["warning: token canary-2 repeats canary-1 and was skipped"]
    );
}

// Reloading.

#[test]
fn a_changed_file_is_loaded_when_two_checks_in_a_row_see_the_same_contents() {
    let file = TempFile::new("settled", TOKENS);
    let (running, mut reloader) = Running::start(&TokenSource::new(file.path(), false));

    // Nothing changed: nothing happens.
    assert_eq!(reloader.check(&running), None);

    file.write(&format!("{TOKENS}{OTHER_TOKEN}\n"));
    // The first sighting of a change only notes it.
    assert_eq!(reloader.check(&running), None);
    assert!(!running.denies(OTHER_TOKEN));
    // The second, with the same contents, loads it.
    let line = reloader.check(&running).unwrap();
    assert_eq!(
        line,
        format!("reloaded {}: 3 tokens in force (was 2)", file.path())
    );
    assert!(running.denies(OTHER_TOKEN) && running.denies(TOKEN));
    assert_eq!(reloader.check(&running), None);
}

#[test]
fn a_file_still_being_written_is_not_loaded() {
    let file = TempFile::new("writing", TOKENS);
    let (running, mut reloader) = Running::start(&TokenSource::new(file.path(), false));

    // Each check sees different contents, as it would during a slow write.
    for written in [10, 20, 30] {
        file.write(&format!("{TOKENS}{}", &OTHER_TOKEN[..written]));
        assert_eq!(reloader.check(&running), None);
        assert_eq!(running.token_count(), 2);
    }
    // Back to what is loaded, then a change: the count starts again.
    file.write(TOKENS);
    assert_eq!(reloader.check(&running), None);
    file.write(&format!("{OTHER_TOKEN}\n"));
    assert_eq!(reloader.check(&running), None);
    let line = reloader.check(&running).unwrap();
    assert!(line.ends_with("1 token in force (was 2)"), "{line}");
    assert!(running.denies(OTHER_TOKEN) && !running.denies(TOKEN));
}

#[test]
fn a_failed_load_is_logged_once_and_keeps_the_old_tokens() {
    let file = TempFile::new("failed", TOKENS);
    let (running, mut reloader) = Running::start(&TokenSource::new(file.path(), false));

    // A token with a forbidden character, then an empty file, then no file.
    let bad_token = "bad/token-0123456789abcdef";
    for contents in [Some(format!("{bad_token}\n")), Some(String::new()), None] {
        match &contents {
            Some(text) => file.write(text),
            None => file.remove(),
        }
        assert_eq!(reloader.check(&running), None);
        let line = reloader.check(&running).unwrap();
        let start = format!(
            "reload of {} failed, the tokens loaded before stay in force (2): ",
            file.path()
        );
        assert!(line.starts_with(&start), "{line}");
        assert!(!line.contains(bad_token), "the log never holds token text");
        // The failure is reported once, not at every check.
        assert_eq!(reloader.check(&running), None);
        assert_eq!(reloader.check(&running), None);
        assert!(running.denies(TOKEN));
    }

    // Putting the loaded file back clears the failure, so the same bad file
    // is then a new event and is reported again.
    file.write(TOKENS);
    assert_eq!(reloader.check(&running), None);
    file.write("");
    assert_eq!(reloader.check(&running), None);
    assert!(reloader.check(&running).is_some());

    // A good file recovers.
    file.write(&format!("{OTHER_TOKEN}\n"));
    assert_eq!(reloader.check(&running), None);
    let line = reloader.check(&running).unwrap();
    assert!(line.ends_with("1 token in force (was 2)"), "{line}");
    assert!(running.denies(OTHER_TOKEN) && !running.denies(TOKEN));
}

#[test]
fn a_program_that_refuses_the_tokens_keeps_the_old_ones() {
    struct Refusing;
    impl Reloadable for Refusing {
        fn install(&self, _: &Registry) -> Result<(usize, usize), String> {
            Err("no room".into())
        }
        fn token_count(&self) -> usize {
            7
        }
    }
    let file = TempFile::new("refused", TOKENS);
    let source = TokenSource::new(file.path(), false);
    let (_, digest) = source.load().unwrap();
    let mut reloader = Reloader::new(source, digest);
    file.write(&format!("{OTHER_TOKEN}\n"));
    assert_eq!(reloader.check(&Refusing), None);
    let line = reloader.check(&Refusing).unwrap();
    assert!(line.ends_with("stay in force (7): no room"), "{line}");
    assert_eq!(reloader.check(&Refusing), None);
}

#[test]
fn a_reload_keeps_the_decoding_settings() {
    let file = TempFile::new("decoding", TOKENS);
    let (running, mut reloader) = Running::start(&TokenSource::new(file.path(), false));
    {
        let mut matcher = running.0.write().unwrap();
        *matcher = matcher.clone().with_passes(Passes::ALL);
    }
    file.write(&format!("{OTHER_TOKEN}\n"));
    reloader.check(&running);
    reloader.check(&running).unwrap();
    assert_eq!(running.0.read().unwrap().passes(), Passes::ALL);
}

#[test]
fn a_signed_reload_needs_a_signature_that_fits_the_new_manifest() {
    let secret = signing_key();
    let first = manifest("first", TOKEN);
    let file = TempFile::new("signed-reload", &first);
    let signature_file = signature_path(file.path());
    std::fs::write(&signature_file, secret.sign(first.as_bytes())).unwrap();
    let (running, mut reloader) =
        Running::start(&TokenSource::signed(file.path(), secret.public()));
    assert_eq!(reloader.check(&running), None);

    // Someone swaps the manifest but cannot sign it.
    let second = manifest("second", OTHER_TOKEN);
    file.write(&second);
    assert_eq!(reloader.check(&running), None);
    let line = reloader.check(&running).unwrap();
    assert!(
        line.contains("failed") && line.contains("does not match its signature"),
        "{line}"
    );
    assert!(!line.contains(OTHER_TOKEN), "{line}");
    assert!(running.denies(TOKEN), "the signed tokens stay in force");
    assert!(!running.denies(OTHER_TOKEN));
    assert_eq!(reloader.check(&running), None);

    // The owner signs the new manifest: the signature file alone changed,
    // and that is a change. Now it loads.
    std::fs::write(&signature_file, secret.sign(second.as_bytes())).unwrap();
    assert_eq!(reloader.check(&running), None);
    let line = reloader.check(&running).unwrap();
    assert!(line.starts_with("reloaded"), "{line}");
    assert!(running.denies(OTHER_TOKEN) && !running.denies(TOKEN));

    // A missing signature file is a failure, not a pass.
    file.write(&manifest("third", TOKEN));
    std::fs::remove_file(&signature_file).unwrap();
    assert_eq!(reloader.check(&running), None);
    let line = reloader.check(&running).unwrap();
    assert!(line.contains("failed"), "{line}");
    assert!(running.denies(OTHER_TOKEN) && !running.denies(TOKEN));
}

// The deny reply.

#[test]
fn the_deny_reply_names_the_token_only_when_asked() {
    assert_eq!(
        deny_reply("canary-1", None),
        r#"{"action":"deny","deny_reason":"This request contains a string your organization has blocked.","reference_id":"canary-1"}"#
    );
    assert_eq!(
        deny_reply("k8s-secret-02", Some("second-canary.txt")),
        r#"{"action":"deny","deny_reason":"This request contains a string your organization has blocked: second-canary.txt","reference_id":"k8s-secret-02"}"#
    );
    assert!(!deny_reply("canary-1", None).contains(TOKEN));
}

#[test]
fn the_unscreened_reply_is_the_refusal_for_an_exceeded_budget() {
    assert_eq!(
        refusal_reply(UNSCREENED_REASON, BUDGET_EXCEEDED),
        DENY_UNSCREENED
    );
}

#[test]
fn a_reply_is_one_line_of_json_whatever_goes_into_it() {
    let reply = refusal_reply("a \"quoted\"\nreason \\ é", "id\"x");
    assert!(!reply.contains('\n'));
    let parsed: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(parsed["action"], "deny");
    assert_eq!(parsed["deny_reason"], "a \"quoted\"\nreason \\ é");
    assert_eq!(parsed["reference_id"], "id\"x");
    // Every character a token may hold goes in as it is.
    let graphic: String = (b'!'..=b'~')
        .map(char::from)
        .filter(|c| !"\"\\".contains(*c))
        .collect();
    let reply = deny_reply("canary-1", Some(&graphic));
    assert!(reply.contains(&format!(": {graphic}\"")), "{reply}");
}

// Expiry warnings.

const THIRD_TOKEN: &str = "5e9b0d47c3a18f62b7d4e1a09c6f3b58";
const FOURTH_TOKEN: &str = "a7c2e4f6081b3d5f7a9c1e3b5d7f9a1c";
const FIFTH_TOKEN: &str = "d3f1b9a7c5e3016f8e6c4a2b0d9f7e5c";

fn day(text: &str) -> Date {
    Date::parse(text).unwrap()
}

/// A manifest of tokens given as (id, tenant, state, expiry date, token).
fn dated_manifest(tokens: &[(&str, &str, &str, Option<&str>, &str)]) -> String {
    let tokens: Vec<String> = tokens
        .iter()
        .map(|(id, tenant, state, expires, token)| {
            let expires = expires.map_or(String::new(), |date| format!(r#""expires":"{date}","#));
            format!(
                r#"{{"id":"{id}","tenant":"{tenant}","state":"{state}",{expires}"token":"{token}"}}"#
            )
        })
        .collect();
    format!(r#"{{"version":1,"tokens":[{}]}}"#, tokens.join(","))
}

/// Expired, expiring, beyond the window, undated and retired, as of 2026-12-07.
fn five_tokens() -> String {
    dated_manifest(&[
        ("past", "acme", "active", Some("2026-12-01"), TOKEN),
        ("soon", "default", "active", Some("2027-01-06"), OTHER_TOKEN),
        (
            "later",
            "default",
            "active",
            Some("2027-01-07"),
            THIRD_TOKEN,
        ),
        ("undated", "default", "active", None, FOURTH_TOKEN),
        (
            "retired",
            "default",
            "retired",
            Some("2026-12-01"),
            FIFTH_TOKEN,
        ),
    ])
}

fn watch(manifest: &str, within_days: u32) -> ExpiryWatch {
    let registry = Registry::from_manifest(manifest.as_bytes()).unwrap();
    let mut watch = ExpiryWatch::new(within_days);
    watch.load(&registry);
    watch
}

const PAST_LINE: &str = "expiry warning: token past (tenant acme), expiry date 2026-12-01, \
    6 days ago: expired; still matched, as a retired token is";
const SOON_LINE: &str = "expiry warning: token soon (tenant default), expiry date 2027-01-06, \
    30 days left: expires soon; it stays matched after that date";

#[test]
fn a_warning_names_the_token_its_tenant_the_date_and_the_days_left() {
    let mut watch = watch(&five_tokens(), 30);
    assert_eq!(watch.lines(day("2026-12-07")), [PAST_LINE, SOON_LINE]);
}

#[test]
fn the_window_decides_which_dates_are_worth_a_warning() {
    let lines = |within, today: &str| watch(&five_tokens(), within).lines(day(today));
    // One day short of the window: only the expired token.
    assert_eq!(lines(29, "2026-12-07"), [PAST_LINE]);
    assert_eq!(lines(31, "2026-12-07").len(), 3);
    // Off: nothing, not even for the expired token.
    assert!(lines(0, "2026-12-07").is_empty());
    // The day before, on, and after an expiry date.
    assert_eq!(
        lines(1, "2026-11-30"),
        [
            "expiry warning: token past (tenant acme), expiry date 2026-12-01, \
          1 day left: expires soon; it stays matched after that date"
        ]
    );
    assert_eq!(
        lines(1, "2026-12-01"),
        [
            "expiry warning: token past (tenant acme), expiry date 2026-12-01, \
          0 days left: expires soon; it stays matched after that date"
        ]
    );
    assert_eq!(
        lines(1, "2026-12-02"),
        [
            "expiry warning: token past (tenant acme), expiry date 2026-12-01, \
          1 day ago: expired; still matched, as a retired token is"
        ]
    );
    assert!(lines(1, "2026-11-29").is_empty());
}

#[test]
fn a_warning_is_given_once_a_day_for_a_token_and_date() {
    let mut watch = watch(&five_tokens(), 30);
    let today = day("2026-12-07");
    assert_eq!(watch.lines(today).len(), 2);
    // Every later look on the same day says nothing.
    for _ in 0..3 {
        assert!(watch.lines(today).is_empty());
    }
    // The next day says it all again, with the days counted anew, and the
    // token that has come inside the window is new.
    let next = watch.lines(day("2026-12-08"));
    assert_eq!(next.len(), 3, "{next:?}");
    assert!(next[0].contains("token past") && next[0].contains("7 days ago"));
    assert!(next[1].contains("token soon") && next[1].contains("29 days left"));
    assert!(next[2].contains("token later") && next[2].contains("30 days left"));
    assert!(watch.lines(day("2026-12-08")).is_empty());

    // The same tokens loaded again on that day are not warned about again.
    let registry = Registry::from_manifest(five_tokens().as_bytes()).unwrap();
    watch.load(&registry);
    assert!(watch.lines(day("2026-12-08")).is_empty());
}

#[test]
fn a_warning_never_holds_token_text_and_a_hashed_manifest_warns_the_same() {
    let plain = Registry::from_manifest(five_tokens().as_bytes()).unwrap();
    let hashed = plain.to_hashed_manifest(&Salt::new([9; 32])).unwrap();
    let today = day("2026-12-07");
    let plain_lines = watch(&five_tokens(), u32::MAX).lines(today);
    assert_eq!(plain_lines.len(), 3);
    for line in &plain_lines {
        for entry in plain.entries() {
            let token = entry.token().unwrap().as_str();
            assert!(!line.contains(token), "a warning holds a token");
        }
        assert!(!line.contains('\n'));
    }
    let mut hashed_watch = watch(&hashed, u32::MAX);
    assert_eq!(hashed_watch.lines(today), plain_lines);
    // Nor does the watch itself hold or show token text.
    let shown = format!("{hashed_watch:?}{:?}", watch(&five_tokens(), 30));
    for token in [TOKEN, OTHER_TOKEN, THIRD_TOKEN, FOURTH_TOKEN, FIFTH_TOKEN] {
        assert!(!shown.contains(token));
    }
}

#[test]
fn a_token_list_has_no_dates_to_warn_about() {
    let registry = Registry::from_token_list(TOKENS).unwrap();
    let mut watch = ExpiryWatch::new(30);
    watch.load(&registry);
    assert!(watch.lines(day("2026-12-07")).is_empty());
}

#[test]
fn the_clock_gives_a_date() {
    let today = today_utc().unwrap();
    assert!(today > day("2026-01-01"), "{today}");
}

/// A running program whose reloader also gives the expiry warnings.
fn running_with_expiry(file: &TempFile, within_days: u32) -> (Running, Reloader, Vec<String>) {
    let source = TokenSource::new(file.path(), true);
    let (registry, _) = source.load().unwrap();
    let mut expiry = ExpiryWatch::new(within_days);
    expiry.load(&registry);
    let at_start = expiry.lines(day("2026-12-07"));
    let (running, reloader) = Running::start(&source);
    (running, reloader.with_expiry(expiry), at_start)
}

#[test]
fn a_reload_warns_about_a_token_that_newly_expires() {
    let first = dated_manifest(&[("past", "acme", "active", Some("2026-12-01"), TOKEN)]);
    let file = TempFile::new("expiry-reload", &first);
    let (running, mut reloader, at_start) = running_with_expiry(&file, 30);
    assert_eq!(at_start, [PAST_LINE]);
    let today = Some(day("2026-12-07"));
    // Nothing changed and the day is the same: nothing to say.
    assert!(reloader.tick(&running, today).is_empty());

    file.write(&five_tokens());
    assert!(reloader.tick(&running, today).is_empty());
    // The reload line, then the warning for the token that is new; the one
    // already warned about today is not repeated.
    assert_eq!(
        reloader.tick(&running, today),
        [
            format!("reloaded {}: 5 tokens in force (was 1)", file.path()),
            SOON_LINE.to_string()
        ]
    );
    assert!(reloader.tick(&running, today).is_empty());
    // What matches is every token, whatever its date or state.
    for token in [TOKEN, OTHER_TOKEN, THIRD_TOKEN, FOURTH_TOKEN, FIFTH_TOKEN] {
        assert!(running.denies(token));
    }

    // The same token with another date is another warning.
    file.write(&dated_manifest(&[
        ("past", "acme", "active", Some("2026-12-02"), TOKEN),
        ("soon", "default", "active", Some("2027-01-06"), OTHER_TOKEN),
    ]));
    reloader.tick(&running, today);
    let lines = reloader.tick(&running, today);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].contains("token past") && lines[1].contains("2026-12-02, 5 days ago"));

    // A token that has left the file is no longer warned about, the next day.
    let lines = reloader.tick(&running, Some(day("2026-12-08")));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines.iter().all(|line| !line.contains("later")));
    assert!(reloader.tick(&running, Some(day("2026-12-08"))).is_empty());
}

#[test]
fn a_running_program_warns_again_each_day_without_a_reload() {
    let file = TempFile::new("expiry-daily", &five_tokens());
    let (running, mut reloader, at_start) = running_with_expiry(&file, 30);
    assert_eq!(at_start, [PAST_LINE, SOON_LINE]);
    // Ticks through the rest of the day, then midnight passes.
    for _ in 0..5 {
        assert!(reloader.tick(&running, Some(day("2026-12-07"))).is_empty());
    }
    let lines = reloader.tick(&running, Some(day("2026-12-08")));
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(reloader.tick(&running, Some(day("2026-12-08"))).is_empty());
    // Without a usable date nothing is said, and the next day is still said.
    assert!(reloader.tick(&running, None).is_empty());
    assert_eq!(reloader.tick(&running, Some(day("2026-12-09"))).len(), 3);
}

#[test]
fn a_failed_reload_keeps_the_dates_of_the_tokens_in_force() {
    let file = TempFile::new("expiry-failed", &five_tokens());
    let (running, mut reloader, _) = running_with_expiry(&file, 30);
    file.write("not a manifest");
    let today = Some(day("2026-12-08"));
    assert_eq!(reloader.tick(&running, today).len(), 3);
    let lines = reloader.tick(&running, today);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("failed"));
    // The next day still warns about the tokens that stayed in force.
    assert_eq!(reloader.tick(&running, Some(day("2026-12-09"))).len(), 3);
}

#[test]
fn with_warnings_off_a_reloader_only_reloads() {
    let file = TempFile::new("expiry-off", &five_tokens());
    let (running, mut reloader, at_start) = running_with_expiry(&file, 0);
    assert!(at_start.is_empty());
    file.write(&dated_manifest(&[(
        "past",
        "acme",
        "active",
        Some("2026-12-01"),
        TOKEN,
    )]));
    let today = Some(day("2026-12-07"));
    assert!(reloader.tick(&running, today).is_empty());
    assert_eq!(
        reloader.tick(&running, today),
        [format!(
            "reloaded {}: 1 token in force (was 5)",
            file.path()
        )]
    );
}

#[test]
fn an_alert_label_option_is_a_key_and_a_value() {
    use honeyhook_core::alert::AlertLabels;

    let mut labels = AlertLabels::new();
    assert_eq!(add_alert_label(&mut labels, "env=prod"), Ok(()));
    // The key ends at the first `=`.
    assert_eq!(add_alert_label(&mut labels, "query=a=b"), Ok(()));
    assert_eq!(
        labels.iter().collect::<Vec<_>>(),
        [("env", "prod"), ("query", "a=b")]
    );
    assert_eq!(
        add_alert_label(&mut labels, "env").unwrap_err(),
        "--alert-label needs key=value"
    );
    let long = "v".repeat(300);
    for (option, says) in [
        (
            "env=test",
            "--alert-label env: a label with this key has been set already",
        ),
        (
            "Env=prod",
            "--alert-label: a label key is 1 to 64 characters",
        ),
        ("=prod", "--alert-label: a label key is"),
        (
            "team=",
            "--alert-label team: a label value is 1 to 256 bytes",
        ),
        ("team=a\tb", "--alert-label team: a label value is"),
        (
            &format!("team={long}"),
            "--alert-label team: a label value is",
        ),
    ] {
        let error = add_alert_label(&mut labels, option).unwrap_err();
        assert!(error.starts_with(says), "{error}");
        // What was given is not repeated, but for a key that is well formed.
        assert!(!error.contains("Env") && !error.contains(&long), "{error}");
    }
    assert_eq!(labels.len(), 2);
    for n in 0..14 {
        assert_eq!(add_alert_label(&mut labels, &format!("k{n}=v")), Ok(()));
    }
    assert_eq!(
        add_alert_label(&mut labels, "more=v").unwrap_err(),
        "--alert-label more: an alert carries at most 16 labels"
    );
}
