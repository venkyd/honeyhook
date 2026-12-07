// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// A directory of its own for one test, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "honeyhook-cli-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }

    fn manifest(&self) -> String {
        self.path("manifest.json")
    }

    fn placements(&self) -> String {
        self.path("placements.json")
    }

    fn registry(&self) -> Registry {
        Registry::from_manifest(&std::fs::read(self.manifest()).unwrap()).unwrap()
    }

    /// Writes the token with this id into a file, as a person planting it would.
    fn plant(&self, id: &str, file: &str) {
        let registry = self.registry();
        let token = registry.get(id).unwrap().token().unwrap().as_str();
        std::fs::write(self.path(file), format!("# config\nAPI_KEY={token}\n")).unwrap();
    }

    /// Rewrites the manifest with one field of one entry changed.
    fn edit_manifest(&self, id: &str, field: &str, value: &str) {
        let mut manifest: Value =
            serde_json::from_slice(&std::fs::read(self.manifest()).unwrap()).unwrap();
        for entry in manifest["tokens"].as_array_mut().unwrap() {
            if entry["id"] == id {
                entry[field] = json!(value);
            }
        }
        std::fs::write(self.manifest(), pretty(&manifest)).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs a command line; returns the exit code (or the error) and the output.
fn cli(line: &[&str]) -> (Result<u8, String>, String) {
    let mut out = String::new();
    let result = run(line.iter().map(|s| s.to_string()).collect(), &mut out);
    (result, out)
}

fn ok(line: &[&str]) -> String {
    let (result, out) = cli(line);
    assert_eq!(result, Ok(0), "{out}");
    out
}

/// Every token in the manifest, to check that none of them is ever printed.
fn tokens(scratch: &Scratch) -> Vec<String> {
    scratch
        .registry()
        .entries()
        .iter()
        .map(|e| e.token().unwrap().as_str().to_string())
        .collect()
}

// generate

#[test]
fn generate_creates_a_manifest_that_loads() {
    let scratch = Scratch::new();
    let out = ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--count",
        "3",
    ]);

    let registry = scratch.registry();
    let ids: Vec<&str> = registry.entries().iter().map(|e| e.id()).collect();
    assert_eq!(ids, ["decoy-001", "decoy-002", "decoy-003"]);
    assert!(registry.warnings().is_empty());
    for entry in registry.entries() {
        assert_eq!(entry.tenant(), "default");
        assert_eq!(entry.state(), State::Active);
        assert_eq!(entry.created().unwrap().to_string(), today());
        assert_eq!(entry.token().unwrap().as_str().len(), DEFAULT_LENGTH);
    }
    let all = tokens(&scratch);
    assert_eq!(
        all.iter().collect::<HashSet<_>>().len(),
        3,
        "the tokens differ"
    );
    assert!(out.contains("3 tokens added"), "{out}");
    for token in &all {
        assert!(!out.contains(token), "a token was printed");
    }
}

#[test]
fn generate_adds_to_an_existing_manifest_without_reusing_ids() {
    let scratch = Scratch::new();
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--count",
        "2",
    ]);
    let before = tokens(&scratch);
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--tenant=payments",
        "--id-prefix",
        "decoy",
        "--token-prefix",
        "sk_live_",
        "--length",
        "24",
        "--expires",
        "2999-01-01",
    ]);

    let registry = scratch.registry();
    assert_eq!(registry.len(), 3);
    assert_eq!(
        &tokens(&scratch)[..2],
        before,
        "existing tokens are untouched"
    );
    let added = registry.get("decoy-003").unwrap();
    assert_eq!(added.tenant(), "payments");
    assert_eq!(added.expires().unwrap().to_string(), "2999-01-01");
    assert!(added.token().unwrap().as_str().starts_with("sk_live_"));
    assert_eq!(added.token().unwrap().as_str().len(), 32);
}

#[test]
fn generate_records_one_placement_per_place() {
    let scratch = Scratch::new();
    let out = ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--placements",
        &scratch.placements(),
        "--place",
        "a/.env",
        "--place",
        "b/.env",
    ]);
    assert!(
        out.contains("created  decoy-001  to plant at a/.env"),
        "{out}"
    );

    let placements = parse_placements(&std::fs::read(scratch.placements()).unwrap()).unwrap();
    let recorded: Vec<(&str, &str, &str)> = placements
        .iter()
        .map(|p| (p.id.as_str(), p.surface.as_str(), p.location.as_str()))
        .collect();
    assert_eq!(
        recorded,
        [
            ("decoy-001", "file", "a/.env"),
            ("decoy-002", "file", "b/.env")
        ]
    );
    assert_eq!(scratch.registry().len(), 2);
}

#[cfg(unix)]
#[test]
fn generated_files_are_private_to_their_owner() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--placements",
        &scratch.placements(),
        "--place",
        "x",
    ]);
    for file in [scratch.manifest(), scratch.placements()] {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{file}");
    }
    assert!(!Path::new(&format!("{}.tmp", scratch.manifest())).exists());
}

#[test]
fn generate_refuses_bad_requests_and_writes_nothing() {
    let scratch = Scratch::new();
    let manifest = scratch.manifest();
    for bad in [
        vec!["generate"],
        vec!["generate", "--manifest", &manifest, "--length", "15"],
        vec!["generate", "--manifest", &manifest, "--count", "0"],
        vec![
            "generate",
            "--manifest",
            &manifest,
            "--token-prefix",
            "has space",
        ],
        vec!["generate", "--manifest", &manifest, "--tenant", "a/b"],
        vec!["generate", "--manifest", &manifest, "--expires", "tomorrow"],
        vec![
            "generate",
            "--manifest",
            &manifest,
            "--expires",
            "2001-01-01",
        ],
        vec!["generate", "--manifest", &manifest, "--place", "x"],
        vec![
            "generate",
            "--manifest",
            &manifest,
            "--count",
            "2",
            "--place",
            "x",
            "--placements",
            "p",
        ],
        vec!["generate", "--manifest", &manifest, "--unknown"],
        vec!["generate", "--manifest"],
    ] {
        assert!(cli(&bad).0.is_err(), "{bad:?}");
        assert!(
            !Path::new(&manifest).exists(),
            "{bad:?} left a manifest behind"
        );
    }
}

#[test]
fn generate_refuses_to_build_on_a_manifest_that_does_not_load() {
    let scratch = Scratch::new();
    std::fs::write(scratch.manifest(), r#"{"version": 2, "tokens": []}"#).unwrap();
    let (result, _) = cli(&["generate", "--manifest", &scratch.manifest()]);
    assert!(result.unwrap_err().contains("version"));
    assert_eq!(
        std::fs::read_to_string(scratch.manifest()).unwrap(),
        r#"{"version": 2, "tokens": []}"#,
        "the file is left as it was"
    );
}

// verify

/// A scratch directory with three placed tokens, all planted.
fn planted() -> Scratch {
    let scratch = Scratch::new();
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--placements",
        &scratch.placements(),
        "--place",
        "one.env",
        "--place",
        "two.env",
        "--place",
        &scratch.path("three.env"),
    ]);
    scratch.plant("decoy-001", "one.env");
    scratch.plant("decoy-002", "two.env");
    scratch.plant("decoy-003", "three.env");
    scratch
}

fn verify(scratch: &Scratch) -> (Result<u8, String>, String) {
    let (result, out) = cli(&[
        "verify",
        "--manifest",
        &scratch.manifest(),
        "--placements",
        &scratch.placements(),
    ]);
    for token in tokens(scratch) {
        assert!(!out.contains(&token), "a token was printed");
    }
    (result, out)
}

#[test]
fn verify_passes_when_every_token_is_in_place() {
    let scratch = planted();
    let (result, out) = verify(&scratch);
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("3 ok, 0 drifted, 0 skipped."), "{out}");
    assert!(
        out.contains("decoy-001  one.env"),
        "relative to the placement file: {out}"
    );
}

#[test]
fn verify_reports_tokens_not_yet_planted() {
    let scratch = Scratch::new();
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--placements",
        &scratch.placements(),
        "--place",
        "one.env",
    ]);
    let (result, out) = verify(&scratch);
    assert_eq!(result, Ok(1));
    assert!(out.contains("MISSING   decoy-001  one.env"), "{out}");
}

#[test]
fn verify_reports_each_kind_of_drift() {
    let scratch = planted();
    // The token was edited out of one file, and another file was deleted.
    std::fs::write(scratch.path("one.env"), "API_KEY=rotated-by-someone\n").unwrap();
    std::fs::remove_file(scratch.path("two.env")).unwrap();
    // A fourth token exists with no placement; the third was retired but left planted.
    ok(&["generate", "--manifest", &scratch.manifest()]);
    scratch.edit_manifest("decoy-003", "state", "retired");
    // The placement file names an id the manifest never had, and a surface not checked yet.
    let mut placements: Value =
        serde_json::from_slice(&std::fs::read(scratch.placements()).unwrap()).unwrap();
    let list = placements["placements"].as_array_mut().unwrap();
    list.push(json!({"id": "ghost-001", "surface": "file", "location": "nowhere"}));
    list.push(json!({"id": "decoy-001", "surface": "secret-store", "location": "k8s:prod:db"}));
    std::fs::write(scratch.placements(), pretty(&placements)).unwrap();

    let (result, out) = verify(&scratch);
    assert_eq!(result, Ok(1), "{out}");
    for expected in [
        "ABSENT    decoy-001  one.env",
        "MISSING   decoy-002  two.env",
        "RETIRED   decoy-003",
        "UNPLACED  decoy-004",
        "UNKNOWN   ghost-001  nowhere",
        "SKIPPED   decoy-001  k8s:prod:db",
        "0 ok, 5 drifted, 1 skipped.",
    ] {
        assert!(out.contains(expected), "missing `{expected}` in:\n{out}");
    }
}

#[test]
fn verify_accepts_a_retired_token_that_was_removed() {
    let scratch = planted();
    scratch.edit_manifest("decoy-002", "state", "retired");
    std::fs::remove_file(scratch.path("two.env")).unwrap();
    let (result, out) = verify(&scratch);
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("retired and removed"), "{out}");
}

#[test]
fn verify_refuses_bad_input() {
    let scratch = planted();
    let (manifest, placements) = (scratch.manifest(), scratch.placements());
    assert!(cli(&["verify", "--manifest", &manifest]).0.is_err());
    assert!(cli(&["verify", "--placements", &placements]).0.is_err());
    assert!(
        cli(&[
            "verify",
            "--manifest",
            &manifest,
            "--placements",
            "/no/such/file"
        ])
        .0
        .is_err()
    );

    for bad in [
        "not json",
        "[]",
        r#"{"version": 2, "placements": []}"#,
        r#"{"version": 1}"#,
        r#"{"version": 1, "placements": [], "extra": 1}"#,
        r#"{"version": 1, "placements": [{"id": "a", "surface": "file"}]}"#,
        r#"{"version": 1, "placements": [{"id": "a", "surface": "file", "location": ""}]}"#,
        r#"{"version": 1, "placements": [{"id": "a", "surface": "file", "location": "x", "token": "y"}]}"#,
    ] {
        std::fs::write(&placements, bad).unwrap();
        let (result, _) = cli(&[
            "verify",
            "--manifest",
            &manifest,
            "--placements",
            &placements,
        ]);
        assert!(result.is_err(), "{bad}");
    }
}

// Everything else.

#[test]
fn an_unknown_command_gets_the_usage() {
    for line in [vec![], vec!["sprout"], vec!["--help"]] {
        assert!(cli(&line).0.unwrap_err().starts_with("usage:"), "{line:?}");
    }
}

#[test]
fn days_convert_to_calendar_dates() {
    assert_eq!(civil_date(0), "1970-01-01");
    assert_eq!(civil_date(58), "1970-02-28");
    assert_eq!(civil_date(59), "1970-03-01");
    assert_eq!(civil_date(10_957), "2000-01-01");
    assert_eq!(civil_date(11_016), "2000-02-29");
    assert_eq!(civil_date(11_017), "2000-03-01");
    assert_eq!(civil_date(19_782), "2024-02-29");
    assert_eq!(civil_date(19_723 + 365), "2024-12-31");
    assert!(Date::parse(&today()).is_some());
}

// hash, keygen, sign

use honeyhook_core::Matcher;
use honeyhook_core::signature::PublicKey;

#[test]
fn hash_writes_a_manifest_with_no_token_text_that_still_matches() {
    let scratch = Scratch::new();
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--count",
        "3",
    ]);
    let tokens: Vec<String> = scratch
        .registry()
        .entries()
        .iter()
        .map(|e| e.token().unwrap().as_str().to_string())
        .collect();

    let hashed_path = scratch.path("hashed.json");
    let out = ok(&[
        "hash",
        "--manifest",
        &scratch.manifest(),
        "--out",
        &hashed_path,
    ]);
    assert!(out.starts_with("3 tokens hashed into"), "{out}");

    let hashed_text = std::fs::read_to_string(&hashed_path).unwrap();
    let hashed = Registry::from_manifest(hashed_text.as_bytes()).unwrap();
    assert!(hashed.is_hashed());
    let matcher = Matcher::for_registry(&hashed).unwrap();
    for (index, token) in tokens.iter().enumerate() {
        assert!(!hashed_text.contains(token));
        assert!(!out.contains(token));
        let verdict = matcher.scan(format!("KEY={token}").as_bytes());
        assert_eq!(
            verdict.hit().unwrap().token_id(),
            format!("decoy-{:03}", index + 1)
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&hashed_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn hashing_twice_gives_different_salts() {
    let scratch = Scratch::new();
    ok(&["generate", "--manifest", &scratch.manifest()]);
    let (one, two) = (scratch.path("one.json"), scratch.path("two.json"));
    ok(&["hash", "--manifest", &scratch.manifest(), "--out", &one]);
    ok(&["hash", "--manifest", &scratch.manifest(), "--out", &two]);
    assert_ne!(std::fs::read(&one).unwrap(), std::fs::read(&two).unwrap());
}

#[test]
fn hash_refuses_bad_input() {
    let scratch = Scratch::new();
    ok(&["generate", "--manifest", &scratch.manifest()]);
    let manifest = scratch.manifest();
    assert!(cli(&["hash", "--manifest", &manifest]).0.is_err());
    assert!(cli(&["hash", "--out", &scratch.path("h.json")]).0.is_err());
    let (result, _) = cli(&["hash", "--manifest", &manifest, "--out", &manifest]);
    assert!(
        result
            .unwrap_err()
            .contains("must not be the manifest itself")
    );

    // A token too short for hashed mode is refused by position, not by text.
    let short = scratch.path("short.json");
    std::fs::write(
        &short,
        r#"{"version":1,"tokens":[{"id":"s","token":"only-19-characters!"}]}"#,
    )
    .unwrap();
    let (result, _) = cli(&[
        "hash",
        "--manifest",
        &short,
        "--out",
        &scratch.path("h.json"),
    ]);
    let error = result.unwrap_err();
    assert!(
        error.contains("tokens[0]") && error.contains("at least 20"),
        "{error}"
    );
    assert!(!error.contains("only-19"));
}

#[test]
fn generate_and_verify_refuse_a_hashed_manifest() {
    let scratch = Scratch::new();
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--placements",
        &scratch.placements(),
        "--place",
        "a.env",
    ]);
    let hashed = scratch.path("hashed.json");
    ok(&["hash", "--manifest", &scratch.manifest(), "--out", &hashed]);
    let before = std::fs::read(&hashed).unwrap();

    let (result, _) = cli(&["generate", "--manifest", &hashed]);
    assert!(result.unwrap_err().contains("is a hashed manifest"));
    let (result, _) = cli(&[
        "verify",
        "--manifest",
        &hashed,
        "--placements",
        &scratch.placements(),
    ]);
    assert!(result.unwrap_err().contains("needs the plaintext manifest"));
    assert_eq!(std::fs::read(&hashed).unwrap(), before);
}

#[test]
fn keygen_and_sign_make_a_manifest_a_server_can_check() {
    let scratch = Scratch::new();
    ok(&["generate", "--manifest", &scratch.manifest()]);
    let (secret, public) = (scratch.path("signing.key"), scratch.path("signing.pub"));
    let out = ok(&["keygen", "--secret-key", &secret, "--public-key", &public]);
    let secret_text = std::fs::read_to_string(&secret).unwrap();
    assert!(secret_text.starts_with("hhsk_"));
    assert!(
        !out.contains(secret_text.trim()),
        "keygen never prints the secret key"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secret).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    ok(&[
        "sign",
        "--manifest",
        &scratch.manifest(),
        "--secret-key",
        &secret,
    ]);
    let key = PublicKey::parse(&std::fs::read_to_string(&public).unwrap()).unwrap();
    let manifest = std::fs::read(scratch.manifest()).unwrap();
    let signature = std::fs::read(scratch.manifest() + ".sig").unwrap();
    assert!(Registry::from_signed_manifest(&manifest, &signature, &key).is_ok());

    // Adding a token changes the manifest, so the old signature no longer fits.
    ok(&["generate", "--manifest", &scratch.manifest()]);
    let manifest = std::fs::read(scratch.manifest()).unwrap();
    assert!(Registry::from_signed_manifest(&manifest, &signature, &key).is_err());
    ok(&[
        "sign",
        "--manifest",
        &scratch.manifest(),
        "--secret-key",
        &secret,
    ]);
    let signature = std::fs::read(scratch.manifest() + ".sig").unwrap();
    assert!(Registry::from_signed_manifest(&manifest, &signature, &key).is_ok());
}

#[test]
fn a_hashed_manifest_can_be_signed() {
    let scratch = Scratch::new();
    ok(&["generate", "--manifest", &scratch.manifest()]);
    let hashed = scratch.path("hashed.json");
    ok(&["hash", "--manifest", &scratch.manifest(), "--out", &hashed]);
    let (secret, public) = (scratch.path("k.key"), scratch.path("k.pub"));
    ok(&["keygen", "--secret-key", &secret, "--public-key", &public]);
    ok(&["sign", "--manifest", &hashed, "--secret-key", &secret]);
    let key = PublicKey::parse(&std::fs::read_to_string(&public).unwrap()).unwrap();
    let signature = std::fs::read(hashed.clone() + ".sig").unwrap();
    let registry =
        Registry::from_signed_manifest(&std::fs::read(&hashed).unwrap(), &signature, &key).unwrap();
    assert!(registry.is_hashed());
}

#[test]
fn keygen_does_not_overwrite_and_sign_refuses_bad_input() {
    let scratch = Scratch::new();
    let (secret, public) = (scratch.path("k.key"), scratch.path("k.pub"));
    ok(&["keygen", "--secret-key", &secret, "--public-key", &public]);
    let before = std::fs::read(&secret).unwrap();
    let (result, _) = cli(&[
        "keygen",
        "--secret-key",
        &secret,
        "--public-key",
        &scratch.path("other.pub"),
    ]);
    assert!(result.unwrap_err().contains("does not overwrite"));
    assert_eq!(std::fs::read(&secret).unwrap(), before);

    ok(&["generate", "--manifest", &scratch.manifest()]);
    // The public key is not a signing key.
    let (result, _) = cli(&[
        "sign",
        "--manifest",
        &scratch.manifest(),
        "--secret-key",
        &public,
    ]);
    assert!(result.unwrap_err().contains("not a secret key"));
    // A file that is not a manifest is not signed.
    let junk = scratch.path("junk.json");
    std::fs::write(&junk, "not a manifest").unwrap();
    assert!(
        cli(&["sign", "--manifest", &junk, "--secret-key", &secret])
            .0
            .is_err()
    );
    assert!(!Path::new(&(junk + ".sig")).exists());
}

mod lifecycle;
