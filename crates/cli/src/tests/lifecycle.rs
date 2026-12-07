// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Tests of plant, rotate, retire, revoke, status and allowlist.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use honeyhook_core::Verdict;

use super::*;
use crate::lifecycle::{Args, add_days, day_number, log_path};

/// A manifest and a placement file with one token per place.
fn generated(places: &[&str], extra: &[&str]) -> Scratch {
    let scratch = Scratch::new();
    let (manifest, placements) = (scratch.manifest(), scratch.placements());
    let mut line = vec![
        "generate",
        "--manifest",
        &manifest,
        "--placements",
        &placements,
    ];
    for place in places {
        line.extend(["--place", place]);
    }
    line.extend(extra);
    ok(&line);
    scratch
}

fn json_file(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Sets fields of one entry of the placement file.
fn edit_placement(scratch: &Scratch, index: usize, fields: Value) {
    let mut file = json_file(&scratch.placements());
    for (name, value) in fields.as_object().unwrap() {
        file["placements"][index][name] = value.clone();
    }
    std::fs::write(scratch.placements(), pretty(&file)).unwrap();
}

fn placement_ids(scratch: &Scratch) -> Vec<String> {
    json_file(&scratch.placements())["placements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap().to_string())
        .collect()
}

fn token(scratch: &Scratch, id: &str) -> String {
    let registry = scratch.registry();
    registry
        .get(id)
        .unwrap()
        .token()
        .unwrap()
        .as_str()
        .to_string()
}

fn state(scratch: &Scratch, id: &str) -> Option<State> {
    scratch.registry().get(id).map(|entry| entry.state())
}

fn read(scratch: &Scratch, name: &str) -> String {
    std::fs::read_to_string(scratch.path(name)).unwrap()
}

/// The lines of the audit log.
fn log(scratch: &Scratch) -> Vec<Value> {
    let path = log_path(Path::new(&scratch.placements()));
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[cfg(unix)]
fn mode(path: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Runs a lifecycle command on the scratch manifest and placement file, and
/// checks that no token, old or new, is in what it printed, in its error, or
/// in the audit log.
fn life(scratch: &Scratch, command: &str, rest: &[&str]) -> (Result<u8, String>, String) {
    let mut secrets = tokens(scratch);
    let (manifest, placements) = (scratch.manifest(), scratch.placements());
    let mut line = vec![
        command,
        "--manifest",
        &manifest,
        "--placements",
        &placements,
    ];
    line.extend(rest);
    let (result, out) = cli(&line);
    secrets.extend(tokens(scratch));
    let log = std::fs::read_to_string(log_path(Path::new(&placements))).unwrap_or_default();
    let error = result.clone().err().unwrap_or_default();
    for secret in &secrets {
        let encoded = BASE64.encode(secret);
        for (what, text) in [("output", &out), ("error", &error), ("log", &log)] {
            assert!(!text.contains(secret), "a token is in the {what}");
            assert!(
                !text.contains(&encoded),
                "an encoded token is in the {what}"
            );
        }
    }
    (result, out)
}

// plant: files

#[test]
fn plant_writes_a_private_dotenv_file_once_and_logs_it() {
    let scratch = generated(&["app/.env"], &[]);
    let decoy = token(&scratch, "decoy-001");
    let (result, out) = life(&scratch, "plant", &[]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("planted   decoy-001  app/.env"), "{out}");
    assert!(
        out.contains("1 planted, 0 already in place, 0 failed."),
        "{out}"
    );
    assert_eq!(read(&scratch, "app/.env"), format!("DECOY_001={decoy}\n"));
    #[cfg(unix)]
    {
        assert_eq!(mode(&scratch.path("app/.env")), 0o600);
        assert_eq!(mode(&(scratch.placements() + ".log")), 0o600);
    }
    assert_eq!(verify(&scratch).0, Ok(0));

    let lines = log(&scratch);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["action"], "plant");
    assert_eq!(lines[0]["id"], "decoy-001");
    assert_eq!(lines[0]["surface"], "file");
    assert_eq!(lines[0]["location"], "app/.env");
    assert_eq!(lines[0]["result"], "planted");
    let time = lines[0]["time"].as_str().unwrap();
    assert!(time.len() == 20 && time.ends_with('Z'), "{time}");

    // Planting again changes nothing and logs nothing.
    let (result, out) = life(&scratch, "plant", &[]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("already   decoy-001"), "{out}");
    assert_eq!(read(&scratch, "app/.env"), format!("DECOY_001={decoy}\n"));
    assert_eq!(log(&scratch).len(), 1);
}

#[test]
fn plant_adds_to_an_existing_file_and_leaves_the_rest() {
    let scratch = generated(&["one.env"], &[]);
    std::fs::write(scratch.path("one.env"), "# settings\nNAME=web").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            scratch.path("one.env"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }
    assert_eq!(life(&scratch, "plant", &[]).0, Ok(0));
    let decoy = token(&scratch, "decoy-001");
    assert_eq!(
        read(&scratch, "one.env"),
        format!("# settings\nNAME=web\nDECOY_001={decoy}\n")
    );
    #[cfg(unix)]
    assert_eq!(mode(&scratch.path("one.env")), 0o644, "permissions kept");
    let leftovers: Vec<_> = std::fs::read_dir(&scratch.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains("tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn plant_writes_the_token_as_a_value_a_key_name_or_alone() {
    let scratch = generated(&["a.env", "b.env", "c.txt"], &[]);
    edit_placement(&scratch, 0, json!({"key": "STRIPE_KEY"}));
    edit_placement(&scratch, 1, json!({"format": "key-name", "value": "true"}));
    edit_placement(&scratch, 2, json!({"format": "raw"}));
    let (result, out) = life(&scratch, "plant", &[]);
    assert_eq!(result, Ok(0), "{out}");
    let token = |id| token(&scratch, id);
    assert_eq!(
        read(&scratch, "a.env"),
        format!("STRIPE_KEY={}\n", token("decoy-001"))
    );
    assert_eq!(
        read(&scratch, "b.env"),
        format!("{}=true\n", token("decoy-002"))
    );
    assert_eq!(read(&scratch, "c.txt"), format!("{}\n", token("decoy-003")));
    assert_eq!(verify(&scratch).0, Ok(0));
}

#[test]
fn plant_refuses_what_it_cannot_write_safely() {
    let scratch = generated(&["a.env", "b.env", "c.env", "d.env"], &[]);
    // A setting that is in use must not be shadowed by a decoy.
    edit_placement(&scratch, 0, json!({"key": "STRIPE_KEY"}));
    std::fs::write(scratch.path("a.env"), "export STRIPE_KEY=real\n").unwrap();
    edit_placement(&scratch, 1, json!({"format": "weird"}));
    edit_placement(&scratch, 2, json!({"key": "1 bad"}));
    edit_placement(&scratch, 3, json!({"surface": "carrier-pigeon"}));
    let (result, out) = life(&scratch, "plant", &[]);
    assert_eq!(result, Ok(1), "{out}");
    for expected in [
        "FAILED    decoy-001  a.env  (the file already sets STRIPE_KEY",
        "FAILED    decoy-002  b.env  (`format` must be",
        "FAILED    decoy-003  c.env  (`key` must be",
        "FAILED    decoy-004  d.env  (no planter for this surface",
        "0 planted, 0 already in place, 4 failed.",
    ] {
        assert!(out.contains(expected), "missing `{expected}` in:\n{out}");
    }
    assert_eq!(read(&scratch, "a.env"), "export STRIPE_KEY=real\n");
    assert!(!Path::new(&scratch.path("b.env")).exists());
    assert!(log(&scratch).iter().all(|line| line["result"] == "failed"));
}

#[test]
fn plant_takes_ids_and_refuses_bad_input() {
    let scratch = generated(&["one.env", "two.env", "three.env"], &[]);
    scratch.edit_manifest("decoy-003", "state", "retired");
    let (result, out) = life(&scratch, "plant", &["decoy-002", "decoy-003"]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(!Path::new(&scratch.path("one.env")).exists());
    assert!(Path::new(&scratch.path("two.env")).exists());
    assert!(out.contains("skipped   decoy-003"), "{out}");
    assert!(!Path::new(&scratch.path("three.env")).exists());

    assert!(life(&scratch, "plant", &["nope"]).0.is_err());
    assert!(life(&scratch, "plant", &["--revoke"]).0.is_err());
    assert!(
        cli(&["plant", "--manifest", &scratch.manifest()])
            .0
            .is_err()
    );
    let hashed = scratch.path("hashed.json");
    ok(&["hash", "--manifest", &scratch.manifest(), "--out", &hashed]);
    let (result, _) = cli(&[
        "plant",
        "--manifest",
        &hashed,
        "--placements",
        &scratch.placements(),
    ]);
    assert!(result.unwrap_err().contains("hashed manifest"));

    // A placement whose token is not in the manifest is a failure, not a panic.
    edit_placement(&scratch, 0, json!({"id": "ghost-001"}));
    let (result, out) = life(&scratch, "plant", &[]);
    assert_eq!(result, Ok(1), "{out}");
    assert!(out.contains("FAILED    ghost-001"), "{out}");
}

#[cfg(unix)]
#[test]
fn plant_with_a_root_never_writes_outside_it() {
    use std::os::unix::fs::symlink;
    let scratch = Scratch::new();
    std::fs::create_dir_all(scratch.path("repo")).unwrap();
    std::fs::create_dir_all(scratch.path("outside")).unwrap();
    std::fs::write(scratch.path("outside/target.env"), "REAL=1\n").unwrap();
    symlink(scratch.path("outside"), scratch.path("repo/link")).unwrap();
    symlink(
        scratch.path("outside/target.env"),
        scratch.path("repo/file.env"),
    )
    .unwrap();
    symlink(
        scratch.path("outside/nothing"),
        scratch.path("repo/dangling.env"),
    )
    .unwrap();
    let absolute = scratch.path("outside/absolute.env");
    let places = [
        "repo/link/a.env",
        "repo/file.env",
        "repo/../outside/b.env",
        "repo/dangling.env",
        absolute.as_str(),
        "repo/deep/er/.env",
    ];
    let (manifest, placements) = (scratch.manifest(), scratch.placements());
    let mut line = vec![
        "generate",
        "--manifest",
        &manifest,
        "--placements",
        &placements,
    ];
    for place in &places {
        line.extend(["--place", place]);
    }
    ok(&line);

    let (result, out) = life(&scratch, "plant", &["--root", &scratch.path("repo")]);
    assert_eq!(result, Ok(1), "{out}");
    assert!(
        out.contains("1 planted, 0 already in place, 5 failed."),
        "{out}"
    );
    assert!(out.contains("outside --root"), "{out}");
    let outside: Vec<_> = std::fs::read_dir(scratch.path("outside"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(outside, ["target.env"], "nothing was made outside the root");
    assert_eq!(read(&scratch, "outside/target.env"), "REAL=1\n");
    assert!(read(&scratch, "repo/deep/er/.env").contains(&token(&scratch, "decoy-006")));

    // Without a root a symlink to a file is followed, and stays a symlink.
    let (_, out) = life(&scratch, "plant", &["decoy-002"]);
    assert!(out.contains("planted   decoy-002"), "{out}");
    assert!(read(&scratch, "outside/target.env").contains(&token(&scratch, "decoy-002")));
    assert!(
        std::fs::symlink_metadata(scratch.path("repo/file.env"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        life(&scratch, "plant", &["--root", "/no/such/dir"])
            .0
            .is_err()
    );
}

// plant: kubernetes

/// A stand-in for kubectl. `get` prints the stored Secret, `create` stores
/// what it is given, `patch` keeps the patch for the test to look at and
/// apply. Every command line is recorded.
#[cfg(unix)]
fn fake_kubectl(scratch: &Scratch, body: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let state = scratch.path("kube");
    std::fs::create_dir_all(&state).unwrap();
    let path = scratch.path("fake-kubectl");
    std::fs::write(
        &path,
        format!("#!/bin/sh\nstate='{state}'\necho \"$@\" >> \"$state/argv.log\"\n{body}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
const KUBECTL: &str = r#"case "$1" in
  get) if [ -f "$state/secret.json" ]; then cat "$state/secret.json"; fi ;;
  create) cat > "$state/secret.json" ;;
  patch) cat > "$state/patch.json" ;;
esac"#;

/// Does to the stored Secret what the API server does with a merge patch.
#[cfg(unix)]
fn apply_patch(scratch: &Scratch) -> Value {
    let patch = json_file(&scratch.path("kube/patch.json"));
    let mut secret = json_file(&scratch.path("kube/secret.json"));
    for (key, value) in patch["data"].as_object().unwrap() {
        if value.is_null() {
            secret["data"].as_object_mut().unwrap().remove(key);
        } else {
            secret["data"][key] = value.clone();
        }
    }
    if let Some(labels) = patch.pointer("/metadata/labels").and_then(Value::as_object) {
        for (key, value) in labels {
            secret["metadata"]["labels"][key] = value.clone();
        }
    }
    std::fs::write(scratch.path("kube/secret.json"), secret.to_string()).unwrap();
    std::fs::remove_file(scratch.path("kube/patch.json")).unwrap();
    patch
}

#[cfg(unix)]
fn verify_kube(scratch: &Scratch, kubectl: &str) -> (Result<u8, String>, String) {
    life(scratch, "verify", &["--kubectl", kubectl])
}

#[cfg(unix)]
#[test]
fn kubernetes_plant_rotate_and_retire_go_through_kubectl_input() {
    let scratch = generated(&["prod/decoys"], &[]);
    edit_placement(
        &scratch,
        0,
        json!({"surface": "kubernetes", "key": "api-key"}),
    );
    let kubectl = fake_kubectl(&scratch, KUBECTL);
    let first = token(&scratch, "decoy-001");

    let (result, out) = verify_kube(&scratch, &kubectl);
    assert_eq!(result, Ok(1), "{out}");
    assert!(out.contains("MISSING   decoy-001  prod/decoys"), "{out}");

    let (result, out) = life(&scratch, "plant", &["--kubectl", &kubectl]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("planted   decoy-001  prod/decoys"), "{out}");
    let secret = json_file(&scratch.path("kube/secret.json"));
    assert_eq!(secret["kind"], "Secret");
    assert_eq!(secret["metadata"]["name"], "decoys");
    assert_eq!(secret["metadata"]["labels"]["honeyhook/decoy"], "true");
    assert_eq!(secret["data"]["api-key"], BASE64.encode(&first));
    assert_eq!(verify_kube(&scratch, &kubectl).0, Ok(0));

    let (result, out) = life(&scratch, "plant", &["--kubectl", &kubectl]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("already   decoy-001"), "{out}");

    let (result, out) = life(&scratch, "rotate", &["--kubectl", &kubectl, "decoy-001"]);
    assert_eq!(result, Ok(0), "{out}");
    let second = token(&scratch, "decoy-001-r2");
    let patch = apply_patch(&scratch);
    assert_eq!(patch, json!({"data": {"api-key": BASE64.encode(&second)}}));
    assert_eq!(verify_kube(&scratch, &kubectl).0, Ok(0));

    let (result, out) = life(&scratch, "retire", &["--kubectl", &kubectl, "decoy-001-r2"]);
    assert_eq!(result, Ok(0), "{out}");
    assert_eq!(apply_patch(&scratch), json!({"data": {"api-key": null}}));
    assert!(placement_ids(&scratch).is_empty());

    // The token went in on standard input: no command line ever held it.
    let argv = read(&scratch, "kube/argv.log");
    assert!(
        argv.contains("create --filename - --namespace prod"),
        "{argv}"
    );
    assert!(
        argv.contains("patch secret decoys --type merge --patch-file /dev/stdin --namespace prod"),
        "{argv}"
    );
    for secret in [&first, &second] {
        assert!(!argv.contains(secret.as_str()));
        assert!(!argv.contains(&BASE64.encode(secret)));
    }
}

#[cfg(unix)]
#[test]
fn kubernetes_plant_adds_to_a_secret_without_touching_its_keys() {
    let scratch = generated(&["prod/app-secrets", "prod/app-secrets"], &[]);
    edit_placement(
        &scratch,
        0,
        json!({"surface": "kubernetes", "key": "password"}),
    );
    edit_placement(
        &scratch,
        1,
        json!({"surface": "kubernetes", "format": "key-name", "value": "x"}),
    );
    let kubectl = fake_kubectl(&scratch, KUBECTL);
    let existing = json!({"metadata": {"name": "app-secrets"}, "data": {"password": "cmVhbA=="}});
    std::fs::write(scratch.path("kube/secret.json"), existing.to_string()).unwrap();

    let (result, out) = life(&scratch, "plant", &["--kubectl", &kubectl]);
    assert_eq!(result, Ok(1), "{out}");
    assert!(
        out.contains(
            "FAILED    decoy-001  prod/app-secrets  (the Secret already has a key password"
        ),
        "{out}"
    );
    assert!(out.contains("planted   decoy-002"), "{out}");
    // The token is the key name, and the Secret is marked as holding a decoy.
    let patch = apply_patch(&scratch);
    assert_eq!(
        patch,
        json!({
            "metadata": {"labels": {"honeyhook/decoy": "partial"}},
            "data": {token(&scratch, "decoy-002"): BASE64.encode("x")},
        })
    );
    let secret = json_file(&scratch.path("kube/secret.json"));
    assert_eq!(secret["data"]["password"], "cmVhbA==");
    let (result, out) = verify_kube(&scratch, &kubectl);
    assert!(out.contains("ok        decoy-002"), "{out}");
    assert!(out.contains("ABSENT    decoy-001"), "{out}");
    assert_eq!(result, Ok(1));
}

#[cfg(unix)]
#[test]
fn kubernetes_failures_never_show_the_token() {
    let scratch = generated(
        &["prod/decoys", "Prod/decoys", "--all/x", "nonamespace"],
        &[],
    );
    for index in 0..4 {
        edit_placement(&scratch, index, json!({"surface": "kubernetes"}));
    }
    // A kubectl that repeats what it was given in its error message.
    let kubectl = fake_kubectl(
        &scratch,
        r#"case "$1" in get) exit 0 ;; esac
echo "error: could not apply $(cat)" >&2
exit 1"#,
    );
    let (result, out) = life(&scratch, "plant", &["--kubectl", &kubectl]);
    assert_eq!(result, Ok(1), "{out}");
    assert!(
        out.contains(
            "FAILED    decoy-001  prod/decoys  (kubectl create failed: its message is withheld"
        ),
        "{out}"
    );
    assert!(
        out.contains("0 planted, 0 already in place, 4 failed."),
        "{out}"
    );
    assert_eq!(
        out.matches("a kubernetes location is <namespace>/<secret name>")
            .count(),
        3,
        "{out}"
    );

    // An error that holds no token text is passed on.
    let kubectl = fake_kubectl(&scratch, "echo 'error: forbidden' >&2; exit 1");
    let (_, out) = life(&scratch, "plant", &["--kubectl", &kubectl, "decoy-001"]);
    assert!(
        out.contains("(kubectl get failed: error: forbidden)"),
        "{out}"
    );
    let (result, out) = verify_kube(&scratch, &kubectl);
    assert_eq!(result, Ok(1));
    assert!(out.contains("UNREADABLE decoy-001"), "{out}");

    let (_, out) = life(
        &scratch,
        "plant",
        &["--kubectl", "/no/such/kubectl", "decoy-001"],
    );
    assert!(out.contains("could not run /no/such/kubectl"), "{out}");
}

// plant: command

#[cfg(unix)]
fn command_scripts(scratch: &Scratch) {
    for (name, body) in [
        (
            "write.sh",
            "cat > \"$HONEYHOOK_LOCATION\"\n\
             echo \"$HONEYHOOK_ID $HONEYHOOK_ACTION $HONEYHOOK_SURFACE $*\" >> calls.log\n\
             env >> env.log\n",
        ),
        (
            "check.sh",
            "t=$(cat)\ngrep -qF \"$t\" \"$HONEYHOOK_LOCATION\" 2>/dev/null\n",
        ),
        (
            "remove.sh",
            "cat > /dev/null\nrm -f \"$HONEYHOOK_LOCATION\"\n",
        ),
        (
            "loud.sh",
            "t=$(cat)\necho \"$t\"\necho \"$t\" >&2\nexit 3\n",
        ),
    ] {
        std::fs::write(scratch.path(name), body).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn command_placements_get_the_token_on_input_only() {
    let scratch = generated(&["wiki-page.txt"], &[]);
    command_scripts(&scratch);
    edit_placement(
        &scratch,
        0,
        json!({
            "surface": "command",
            "command": ["/bin/sh", "write.sh", "arg one"],
            "check": ["/bin/sh", "check.sh"],
            "remove": ["/bin/sh", "remove.sh"],
        }),
    );
    let first = token(&scratch, "decoy-001");
    let (result, out) = verify(&scratch);
    assert_eq!(result, Ok(1), "{out}");
    assert!(out.contains("ABSENT    decoy-001"), "{out}");

    let (result, out) = life(&scratch, "plant", &[]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("planted   decoy-001  wiki-page.txt"), "{out}");
    assert_eq!(
        read(&scratch, "wiki-page.txt"),
        first,
        "the token and nothing else"
    );
    assert_eq!(
        read(&scratch, "calls.log"),
        "decoy-001 plant command arg one\n"
    );
    assert_eq!(verify(&scratch).0, Ok(0));

    // Already there, by the check command: the write is not run again.
    let (_, out) = life(&scratch, "plant", &[]);
    assert!(out.contains("already   decoy-001"), "{out}");
    assert_eq!(read(&scratch, "calls.log").lines().count(), 1);

    let (result, out) = life(&scratch, "rotate", &["decoy-001"]);
    assert_eq!(result, Ok(0), "{out}");
    let second = token(&scratch, "decoy-001-r2");
    assert_eq!(read(&scratch, "wiki-page.txt"), second);
    assert!(read(&scratch, "calls.log").ends_with("decoy-001 rotate command arg one\n"));

    let (result, out) = life(&scratch, "retire", &["decoy-001-r2"]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(!Path::new(&scratch.path("wiki-page.txt")).exists());
    assert!(placement_ids(&scratch).is_empty());

    let environment = read(&scratch, "env.log");
    assert!(environment.contains("HONEYHOOK_LOCATION=wiki-page.txt"));
    for secret in [&first, &second] {
        assert!(
            !environment.contains(secret.as_str()),
            "a token is in the environment"
        );
    }
}

#[cfg(unix)]
#[test]
fn command_placements_without_check_or_remove_are_reported_as_such() {
    let scratch = generated(&["row-17", "row-18", "row-19"], &[]);
    command_scripts(&scratch);
    edit_placement(
        &scratch,
        0,
        json!({"surface": "command", "command": ["/bin/sh", "write.sh"]}),
    );
    // A command that prints its input and fails: nothing it says is shown.
    edit_placement(
        &scratch,
        1,
        json!({"surface": "command", "command": ["/bin/sh", "loud.sh"]}),
    );
    edit_placement(&scratch, 2, json!({"surface": "command"}));
    let (result, out) = life(&scratch, "plant", &[]);
    assert_eq!(result, Ok(1), "{out}");
    for expected in [
        "planted   decoy-001  row-17",
        "FAILED    decoy-002  row-18  (the placement's command did not exit with 0)",
        "FAILED    decoy-003  row-19  (a command placement needs \"command\"",
    ] {
        assert!(out.contains(expected), "missing `{expected}` in:\n{out}");
    }

    let (result, out) = verify(&scratch);
    assert!(
        out.contains(
            "SKIPPED   decoy-001  row-17  (not verified: the placement has no `check` command)"
        ),
        "{out}"
    );
    assert!(out.contains("3 skipped."), "{out}");
    assert_eq!(result, Ok(0), "not verified is not drift");

    // Retired in the manifest, but the placement stays until the token is taken out.
    let (result, out) = life(&scratch, "retire", &["decoy-001"]);
    assert_eq!(result, Ok(1), "{out}");
    assert!(
        out.contains("NOT REMOVED: the placement has no `remove` command"),
        "{out}"
    );
    assert_eq!(state(&scratch, "decoy-001"), Some(State::Retired));
    assert!(placement_ids(&scratch).contains(&"decoy-001".to_string()));

    for bad in [
        json!("sh write.sh"),
        json!([]),
        json!([""]),
        json!(["sh", 1]),
    ] {
        edit_placement(&scratch, 0, json!({"command": bad}));
        assert!(life(&scratch, "plant", &[]).0.is_err());
    }
}

// rotate

#[test]
fn rotate_plants_a_new_token_and_retires_the_old_one() {
    let scratch = generated(
        &["one.env"],
        &["--token-prefix", "sk_live_", "--expires", "2099-01-01"],
    );
    let old = token(&scratch, "decoy-001");
    // Planted by hand, in the middle of a file.
    std::fs::write(
        scratch.path("one.env"),
        format!("# keep\nSTRIPE=\"{old}\"\nOTHER=1\n"),
    )
    .unwrap();

    let (result, out) = life(&scratch, "rotate", &["--reason", "leak", "decoy-001"]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(
        out.contains("rotated   decoy-001 -> decoy-001-r2  one.env"),
        "{out}"
    );
    assert!(out.contains("retired and still match"), "{out}");

    let new = token(&scratch, "decoy-001-r2");
    assert_ne!(new, old);
    assert!(
        new.starts_with("sk_live_") && new.len() == old.len(),
        "same shape"
    );
    assert_eq!(state(&scratch, "decoy-001"), Some(State::Retired));
    assert_eq!(state(&scratch, "decoy-001-r2"), Some(State::Active));
    let registry = scratch.registry();
    let (before, after) = (
        registry.get("decoy-001").unwrap(),
        registry.get("decoy-001-r2").unwrap(),
    );
    assert_eq!(after.tenant(), before.tenant());
    assert_eq!(
        day_number(after.expires().unwrap()) - day_number(after.created().unwrap()),
        day_number(before.expires().unwrap()) - day_number(before.created().unwrap()),
        "the same lifetime again"
    );
    assert_eq!(
        read(&scratch, "one.env"),
        format!("# keep\nSTRIPE=\"{new}\"\nOTHER=1\n")
    );
    assert_eq!(placement_ids(&scratch), ["decoy-001-r2"]);
    assert_eq!(verify(&scratch).0, Ok(0));

    let line = log(&scratch).pop().unwrap();
    assert_eq!(line["action"], "rotate");
    assert_eq!(line["id"], "decoy-001");
    assert_eq!(line["new_id"], "decoy-001-r2");
    assert_eq!(line["reason"], "leak");
    assert_eq!(line["old_token"], "retired");
    assert_eq!(line["result"], "rotated");
    assert_eq!(line["location"], "one.env");
    #[cfg(unix)]
    {
        assert_eq!(mode(&scratch.manifest()), 0o600);
        assert_eq!(mode(&scratch.placements()), 0o600);
    }
    assert!(!Path::new(&(scratch.manifest() + ".tmp")).exists());

    // With --revoke the replaced token leaves the manifest.
    let (result, out) = life(
        &scratch,
        "rotate",
        &[
            "--revoke",
            "--reason=schedule",
            "--expires",
            "2098-06-01",
            "decoy-001-r2",
        ],
    );
    assert_eq!(result, Ok(0), "{out}");
    assert_eq!(state(&scratch, "decoy-001-r2"), None);
    assert_eq!(state(&scratch, "decoy-001-r3"), Some(State::Active));
    assert_eq!(state(&scratch, "decoy-001"), Some(State::Retired));
    let registry = scratch.registry();
    assert_eq!(
        registry
            .get("decoy-001-r3")
            .unwrap()
            .expires()
            .unwrap()
            .to_string(),
        "2098-06-01"
    );
    assert!(read(&scratch, "one.env").contains(&token(&scratch, "decoy-001-r3")));
    assert!(!read(&scratch, "one.env").contains(&new));
    assert_eq!(log(&scratch).pop().unwrap()["old_token"], "revoked");
    assert_eq!(verify(&scratch).0, Ok(0));
}

#[test]
fn rotate_refuses_bad_requests_and_changes_nothing() {
    let scratch = generated(&["one.env"], &[]);
    ok(&["generate", "--manifest", &scratch.manifest()]);
    assert_eq!(life(&scratch, "plant", &[]).0, Ok(0));
    scratch.edit_manifest("decoy-002", "state", "retired");
    let before = (
        read(&scratch, "manifest.json"),
        read(&scratch, "placements.json"),
    );
    for bad in [
        &[][..],
        &["nope"],
        &["decoy-001", "decoy-001"],
        &["--reason", "boredom", "decoy-001"],
        &["--expires", "2001-01-01", "decoy-001"],
        &["--expires", "soon", "decoy-001"],
        &["--length", "4", "decoy-001"],
        &["--as-of", "2027-01-01", "decoy-001"],
        // Retired, and no placement.
        &["decoy-002"],
    ] {
        let (result, out) = life(&scratch, "rotate", bad);
        assert!(result.is_err(), "{bad:?}: {out}");
        let after = (
            read(&scratch, "manifest.json"),
            read(&scratch, "placements.json"),
        );
        assert_eq!(after, before, "{bad:?}");
    }
    scratch.edit_manifest("decoy-002", "state", "active");
    let (result, _) = life(&scratch, "rotate", &["decoy-002"]);
    assert!(result.unwrap_err().contains("no placement"));
}

#[test]
fn a_failed_rotation_keeps_the_old_token_active() {
    let scratch = generated(&["one.env"], &[]);
    // The location is a directory, so nothing can be planted there.
    std::fs::create_dir(scratch.path("one.env")).unwrap();
    let (result, out) = life(&scratch, "rotate", &["decoy-001"]);
    assert_eq!(result, Ok(1), "{out}");
    assert!(out.contains("FAILED    decoy-001  one.env"), "{out}");
    assert!(out.contains("decoy-001 stays active"), "{out}");
    assert_eq!(state(&scratch, "decoy-001"), Some(State::Active));
    // The replacement is in the manifest, so it is screened for wherever it got to.
    assert_eq!(state(&scratch, "decoy-001-r2"), Some(State::Active));
    assert_eq!(placement_ids(&scratch), ["decoy-001"]);
    assert_eq!(log(&scratch).pop().unwrap()["result"], "failed");
}

#[test]
fn a_signed_manifest_is_signed_again_or_left_alone() {
    let scratch = generated(&["one.env", "two.env", "three.env"], &[]);
    let (secret, public) = (scratch.path("k.key"), scratch.path("k.pub"));
    ok(&["keygen", "--secret-key", &secret, "--public-key", &public]);
    ok(&[
        "sign",
        "--manifest",
        &scratch.manifest(),
        "--secret-key",
        &secret,
    ]);
    let key = PublicKey::parse(&std::fs::read_to_string(&public).unwrap()).unwrap();
    let signed = |scratch: &Scratch| {
        let manifest = std::fs::read(scratch.manifest()).unwrap();
        let signature = std::fs::read(scratch.manifest() + ".sig").unwrap();
        Registry::from_signed_manifest(&manifest, &signature, &key).is_ok()
    };
    // Planting does not change the manifest.
    assert_eq!(life(&scratch, "plant", &[]).0, Ok(0));
    assert!(signed(&scratch));

    let before = read(&scratch, "manifest.json");
    let planted = read(&scratch, "one.env");
    for command in ["rotate", "retire", "revoke"] {
        let (result, _) = life(&scratch, command, &["decoy-001"]);
        let error = result.unwrap_err();
        assert!(
            error.contains("--key") && error.contains("stale"),
            "{error}"
        );
        assert_eq!(read(&scratch, "manifest.json"), before);
        assert_eq!(read(&scratch, "one.env"), planted);
    }
    let (result, _) = life(&scratch, "rotate", &["--key", &public, "decoy-001"]);
    assert!(result.unwrap_err().contains("not a secret key"));

    for (command, id) in [
        ("rotate", "decoy-001"),
        ("retire", "decoy-002"),
        ("revoke", "decoy-003"),
    ] {
        let (result, out) = life(&scratch, command, &["--key", &secret, id]);
        assert_eq!(result, Ok(0), "{out}");
        assert!(signed(&scratch), "{command} left a stale signature");
    }
    assert_ne!(read(&scratch, "manifest.json"), before);
}

#[test]
fn rotate_retire_and_revoke_need_the_plaintext_manifest() {
    let scratch = generated(&["one.env"], &[]);
    let hashed = scratch.path("hashed.json");
    ok(&["hash", "--manifest", &scratch.manifest(), "--out", &hashed]);
    let before = read(&scratch, "hashed.json");
    for command in ["rotate", "retire", "revoke"] {
        let (result, _) = cli(&[
            command,
            "--manifest",
            &hashed,
            "--placements",
            &scratch.placements(),
            "decoy-001",
        ]);
        let error = result.unwrap_err();
        assert!(
            error.contains("hashed manifest") && error.contains("honeyhook hash"),
            "{error}"
        );
    }
    assert_eq!(read(&scratch, "hashed.json"), before);
}

// retire and revoke

#[test]
fn retire_takes_the_token_out_and_keeps_it_in_the_manifest() {
    let scratch = generated(&["one.env", "two.env"], &[]);
    std::fs::write(scratch.path("one.env"), "A=1\n").unwrap();
    assert_eq!(life(&scratch, "plant", &[]).0, Ok(0));
    let mut content = read(&scratch, "one.env");
    content.push_str("B=2\n");
    std::fs::write(scratch.path("one.env"), content).unwrap();

    let (result, out) = life(
        &scratch,
        "retire",
        &["--reason", "schedule", "decoy-001", "decoy-002"],
    );
    assert_eq!(result, Ok(0), "{out}");
    assert!(
        out.contains("retired   decoy-001  one.env  (removed from its location)"),
        "{out}"
    );
    assert!(out.contains("2 retired."), "{out}");
    assert_eq!(read(&scratch, "one.env"), "A=1\nB=2\n");
    assert!(
        !Path::new(&scratch.path("two.env")).exists(),
        "a file that held only the decoy is removed"
    );
    assert_eq!(state(&scratch, "decoy-001"), Some(State::Retired));
    assert_eq!(state(&scratch, "decoy-002"), Some(State::Retired));
    assert!(placement_ids(&scratch).is_empty());
    assert_eq!(verify(&scratch).0, Ok(0));
    let line = log(&scratch).pop().unwrap();
    assert_eq!(line["action"], "retire");
    assert_eq!(line["reason"], "schedule");
    assert_eq!(line["result"], "retired");
}

#[test]
fn retire_leaves_a_token_it_did_not_plant_and_says_so() {
    let scratch = generated(&["one.env"], &[]);
    scratch.plant("decoy-001", "one.env");
    let before = read(&scratch, "one.env");
    let (result, out) = life(&scratch, "retire", &["decoy-001"]);
    assert_eq!(result, Ok(1), "{out}");
    assert!(out.contains("NOT REMOVED"), "{out}");
    assert!(out.contains("1 retired, 1 still at a location."), "{out}");
    assert_eq!(read(&scratch, "one.env"), before);
    assert_eq!(state(&scratch, "decoy-001"), Some(State::Retired));
    assert_eq!(placement_ids(&scratch), ["decoy-001"]);
    let (result, out) = verify(&scratch);
    assert_eq!(result, Ok(1));
    assert!(out.contains("RETIRED   decoy-001"), "{out}");
    assert_eq!(log(&scratch).pop().unwrap()["result"], "left-in-place");
    assert!(life(&scratch, "retire", &[]).0.is_err());
    assert!(life(&scratch, "retire", &["nope"]).0.is_err());
}

#[test]
fn revoke_removes_the_token_from_the_manifest_at_once() {
    let scratch = generated(&["one.env", "two.env"], &[]);
    assert_eq!(life(&scratch, "plant", &[]).0, Ok(0));
    let (result, out) = life(&scratch, "revoke", &["--reason", "leak", "decoy-001"]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("revoked   decoy-001  one.env"), "{out}");
    assert_eq!(state(&scratch, "decoy-001"), None);
    assert!(!Path::new(&scratch.path("one.env")).exists());
    assert_eq!(placement_ids(&scratch), ["decoy-002"]);
    assert_eq!(verify(&scratch).0, Ok(0));
    let line = log(&scratch).pop().unwrap();
    assert_eq!(line["action"], "revoke");
    assert_eq!(line["reason"], "leak");
    assert_eq!(line["id"], "decoy-001");

    // A manifest cannot be emptied, and an unknown id is an error.
    let before = read(&scratch, "manifest.json");
    let (result, _) = life(&scratch, "revoke", &["decoy-002"]);
    assert!(result.unwrap_err().contains("empty"));
    assert!(life(&scratch, "revoke", &["nope"]).0.is_err());
    assert_eq!(read(&scratch, "manifest.json"), before);
    assert!(read(&scratch, "two.env").contains(&token(&scratch, "decoy-002")));
}

#[test]
fn revoke_works_on_tokens_that_were_never_placed() {
    let scratch = Scratch::new();
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--count",
        "2",
    ]);
    let (result, out) = life(&scratch, "revoke", &["decoy-002"]);
    assert_eq!(result, Ok(0), "{out}");
    assert!(
        out.contains("revoked   decoy-002  -  (it had no placement)"),
        "{out}"
    );
    assert_eq!(scratch.registry().len(), 1);
    assert!(!Path::new(&scratch.placements()).exists());
    assert_eq!(log(&scratch).len(), 1);
}

// status

/// Four tokens: no expiry, expiring, expired, and retired long ago.
fn dated() -> Scratch {
    let scratch = Scratch::new();
    ok(&[
        "generate",
        "--manifest",
        &scratch.manifest(),
        "--count",
        "4",
    ]);
    for id in ["decoy-001", "decoy-002", "decoy-003", "decoy-004"] {
        scratch.edit_manifest(id, "created", "2026-01-01");
    }
    scratch.edit_manifest("decoy-002", "expires", "2027-01-20");
    scratch.edit_manifest("decoy-003", "expires", "2026-12-01");
    scratch.edit_manifest("decoy-004", "expires", "2026-06-01");
    scratch.edit_manifest("decoy-004", "state", "retired");
    scratch
}

fn status(scratch: &Scratch, manifest: &str, rest: &[&str]) -> (Result<u8, String>, String) {
    let mut line = vec!["status", "--manifest", manifest];
    line.extend(rest);
    let (result, out) = cli(&line);
    for token in tokens(scratch) {
        assert!(!out.contains(&token), "a token was printed");
    }
    (result, out)
}

#[test]
fn status_lists_tokens_and_warns_ahead_of_expiry() {
    let scratch = dated();
    let (result, out) = status(&scratch, &scratch.manifest(), &["--as-of", "2027-01-01"]);
    assert_eq!(result, Ok(1), "{out}");
    for expected in [
        "active   decoy-001  tenant default  no expiry\n",
        "active   decoy-002  tenant default  expires 2027-01-20  EXPIRING\n",
        "active   decoy-003  tenant default  expires 2026-12-01  EXPIRED",
        "retired  decoy-004  tenant default  expires 2026-06-01\n",
        "3 active, 1 retired; 1 expired, 1 expiring within 30 days (as of 2027-01-01).",
        "honeyhook retire",
    ] {
        assert!(out.contains(expected), "missing `{expected}` in:\n{out}");
    }

    // Nothing within the window: exit 0.
    let (result, out) = status(
        &scratch,
        &scratch.manifest(),
        &["--as-of", "2026-11-01", "--expiring-days", "5"],
    );
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("0 expired, 0 expiring within 5 days"), "{out}");
    // The expiry date itself is the last day of warning, not yet expired.
    let (_, out) = status(&scratch, &scratch.manifest(), &["--as-of", "2026-12-01"]);
    assert!(out.contains("0 expired, 1 expiring"), "{out}");
    // Without --as-of the clock is used.
    assert!(status(&scratch, &scratch.manifest(), &[]).0.is_ok());

    // A hashed manifest keeps the dates, so status reads it too.
    let hashed = scratch.path("hashed.json");
    ok(&["hash", "--manifest", &scratch.manifest(), "--out", &hashed]);
    let (result, out) = status(&scratch, &hashed, &["--as-of", "2027-01-01"]);
    assert_eq!(result, Ok(1), "{out}");
    assert!(out.contains("1 expired, 1 expiring"), "{out}");

    assert!(cli(&["status"]).0.is_err());
    assert!(
        status(&scratch, &scratch.manifest(), &["--as-of", "tomorrow"])
            .0
            .is_err()
    );
    assert!(
        status(&scratch, &scratch.manifest(), &["decoy-001"])
            .0
            .is_err()
    );
    assert!(
        status(&scratch, &scratch.manifest(), &["--expiring-days", "x"])
            .0
            .is_err()
    );
}

#[test]
fn an_expired_token_is_still_matched() {
    let scratch = dated();
    let registry = scratch.registry();
    let matcher = Matcher::for_registry(&registry).unwrap();
    let expired = token(&scratch, "decoy-003");
    match matcher.scan(format!("KEY={expired}").as_bytes()) {
        Verdict::Deny(hit) => assert_eq!(hit.token_id(), "decoy-003"),
        _ => panic!("an expired token must still be caught"),
    }
}

#[test]
fn day_numbers_are_the_inverse_of_calendar_dates() {
    assert_eq!(day_number(Date::parse("1970-01-01").unwrap()), 0);
    assert_eq!(day_number(Date::parse("2000-03-01").unwrap()), 11_017);
    for days in [0, 58, 59, 60, 365, 11_016, 11_017, 20_000, 20_793, 47_540] {
        let date = Date::parse(&civil_date(days)).unwrap();
        assert_eq!(day_number(date), days, "{date}");
    }
    let leap_day = Date::parse("2028-02-29").unwrap();
    assert_eq!(add_days(leap_day, 366).unwrap().to_string(), "2029-03-01");
    assert_eq!(add_days(leap_day, -29).unwrap().to_string(), "2028-01-31");
}

// allowlist

/// Three planted decoys, one of them outside the directory `repo`.
fn scanned() -> Scratch {
    let scratch = generated(
        &["repo/app/.env", "repo/conf/a b[1].env", "elsewhere/.env"],
        &[],
    );
    std::fs::create_dir_all(scratch.path("repo/app")).unwrap();
    std::fs::write(scratch.path("repo/app/.env"), "# one\n# two\n").unwrap();
    assert_eq!(life(&scratch, "plant", &[]).0, Ok(0));
    scratch
}

fn allowlist(scratch: &Scratch, format: &str, rest: &[&str]) -> (Result<u8, String>, String) {
    let (placements, root) = (scratch.placements(), scratch.path("repo"));
    let mut line = vec![
        "allowlist",
        "--format",
        format,
        "--placements",
        &placements,
        "--root",
        &root,
    ];
    line.extend(rest);
    let (result, out) = cli(&line);
    for token in tokens(scratch) {
        assert!(!out.contains(&token), "a token was printed");
        assert!(!result.clone().is_err_and(|e| e.contains(&token)));
    }
    (result, out)
}

#[test]
fn allowlists_name_paths_in_each_scanners_form() {
    let scratch = scanned();
    let (result, out) = allowlist(&scratch, "gitleaks", &[]);
    assert_eq!(result, Ok(0));
    assert!(
        out.contains("[extend]\nuseDefault = true\n\n[allowlist]\n"),
        "{out}"
    );
    assert!(
        out.contains(
            "paths = [\n  \"(^|/)app/\\\\.env$\",\n  \"(^|/)conf/a b\\\\[1\\\\]\\\\.env$\",\n]\n"
        ),
        "{out}"
    );
    assert!(!out.contains("elsewhere"), "{out}");

    let (_, out) = allowlist(&scratch, "trufflehog", &[]);
    assert_eq!(out, "(^|/)app/\\.env$\n(^|/)conf/a b\\[1\\]\\.env$\n");

    let (_, out) = allowlist(&scratch, "github", &[]);
    assert_eq!(
        out,
        "# For .github/secret_scanning.yml.\npaths-ignore:\n  - \"app/.env\"\n  - \"conf/a b[1].env\"\n"
    );

    assert!(allowlist(&scratch, "semgrep", &[]).0.is_err());
    assert!(
        cli(&["allowlist", "--placements", &scratch.placements()])
            .0
            .is_err()
    );
    assert!(cli(&["allowlist", "--format", "gitleaks"]).0.is_err());
}

#[test]
fn the_detect_secrets_baseline_lists_each_decoy_by_unkeyed_hash() {
    use sha1::{Digest, Sha1};
    let scratch = scanned();
    let (result, out) = allowlist(
        &scratch,
        "detect-secrets",
        &["--manifest", &scratch.manifest()],
    );
    assert_eq!(result, Ok(0));
    let baseline: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(baseline["version"], "1.5.0");
    assert!(baseline["plugins_used"].as_array().unwrap().len() > 20);
    let results = baseline["results"].as_object().unwrap();
    assert_eq!(results.len(), 2, "{out}");
    let found = results["app/.env"].as_array().unwrap();
    let hash: String = Sha1::digest(token(&scratch, "decoy-001"))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat();
    let types: Vec<&str> = found.iter().map(|f| f["type"].as_str().unwrap()).collect();
    assert_eq!(
        types,
        [
            "Secret Keyword",
            "Base64 High Entropy String",
            "Hex High Entropy String"
        ]
    );
    for finding in found {
        assert_eq!(finding["filename"], "app/.env");
        assert_eq!(finding["hashed_secret"], hash.as_str());
        assert_eq!(finding["line_number"], 3, "the token is on the third line");
        assert_eq!(finding["is_verified"], false);
    }

    // Added to a baseline of one's own, whose settings and findings are kept.
    let own = scratch.path("own-baseline.json");
    let existing = json!({
        "version": "1.4.0",
        "plugins_used": [{"name": "KeywordDetector"}],
        "results": {"x.py": [{"type": "Secret Keyword", "filename": "x.py",
                              "hashed_secret": "00", "is_verified": false, "line_number": 1}]},
    });
    std::fs::write(&own, existing.to_string()).unwrap();
    let (_, out) = allowlist(
        &scratch,
        "detect-secrets",
        &[
            "--manifest",
            &scratch.manifest(),
            "--baseline",
            &own,
            "--secret-type",
            "Stripe Access Key",
        ],
    );
    let merged: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(merged["version"], "1.4.0");
    assert_eq!(merged["plugins_used"], existing["plugins_used"]);
    assert_eq!(merged["results"]["x.py"], existing["results"]["x.py"]);
    assert_eq!(merged["results"]["app/.env"].as_array().unwrap().len(), 1);
    assert_eq!(
        merged["results"]["app/.env"][0]["type"],
        "Stripe Access Key"
    );

    // It needs the tokens, so the plaintext manifest.
    assert!(allowlist(&scratch, "detect-secrets", &[]).0.is_err());
    let hashed = scratch.path("hashed.json");
    ok(&["hash", "--manifest", &scratch.manifest(), "--out", &hashed]);
    assert!(
        allowlist(&scratch, "detect-secrets", &["--manifest", &hashed])
            .0
            .is_err()
    );
    std::fs::write(&own, "[]").unwrap();
    assert!(
        allowlist(
            &scratch,
            "detect-secrets",
            &["--manifest", &scratch.manifest(), "--baseline", &own]
        )
        .0
        .is_err()
    );
}

#[test]
fn an_allowlist_is_private_and_comes_with_a_warning() {
    let scratch = scanned();
    let file = scratch.path("allow.toml");
    let (result, out) = allowlist(&scratch, "gitleaks", &["--out", &file]);
    assert_eq!(result, Ok(0));
    assert!(
        out.contains("allowlist for 2 decoy files written to"),
        "{out}"
    );
    assert!(!out.contains("paths"), "the list itself goes to the file");
    assert!(read(&scratch, "allow.toml").contains("[allowlist]"));
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);

    let args = |format: &str| {
        let line = [
            "--format".to_string(),
            format.to_string(),
            "--placements".to_string(),
            scratch.placements(),
            "--root".to_string(),
            scratch.path("repo"),
        ];
        Args::parse(
            "allowlist",
            line.into_iter(),
            &["--format", "--placements", "--root"],
            false,
        )
        .unwrap()
    };
    let built = crate::allowlist::build(&args("trufflehog")).unwrap();
    assert!(
        built.warnings[0].contains("do not commit"),
        "{:?}",
        built.warnings
    );
    assert!(
        built
            .warnings
            .iter()
            .any(|w| w.contains("decoy-003") && w.contains("outside")),
        "{:?}",
        built.warnings
    );
    // GitHub's form only works committed, which the warning says.
    let built = crate::allowlist::build(&args("github")).unwrap();
    assert!(
        built
            .warnings
            .iter()
            .any(|w| w.contains("only if it is committed"))
    );
    for warning in &built.warnings {
        for token in tokens(&scratch) {
            assert!(!warning.contains(&token));
        }
    }
}

/// Runs gitleaks over a directory; returns the files it reported, or `None`
/// when gitleaks is not installed or too old to scan a directory.
fn gitleaks_findings(scratch: &Scratch, config: Option<&str>) -> Option<Vec<String>> {
    let report = scratch.path("report.json");
    let _ = std::fs::remove_file(&report);
    let mut command = std::process::Command::new("gitleaks");
    command
        .args(["dir", &scratch.path("repo")])
        .args(["--no-banner", "--redact", "--report-format", "json"])
        .args(["--report-path", &report])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(config) = config {
        command.args(["--config", config]);
    }
    command.status().ok()?;
    let findings: Value = serde_json::from_slice(&std::fs::read(&report).ok()?).ok()?;
    Some(
        findings
            .as_array()?
            .iter()
            .map(|finding| finding["File"].as_str().unwrap_or_default().to_string())
            .collect(),
    )
}

#[test]
fn gitleaks_reports_a_decoy_without_the_allowlist_and_not_with_it() {
    // A decoy shaped like a GitHub token, which the default rules know, next
    // to a file with a "real" secret of the same shape that must still be found.
    let scratch = generated(
        &["repo/app/.env"],
        &["--token-prefix", "ghp_", "--length", "36"],
    );
    assert_eq!(life(&scratch, "plant", &[]).0, Ok(0));
    let mut real = token(&scratch, "decoy-001").into_bytes();
    real.reverse();
    real.truncate(36);
    std::fs::write(
        scratch.path("repo/real.env"),
        format!("GITHUB_TOKEN=ghp_{}\n", String::from_utf8(real).unwrap()),
    )
    .unwrap();

    let Some(before) = gitleaks_findings(&scratch, None) else {
        eprintln!("gitleaks is not installed (or cannot scan a directory): test skipped");
        return;
    };
    assert!(
        before.iter().any(|file| file.ends_with("app/.env")),
        "{before:?}"
    );
    assert!(
        before.iter().any(|file| file.ends_with("real.env")),
        "{before:?}"
    );

    let config = scratch.path("gitleaks.toml");
    let (result, _) = allowlist(&scratch, "gitleaks", &["--out", &config]);
    assert_eq!(result, Ok(0));
    let after = gitleaks_findings(&scratch, Some(&config)).expect("gitleaks ran a moment ago");
    assert!(
        !after.iter().any(|file| file.ends_with("app/.env")),
        "{after:?}"
    );
    assert!(
        after.iter().any(|file| file.ends_with("real.env")),
        "the default rules still apply: {after:?}"
    );
}
