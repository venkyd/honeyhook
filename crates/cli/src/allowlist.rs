// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! `honeyhook allowlist`: tells a secret scanner where the decoys are, so
//! they do not raise findings in CI.
//!
//! An allowlist names the decoys. It is made in the CI job at scan time from
//! the restricted placement file and is not committed; a file written with
//! `--out` is readable by its owner only.
//!
//! Only `file` placements are listed: a scanner of files and git history
//! does not see a Secret or a database row.
//!
//! | `--format` | What is written | How the scanner takes it |
//! |---|---|---|
//! | `gitleaks` | A config that extends the default rules and allows the decoys' paths | `gitleaks dir --config <file>` |
//! | `trufflehog` | One path regex a line | `trufflehog ... --exclude-paths <file>` |
//! | `detect-secrets` | A baseline with each decoy's path, line and unkeyed SHA-1 | `detect-secrets-hook --baseline <file>` |
//! | `github` | `paths-ignore` YAML | `.github/secret_scanning.yml` |
//!
//! A path regex matches one file: the decoy's path from the scanned directory
//! (`--root`), anchored at both ends, with the directory's absolute path
//! optionally before it. That is how gitleaks names a file when it is run in
//! the scanned directory (`gitleaks dir .`, `gitleaks git`) or is given the
//! directory's absolute path. A file of the same name deeper in the tree is
//! not matched, so a real secret there is still reported. Run the scanner
//! some other way (`gitleaks dir ../repo`) and the decoys are reported too,
//! which is the safe way to be wrong.
//!
//! A detect-secrets baseline must list a decoy under exactly the finding
//! types detect-secrets reports it with: `detect-secrets-hook` takes an entry
//! it cannot find again for a secret that was removed, rewrites the baseline
//! and fails. Which plugins fire depends on the line the token is in, so the
//! command asks detect-secrets itself: it runs `detect-secrets scan` on the
//! decoys' files and keeps the findings whose hash is a decoy's. With
//! `--secret-type` it does not run anything and lists what it is told to.
//!
//! Paths, not token text: gitleaks could also allow a decoy by regex or stop
//! word, but that would put the token in the allowlist, and nothing this tool
//! writes other than the manifest and the planted location holds a token. The
//! price is that a real secret in a file that also holds a decoy is passed
//! over too, so give decoys files of their own where a scanner runs.
//!
//! The detect-secrets baseline is the one place data derived from a token is
//! written: `hashed_secret` is the token's unkeyed SHA-1, which is what
//! detect-secrets compares. Anyone who has it can confirm a guess of the
//! token, which is one more reason not to commit it.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use honeyhook_core::Registry;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

use crate::lifecycle::Args;
use crate::{SURFACE_FILE, parse_placements, pretty, read_file, write_private};

/// The plugins of detect-secrets 1.5.0, for a baseline made from nothing.
const DETECT_SECRETS_PLUGINS: [&str; 27] = [
    "ArtifactoryDetector",
    "AWSKeyDetector",
    "AzureStorageKeyDetector",
    "Base64HighEntropyString",
    "BasicAuthDetector",
    "CloudantDetector",
    "DiscordBotTokenDetector",
    "GitHubTokenDetector",
    "GitLabTokenDetector",
    "HexHighEntropyString",
    "IbmCloudIamDetector",
    "IbmCosHmacDetector",
    "IPPublicDetector",
    "JwtTokenDetector",
    "KeywordDetector",
    "MailchimpDetector",
    "NpmDetector",
    "OpenAIDetector",
    "PrivateKeyDetector",
    "PypiTokenDetector",
    "SendGridDetector",
    "SlackDetector",
    "SoftlayerDetector",
    "SquareOAuthDetector",
    "StripeDetector",
    "TelegramBotTokenDetector",
    "TwilioKeyDetector",
];

const DO_NOT_COMMIT: &str = "warning: this allowlist names the decoys. Generate it in the CI job at scan time and do not commit it.";
const GITHUB_MUST_COMMIT: &str = "warning: GitHub reads paths-ignore only from .github/secret_scanning.yml in the repository, so this list works only if it is committed, and then everyone who can read the repository can see where the decoys are. Prefer keeping decoys out of repositories GitHub scans, or closing their alerts by hand.";

/// An allowlist and what to tell the person who asked for it.
pub(crate) struct Allowlist {
    pub(crate) content: String,
    /// For standard error.
    pub(crate) warnings: Vec<String>,
    /// How many decoy files are listed.
    pub(crate) listed: usize,
}

/// One decoy in a file.
struct Decoy {
    id: String,
    /// Relative to the scanned directory, with `/` between parts.
    relative: String,
    /// Where the file is from here.
    path: PathBuf,
}

/// `honeyhook allowlist`.
pub(crate) fn allowlist_command(
    args: impl Iterator<Item = String>,
    out: &mut String,
) -> Result<u8, String> {
    let args = Args::parse(
        "allowlist",
        args,
        &[
            "--format",
            "--placements",
            "--manifest",
            "--root",
            "--out",
            "--baseline",
            "--secret-type",
            "--detect-secrets",
        ],
        false,
    )?;
    let allowlist = build(&args)?;
    for warning in &allowlist.warnings {
        eprintln!("{warning}");
    }
    match &args.out {
        Some(path) => {
            write_private(path, allowlist.content.as_bytes())?;
            writeln!(
                out,
                "allowlist for {} decoy file{} written to {} (readable by you only).",
                allowlist.listed,
                if allowlist.listed == 1 { "" } else { "s" },
                path.display()
            )
            .ok();
        }
        None => out.push_str(&allowlist.content),
    }
    Ok(0)
}

/// Makes the allowlist the options ask for.
pub(crate) fn build(args: &Args) -> Result<Allowlist, String> {
    let format = args
        .format
        .as_deref()
        .ok_or("allowlist needs --format gitleaks, trufflehog, detect-secrets or github")?;
    let placements_path = args
        .placements
        .as_deref()
        .ok_or("allowlist needs --placements <file>")?;
    let placements = parse_placements(&read_file(placements_path)?)
        .map_err(|e| format!("{}: {e}", placements_path.display()))?;
    let base = placements_path.parent().unwrap_or(Path::new("."));
    let root = lexical(args.root.as_deref().unwrap_or(base))?;

    let mut warnings = vec![DO_NOT_COMMIT.to_string()];
    let mut decoys: Vec<Decoy> = Vec::new();
    for placement in placements {
        if placement.surface != SURFACE_FILE {
            continue;
        }
        let path = base.join(&placement.location);
        match lexical(&path)?.strip_prefix(&root) {
            Ok(relative) if !relative.as_os_str().is_empty() => decoys.push(Decoy {
                id: placement.id,
                relative: relative
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/"),
                path,
            }),
            _ => warnings.push(format!(
                "warning: {} is planted outside the scanned directory and is not listed.",
                placement.id
            )),
        }
    }
    let mut paths: Vec<&str> = decoys.iter().map(|decoy| decoy.relative.as_str()).collect();
    paths.sort_unstable();
    paths.dedup();
    let listed = paths.len();

    let roots = root_spellings(args.root.as_deref().unwrap_or(base), &root);
    let content = match format {
        "gitleaks" => gitleaks(&roots, &paths),
        "trufflehog" => paths.iter().fold(String::new(), |mut text, path| {
            let _ = writeln!(text, "{}", path_regex(&roots, path));
            text
        }),
        "github" => {
            warnings.push(GITHUB_MUST_COMMIT.to_string());
            github(&paths)
        }
        "detect-secrets" => detect_secrets(args, &root, &decoys, &mut warnings)?,
        _ => {
            return Err("--format must be gitleaks, trufflehog, detect-secrets or github".into());
        }
    };
    Ok(Allowlist {
        content,
        warnings,
        listed,
    })
}

/// A path made absolute and rid of `.` and `..` without reading the disk:
/// the files need not exist where the allowlist is made.
fn lexical(path: &Path) -> Result<PathBuf, String> {
    let absolute = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut tidy = PathBuf::new();
    for part in absolute.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                tidy.pop();
            }
            other => tidy.push(other),
        }
    }
    Ok(tidy)
}

/// The absolute paths a scanner may give the scanned directory: as it was
/// named, and with its symlinks followed when that differs. With `/` between
/// parts and none at the end.
fn root_spellings(given: &Path, lexical: &Path) -> Vec<String> {
    let spell = |path: &Path| {
        path.to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/")
            .trim_end_matches('/')
            .to_string()
    };
    let mut roots = vec![spell(lexical)];
    if let Ok(canonical) = given.canonicalize() {
        let canonical = spell(&canonical);
        if !roots.contains(&canonical) {
            roots.push(canonical);
        }
    }
    roots
}

/// `text` with every character a regular expression gives a meaning to escaped.
fn escaped(text: &str) -> String {
    let mut regex = String::new();
    for c in text.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            regex.push('\\');
        }
        regex.push(c);
    }
    regex
}

/// A regular expression that matches this file and no other: its path from
/// the scanned directory, anchored at both ends, with the directory's
/// absolute path optionally before it. Not `(^|/)<path>$`, which would also
/// match a file of the same name in any subdirectory and so hide a real
/// secret there.
fn path_regex(roots: &[String], path: &str) -> String {
    let roots: Vec<String> = roots.iter().map(|root| escaped(root)).collect();
    let root = match roots.as_slice() {
        [one] => one.clone(),
        many => format!("({})", many.join("|")),
    };
    format!("^({root}/)?{}$", escaped(path))
}

/// A string as JSON writes it, which is also a TOML basic string and a YAML
/// double-quoted scalar for the text a path can hold.
fn quoted(text: &str) -> String {
    Value::String(text.to_string()).to_string()
}

fn gitleaks(roots: &[String], paths: &[&str]) -> String {
    let mut text = String::from(
        "# honeyhook decoys, for `gitleaks --config <this file>`.\n\
         # It names the decoys: generate it at scan time, do not commit it.\n\
         # Run gitleaks in the scanned directory, or give it that directory's\n\
         # absolute path: each path below matches one file, named in that way.\n\
         # To keep a configuration of your own, replace the next two lines with\n\
         # [extend] and path = \"<your configuration>\".\n\
         [extend]\n\
         useDefault = true\n\
         \n\
         [allowlist]\n\
         description = \"honeyhook decoys\"\n\
         paths = [\n",
    );
    for path in paths {
        let _ = writeln!(text, "  {},", quoted(&path_regex(roots, path)));
    }
    text.push_str("]\n");
    text
}

fn github(paths: &[&str]) -> String {
    let mut text = String::from("# For .github/secret_scanning.yml.\npaths-ignore:");
    if paths.is_empty() {
        text.push_str(" []");
    }
    text.push('\n');
    for path in paths {
        let _ = writeln!(text, "  - {}", quoted(path));
    }
    text
}

/// The SHA-1 of a token in hex, as detect-secrets records a secret.
fn sha1_hex(bytes: &[u8]) -> String {
    Sha1::digest(bytes)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// The detect-secrets to run: `--detect-secrets`, then the environment
/// variable `HONEYHOOK_DETECT_SECRETS`, then `detect-secrets` on the PATH.
/// `None` when there is none on the PATH.
fn detect_secrets_program(args: &Args) -> Option<PathBuf> {
    if let Some(path) = &args.detect_secrets {
        return Some(path.clone());
    }
    if let Some(path) = std::env::var_os("HONEYHOOK_DETECT_SECRETS").filter(|p| !p.is_empty()) {
        return Some(path.into());
    }
    on_path("detect-secrets", std::env::var_os("PATH"))
}

/// The first file called `name` in the directories of a PATH value.
pub(crate) fn on_path(name: &str, path: Option<OsString>) -> Option<PathBuf> {
    let names: &[String] = if cfg!(windows) {
        &[
            format!("{name}.exe"),
            format!("{name}.cmd"),
            name.to_string(),
        ]
    } else {
        &[name.to_string()]
    };
    std::env::split_paths(&path?)
        .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
        .find(|candidate| candidate.is_file())
}

/// What detect-secrets reports in the decoys' files: its whole output, a
/// baseline, whose `results` map each file to its findings. No token text is
/// in it: detect-secrets writes hashes.
fn scan_with_detect_secrets(
    program: &Path,
    root: &Path,
    files: &[&str],
    timeout: Duration,
) -> Result<Value, String> {
    let mut command = Command::new(program);
    // `--all-files`: without it only files git tracks are scanned, and a
    // decoy need not be tracked.
    command
        .args(["scan", "--all-files"])
        .args(files)
        .current_dir(root);
    // What it prints on standard error is not passed on.
    let (success, stdout, _) = crate::plant::run(command, b"", true, timeout)?;
    if !success {
        return Err(format!(
            "{} scan did not exit with 0. Give --secret-type <name> to list the decoys without running it",
            program.display()
        ));
    }
    serde_json::from_slice::<Value>(&stdout)
        .ok()
        .filter(|value| value["results"].is_object())
        .ok_or(format!(
            "{} scan did not print a baseline",
            program.display()
        ))
}

fn detect_secrets(
    args: &Args,
    root: &Path,
    decoys: &[Decoy],
    warnings: &mut Vec<String>,
) -> Result<String, String> {
    let manifest_path = args.manifest.as_deref().ok_or(
        "--format detect-secrets needs --manifest <file>: a baseline lists each secret's hash",
    )?;
    let registry = Registry::from_manifest(&read_file(manifest_path)?)
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    if registry.is_hashed() {
        return Err(format!(
            "{} is a hashed manifest: its keyed hashes are no use to detect-secrets, which needs the plaintext manifest",
            manifest_path.display()
        ));
    }
    let existing = match &args.baseline {
        Some(path) => Some(
            serde_json::from_slice::<Value>(&read_file(path)?)
                .ok()
                .filter(|value| value.is_object() && value["results"].is_object())
                .ok_or(format!("{}: not a detect-secrets baseline", path.display()))?,
        ),
        None => None,
    };

    // Each decoy that is in its file: where, and the hash detect-secrets knows it by.
    let mut found: Vec<(&Decoy, usize, String)> = Vec::new();
    for decoy in decoys {
        let token = registry.get(&decoy.id).and_then(|entry| entry.token());
        let line = token.and_then(|token| {
            let content = std::fs::read(&decoy.path).ok()?;
            content
                .split(|b| *b == b'\n')
                .position(|line| token.occurs_in(line))
        });
        match (token, line) {
            (Some(token), Some(line)) => found.push((decoy, line + 1, sha1_hex(token.as_bytes()))),
            _ => warnings.push(format!(
                "warning: {} is not in its file (or not in the manifest) and is not listed.",
                decoy.id
            )),
        }
    }

    // The findings to add, as (file, finding).
    let mut findings: Vec<(String, Value)> = Vec::new();
    let mut scanned = None;
    if args.secret_types.is_empty() {
        let program = detect_secrets_program(args).ok_or(
            "detect-secrets is not on the PATH. A baseline must list each decoy under the finding types detect-secrets reports it with, and only detect-secrets knows which those are: install it, name it with --detect-secrets <path>, or give --secret-type <name> (repeat for more) to list every decoy under the types you name",
        )?;
        let mut files: Vec<&str> = found
            .iter()
            .map(|(decoy, _, _)| decoy.relative.as_str())
            .collect();
        files.sort_unstable();
        files.dedup();
        let mut scan = if files.is_empty() {
            json!({"results": {}})
        } else {
            let timeout = args.timeout.unwrap_or(crate::plant::DEFAULT_TIMEOUT);
            scan_with_detect_secrets(&program, root, &files, Duration::from_secs(timeout as u64))?
        };
        let reported = scan["results"].take();
        for (decoy, _, hash) in &found {
            let of_decoy: Vec<&Value> = reported[&decoy.relative]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|finding| finding["hashed_secret"] == json!(hash))
                .collect();
            if of_decoy.is_empty() {
                warnings.push(format!(
                    "note: detect-secrets does not report {} where it is planted, so it needs no entry.",
                    decoy.id
                ));
            }
            for finding in of_decoy {
                findings.push((decoy.relative.clone(), finding.clone()));
            }
        }
        scanned = Some(scan);
    } else {
        for (decoy, line, hash) in &found {
            for secret_type in &args.secret_types {
                findings.push((
                    decoy.relative.clone(),
                    json!({
                        "type": secret_type,
                        "filename": decoy.relative,
                        "hashed_secret": hash,
                        "is_verified": false,
                        "line_number": line,
                    }),
                ));
            }
        }
    }

    // The baseline to add to: the user's, else the settings detect-secrets
    // itself just used, else those of detect-secrets 1.5.0.
    let mut baseline = existing.or(scanned).unwrap_or_else(|| {
        let plugins: Vec<Value> = DETECT_SECRETS_PLUGINS
            .iter()
            .map(|name| match *name {
                "Base64HighEntropyString" => json!({"name": name, "limit": 4.5}),
                "HexHighEntropyString" => json!({"name": name, "limit": 3.0}),
                "KeywordDetector" => json!({"name": name, "keyword_exclude": ""}),
                _ => json!({"name": name}),
            })
            .collect();
        json!({"version": "1.5.0", "plugins_used": plugins})
    });
    if !baseline["results"].is_object() {
        baseline["results"] = json!({});
    }
    for (file, finding) in findings {
        let results = baseline["results"]
            .as_object_mut()
            .expect("made an object above")
            .entry(file)
            .or_insert_with(|| json!([]));
        let Some(results) = results.as_array_mut() else {
            return Err("the baseline's results are not lists".into());
        };
        let known = results.iter().any(|r| {
            r["type"] == finding["type"] && r["hashed_secret"] == finding["hashed_secret"]
        });
        if !known {
            results.push(finding);
        }
    }
    Ok(pretty(&baseline))
}
