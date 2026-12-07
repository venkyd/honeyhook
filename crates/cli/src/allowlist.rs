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

use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use honeyhook_core::Registry;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

use crate::lifecycle::Args;
use crate::{SURFACE_FILE, parse_placements, pretty, read_file, write_private};

/// The finding types listed for each decoy in a detect-secrets baseline,
/// unless `--secret-type` names others. detect-secrets matches a finding to a
/// baseline entry by file, type and hash, and which plugin fires depends on
/// the line the token is in.
const DEFAULT_SECRET_TYPES: [&str; 3] = [
    "Secret Keyword",
    "Base64 High Entropy String",
    "Hex High Entropy String",
];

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

    let content = match format {
        "gitleaks" => gitleaks(&paths),
        "trufflehog" => paths.iter().fold(String::new(), |mut text, path| {
            let _ = writeln!(text, "{}", path_regex(path));
            text
        }),
        "github" => {
            warnings.push(GITHUB_MUST_COMMIT.to_string());
            github(&paths)
        }
        "detect-secrets" => detect_secrets(args, &decoys, &mut warnings)?,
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

/// A regular expression that matches exactly this path, whether the scanner
/// reports it relative to the scanned directory or with directories before it.
fn path_regex(path: &str) -> String {
    let mut regex = String::from("(^|/)");
    for c in path.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            regex.push('\\');
        }
        regex.push(c);
    }
    regex.push('$');
    regex
}

/// A string as JSON writes it, which is also a TOML basic string and a YAML
/// double-quoted scalar for the text a path can hold.
fn quoted(text: &str) -> String {
    Value::String(text.to_string()).to_string()
}

fn gitleaks(paths: &[&str]) -> String {
    let mut text = String::from(
        "# honeyhook decoys, for `gitleaks --config <this file>`.\n\
         # It names the decoys: generate it at scan time, do not commit it.\n\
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
        let _ = writeln!(text, "  {},", quoted(&path_regex(path)));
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

fn detect_secrets(
    args: &Args,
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
    let types: Vec<&str> = if args.secret_types.is_empty() {
        DEFAULT_SECRET_TYPES.to_vec()
    } else {
        args.secret_types.iter().map(String::as_str).collect()
    };
    let mut baseline = match &args.baseline {
        Some(path) => serde_json::from_slice::<Value>(&read_file(path)?)
            .ok()
            .filter(|value| value.is_object() && value["results"].is_object())
            .ok_or(format!("{}: not a detect-secrets baseline", path.display()))?,
        None => {
            let plugins: Vec<Value> = DETECT_SECRETS_PLUGINS
                .iter()
                .map(|name| match *name {
                    "Base64HighEntropyString" => json!({"name": name, "limit": 4.5}),
                    "HexHighEntropyString" => json!({"name": name, "limit": 3.0}),
                    "KeywordDetector" => json!({"name": name, "keyword_exclude": ""}),
                    _ => json!({"name": name}),
                })
                .collect();
            json!({"version": "1.5.0", "plugins_used": plugins, "results": {}})
        }
    };
    for decoy in decoys {
        let token = registry.get(&decoy.id).and_then(|entry| entry.token());
        let line = token.and_then(|token| {
            let content = std::fs::read(&decoy.path).ok()?;
            content
                .split(|b| *b == b'\n')
                .position(|line| token.occurs_in(line))
        });
        let (Some(token), Some(line)) = (token, line) else {
            warnings.push(format!(
                "warning: {} is not in its file (or not in the manifest) and is not listed.",
                decoy.id
            ));
            continue;
        };
        let hash = sha1_hex(token.as_bytes());
        let results = baseline["results"]
            .as_object_mut()
            .expect("checked above")
            .entry(decoy.relative.clone())
            .or_insert_with(|| json!([]));
        let Some(results) = results.as_array_mut() else {
            return Err("the baseline's results are not lists".into());
        };
        for secret_type in &types {
            let known = results
                .iter()
                .any(|r| r["type"] == json!(secret_type) && r["hashed_secret"] == json!(hash));
            if !known {
                results.push(json!({
                    "type": secret_type,
                    "filename": decoy.relative,
                    "hashed_secret": hash,
                    "is_verified": false,
                    "line_number": line + 1,
                }));
            }
        }
    }
    Ok(pretty(&baseline))
}
