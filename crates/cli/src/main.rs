// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The honeyhook command-line tool: `generate` makes tokens, `plant` writes
//! them to their locations, `verify` checks they are still there, and `rotate`,
//! `retire` and `revoke` end a token's life. `status` lists tokens and warns
//! ahead of expiry; `allowlist` tells a secret scanner where the decoys are.
//!
//! Two files are involved. The registry manifest holds the tokens and is what
//! an enforcement point loads. The placement file says where each token was
//! planted; it is a map of every tripwire, so keep it somewhere agents cannot
//! read, and never give it to a server.
//!
//! Nothing here prints a token. Output names tokens by id only, so the tool is
//! safe to run inside an agent session that is itself being screened.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use honeyhook_core::hashed::Salt;
use honeyhook_core::signature::SecretKey;
use honeyhook_core::{Date, Registry, State, generate};
use serde_json::{Map, Value, json};

mod coverage;

const USAGE: &str = "usage:
  honeyhook generate --manifest <file> [options]
  honeyhook verify   --manifest <file> --placements <file>
  honeyhook hash     --manifest <file> --out <file>
  honeyhook keygen   --secret-key <file> --public-key <file>
  honeyhook sign     --manifest <file> --secret-key <file>
  honeyhook coverage --placements <file> --trace <file-or-dir>... [options]
  honeyhook plant    --manifest <file> --placements <file> [<id>...]
  honeyhook rotate   --manifest <file> --placements <file> <id>...
  honeyhook retire   --manifest <file> --placements <file> <id>...
  honeyhook revoke   --manifest <file> --placements <file> <id>...
  honeyhook status   --manifest <file> [--expiring-days <n>]
  honeyhook allowlist --format <name> --placements <file> [--out <file>]

generate: make new tokens and add them to the manifest (created if absent).
  --manifest <file>       the registry manifest to create or add to
  --placements <file>     the placement file to create or add to; needed with --place
  --place <path>          where a token will be planted; repeat for more. One token is
                          made per --place. A relative path is relative to the
                          placement file.
  --count <n>             how many tokens to make when no --place is given (default 1)
  --tenant <name>         tenant the tokens belong to (default: default)
  --id-prefix <text>      ids are <text>-001, <text>-002, ... (default: decoy)
  --token-prefix <text>   start each token with this, to look like a real key
  --length <n>            random characters per token, 16 or more (default 32)
  --expires <YYYY-MM-DD>  expiry date to record

verify: check that each placed token is still at its location.
  Exits 0 when everything matches, 1 when something has drifted.
  --kubectl <path>        the kubectl to read `kubernetes` placements with
                          (default: $HONEYHOOK_KUBECTL, then kubectl)
  --timeout <secs>        how long kubectl or a `check` command may take before it
                          is stopped and the placement reported (default 60)
  A `command` placement is checked by its `check` command, and reported as
  not verified when it has none.

hash: write a hashed copy of a manifest, for servers. It holds each token's
  length and keyed hash in place of the token, so a server loaded from it can
  find the tokens but does not hold them. Tokens must be 20 characters or more.
  Keep the plaintext manifest for generate and verify.

keygen: make a signing key pair. The secret key signs manifests and stays off
  every server; servers get the public key.

sign: sign a manifest, plaintext or hashed. Writes <manifest>.sig next to it.
  Sign again after every change to the manifest.

coverage: replay recorded agent runs (docs/spec/trace-format.md) against the
  placement file and report which planted tokens the runs would have reached.
  --trace <file-or-dir>   a trace file, or a directory of .jsonl files; repeat for more
  --root <dir>            what relative trace paths are relative to, and what the
                          report shows paths relative to (default: the placement
                          file's directory)
  --recorded-root <dir>   the absolute directory the runs were recorded under, when
                          it differs from --root: trace paths under it are moved to --root
  --manifest <file>       the plaintext manifest; lets coverage find each token's
                          position in its file, to judge partial reads, and check
                          that the report holds no token text
  --json                  write the report as JSON
  --min-coverage <pct>    exit 1 when coverage is below this percentage
  Exits 0 whatever the coverage unless --min-coverage is given.

No command ever prints a token or a secret key. generate writes them to the
manifest only; plant writes each one to its location; then run verify.";

const DEFAULT_LENGTH: usize = 32;
/// The placement surface `generate` records and `verify` reads itself.
const SURFACE_FILE: &str = "file";

/// Whether [`progress`] prints: set by `main`, never by tests.
static STREAM: AtomicBool = AtomicBool::new(false);

/// Prints what a command has reported so far, so that a slow placement does
/// not hold back the lines before it. In tests nothing is printed and `out`
/// keeps the whole report.
fn progress(out: &mut String) {
    if STREAM.load(Ordering::Relaxed) {
        show(out);
        out.clear();
    }
}

/// Writes to standard output. A reader that has gone away (`| head`) is not
/// an error worth a panic, which `print!` would raise.
fn show(text: &str) {
    use std::io::Write;
    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
}

fn main() -> ExitCode {
    STREAM.store(true, Ordering::Relaxed);
    let mut out = String::new();
    let result = run(std::env::args().skip(1).collect(), &mut out);
    show(&out);
    match result {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

/// Runs one command, writing its report to `out`. Returns the exit code, or a
/// message for a usage or input error.
fn run(args: Vec<String>, out: &mut String) -> Result<u8, String> {
    let mut args = args.into_iter();
    match args.next().as_deref() {
        Some("generate") => generate_command(Options::parse(args)?, out).map(|()| 0),
        Some("verify") => verify_command(Options::parse(args)?, out).map(u8::from),
        Some("hash") => hash_command(Options::parse(args)?, out).map(|()| 0),
        Some("keygen") => keygen_command(Options::parse(args)?, out).map(|()| 0),
        Some("sign") => sign_command(Options::parse(args)?, out).map(|()| 0),
        Some("coverage") => coverage::command(args.collect(), out),
        Some("plant") => plant::plant_command(args, out),
        Some("rotate") => rotate::rotate_command(args, out),
        Some("retire") => rotate::retire_command(args, out),
        Some("revoke") => rotate::revoke_command(args, out),
        Some("status") => status::status_command(args, out),
        Some("allowlist") => allowlist::allowlist_command(args, out),
        // Only in a build with the `conformance` feature; see that module.
        #[cfg(feature = "conformance")]
        Some("conformance-adapter") => {
            conformance::serve(std::io::stdin().lock(), std::io::stdout().lock()).map(|()| 0)
        }
        _ => Err(usage()),
    }
}

/// The usage of every command.
fn usage() -> String {
    format!("{USAGE}\n\n{}", lifecycle::USAGE)
}

/// The options of either command.
#[derive(Default)]
struct Options {
    manifest: Option<PathBuf>,
    placements: Option<PathBuf>,
    places: Vec<String>,
    count: Option<usize>,
    tenant: Option<String>,
    id_prefix: Option<String>,
    token_prefix: Option<String>,
    length: Option<usize>,
    expires: Option<String>,
    out: Option<PathBuf>,
    secret_key: Option<PathBuf>,
    public_key: Option<PathBuf>,
    kubectl: Option<PathBuf>,
    timeout: Option<usize>,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
        let mut options = Options::default();
        while let Some(arg) = args.next() {
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
                _ => (arg.as_str(), None),
            };
            let mut value = || {
                inline
                    .clone()
                    .or_else(|| args.next())
                    .ok_or(format!("{name} needs a value"))
            };
            let number = |text: String| {
                text.parse::<usize>()
                    .map_err(|_| format!("{name} needs a whole number"))
            };
            match name {
                "--manifest" => options.manifest = Some(value()?.into()),
                "--placements" => options.placements = Some(value()?.into()),
                "--place" => options.places.push(value()?),
                "--count" => options.count = Some(number(value()?)?),
                "--tenant" => options.tenant = Some(value()?),
                "--id-prefix" => options.id_prefix = Some(value()?),
                "--token-prefix" => options.token_prefix = Some(value()?),
                "--length" => options.length = Some(number(value()?)?),
                "--expires" => options.expires = Some(value()?),
                "--out" => options.out = Some(value()?.into()),
                "--secret-key" => options.secret_key = Some(value()?.into()),
                "--public-key" => options.public_key = Some(value()?.into()),
                "--kubectl" => options.kubectl = Some(value()?.into()),
                "--timeout" => options.timeout = Some(number(value()?)?),
                _ => return Err(usage()),
            }
        }
        Ok(options)
    }
}

// generate

fn generate_command(options: Options, out: &mut String) -> Result<(), String> {
    let manifest_path = options.manifest.ok_or("generate needs --manifest <file>")?;
    let count = match (options.places.len(), options.count) {
        (0, count) => count.unwrap_or(1),
        (places, None) => places,
        (places, Some(count)) if places == count => count,
        _ => {
            return Err(
                "--count and the number of --place options disagree; give one or the other".into(),
            );
        }
    };
    if count == 0 {
        return Err("--count must be 1 or more".into());
    }
    if !options.places.is_empty() && options.placements.is_none() {
        return Err("--place needs --placements <file> to record the locations in".into());
    }
    let tenant = options.tenant.as_deref().unwrap_or("default");
    let id_prefix = options.id_prefix.as_deref().unwrap_or("decoy");
    let token_prefix = options.token_prefix.as_deref().unwrap_or("");
    let length = options.length.unwrap_or(DEFAULT_LENGTH);
    let created = today();
    if let Some(expires) = &options.expires {
        let expires = Date::parse(expires).ok_or("--expires must be a date written YYYY-MM-DD")?;
        if Some(expires) < Date::parse(&created) {
            return Err("--expires is in the past".into());
        }
    }

    // The manifest as it stands, checked by the same code a server loads it with.
    let (mut manifest, mut ids) = match read_optional(&manifest_path)? {
        Some(bytes) => {
            let registry = Registry::from_manifest(&bytes)
                .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
            if registry.is_hashed() {
                return Err(format!(
                    "{} is a hashed manifest: generate adds to the plaintext manifest, then run `honeyhook hash` again",
                    manifest_path.display()
                ));
            }
            let ids: HashSet<String> = registry
                .entries()
                .iter()
                .map(|e| e.id().to_string())
                .collect();
            let value = serde_json::from_slice(&bytes).map_err(|_| "manifest is not JSON")?;
            (value, ids)
        }
        None => (json!({"version": 1, "tokens": []}), HashSet::new()),
    };

    let mut failed = None;
    let mut fill = |buffer: &mut [u8]| {
        if let Err(error) = getrandom::fill(buffer) {
            failed = Some(error);
        }
    };
    let mut new_ids = Vec::new();
    let mut number = 0;
    for _ in 0..count {
        let id = loop {
            number += 1;
            let id = format!("{id_prefix}-{number:03}");
            if ids.insert(id.clone()) {
                break id;
            }
        };
        let token = generate(token_prefix, length, &mut fill).map_err(|e| e.to_string())?;
        let mut entry = Map::new();
        entry.insert("id".into(), json!(id));
        entry.insert("tenant".into(), json!(tenant));
        entry.insert("state".into(), json!("active"));
        entry.insert("created".into(), json!(created));
        if let Some(expires) = &options.expires {
            entry.insert("expires".into(), json!(expires));
        }
        entry.insert("token".into(), json!(token.as_str()));
        manifest["tokens"]
            .as_array_mut()
            .ok_or("manifest has no tokens array")?
            .push(Value::Object(entry));
        new_ids.push(id);
    }
    if let Some(error) = failed {
        return Err(format!(
            "the operating system's random source failed: {error}"
        ));
    }

    // Nothing is written unless the result loads.
    let bytes = pretty(&manifest);
    Registry::from_manifest(bytes.as_bytes())
        .map_err(|e| format!("the new manifest would not load: {e}"))?;

    let mut placements = None;
    if let Some(path) = &options.placements {
        let mut file = match read_optional(path)? {
            Some(bytes) => {
                parse_placements(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
                serde_json::from_slice(&bytes).map_err(|_| "placement file is not JSON")?
            }
            None => json!({"version": 1, "placements": []}),
        };
        for (id, location) in new_ids.iter().zip(&options.places) {
            file["placements"]
                .as_array_mut()
                .ok_or("placement file has no placements array")?
                .push(json!({"id": id, "surface": SURFACE_FILE, "location": location}));
        }
        placements = Some((path, pretty(&file)));
    }

    write_private(&manifest_path, bytes.as_bytes())?;
    if let Some((path, bytes)) = &placements {
        write_private(path, bytes.as_bytes())?;
    }

    for (index, id) in new_ids.iter().enumerate() {
        match options.places.get(index) {
            Some(location) => writeln!(out, "created  {id}  to plant at {location}"),
            None => writeln!(out, "created  {id}"),
        }
        .ok();
    }
    writeln!(
        out,
        "{count} token{} added to {} (tenant {tenant}).",
        if count == 1 { "" } else { "s" },
        manifest_path.display()
    )
    .ok();
    writeln!(
        out,
        "The tokens are in that file and nowhere else; this command does not print them."
    )
    .ok();
    if let Some((path, _)) = placements {
        writeln!(
            out,
            "Plant each token at its location, then run: honeyhook verify --manifest {} --placements {}",
            manifest_path.display(),
            path.display()
        )
        .ok();
    }
    Ok(())
}

// verify

/// One line of the placement file. Only `id`, `surface` and `location` are
/// required; the rest tell a planter how to write the token (see the `plant`
/// module).
#[derive(Default)]
struct Placement {
    id: String,
    surface: String,
    location: String,
    /// The name the token is stored under: a variable in a file, a key in a Secret.
    key: Option<String>,
    /// How the token is written: `value`, `key-name` or `raw`.
    format: Option<String>,
    /// What is stored against the token when the token is the key name.
    value: Option<String>,
    /// The `command` surface: the program that writes, and those that check and remove.
    command: Vec<String>,
    check: Vec<String>,
    remove: Vec<String>,
}

/// The fields of a placement entry.
const PLACEMENT_FIELDS: [&str; 9] = [
    "id", "surface", "location", "key", "format", "value", "command", "check", "remove",
];

/// Whether text holds a control character: U+0000 to U+001F, or U+007F.
fn has_control(text: &str) -> bool {
    text.chars().any(|c| c < ' ' || c == '\u{7f}')
}

/// Reads a version 1 placement file. Like the manifest reader, it refuses
/// unknown fields and never echoes input.
fn parse_placements(bytes: &[u8]) -> Result<Vec<Placement>, String> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("not valid JSON at line {}, column {}", e.line(), e.column()))?;
    let top = value.as_object().ok_or("must be a JSON object")?;
    if top
        .keys()
        .any(|key| key != "version" && key != "placements")
    {
        return Err("has an unknown field; the fields are: version, placements".into());
    }
    if top.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("version must be 1".into());
    }
    let list = top
        .get("placements")
        .and_then(Value::as_array)
        .ok_or("placements must be an array")?;
    let mut placements = Vec::new();
    for (index, item) in list.iter().enumerate() {
        let at = format!("placements[{index}]");
        let object = item
            .as_object()
            .ok_or(format!("{at}: must be a JSON object"))?;
        if object
            .keys()
            .any(|key| !PLACEMENT_FIELDS.contains(&key.as_str()))
        {
            return Err(format!(
                "{at}: has an unknown field; the fields are: {}",
                PLACEMENT_FIELDS.join(", ")
            ));
        }
        let field = |name: &str| {
            object
                .get(name)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_string)
                .ok_or(format!(
                    "{at}: `{name}` is required and must be a non-empty string"
                ))
        };
        // An id and a location are printed, logged and written into scanner
        // allowlists a line each: a line break in one would forge a line.
        let printable = |name: &str| {
            let text = field(name)?;
            if has_control(&text) {
                return Err(format!("{at}: `{name}` must not hold a control character"));
            }
            Ok(text)
        };
        let optional = |name: &str| match object.get(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(format!("{at}: `{name}` must be a string")),
        };
        // A command is a list of arguments, never a line for a shell to split.
        let words = |name: &str| match object.get(name) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
                .filter(|words| words.first().is_some_and(|program| !program.is_empty()))
                .ok_or(format!(
                    "{at}: `{name}` must be a list of strings: the program, then its arguments"
                )),
            Some(_) => Err(format!(
                "{at}: `{name}` must be a list of strings: the program, then its arguments"
            )),
        };
        placements.push(Placement {
            id: printable("id")?,
            surface: field("surface")?,
            location: printable("location")?,
            key: optional("key")?,
            format: optional("format")?,
            value: optional("value")?,
            command: words("command")?,
            check: words("check")?,
            remove: words("remove")?,
        });
    }
    Ok(placements)
}

/// Returns whether anything has drifted.
fn verify_command(options: Options, out: &mut String) -> Result<bool, String> {
    let manifest_path = options.manifest.ok_or("verify needs --manifest <file>")?;
    let placements_path = options
        .placements
        .ok_or("verify needs --placements <file>")?;
    let read = |path: &Path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let registry = Registry::from_manifest(&read(&manifest_path)?)
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    if registry.is_hashed() {
        return Err(format!(
            "{} is a hashed manifest, which holds no tokens to look for: verify needs the plaintext manifest",
            manifest_path.display()
        ));
    }
    let placements = parse_placements(&read(&placements_path)?)
        .map_err(|e| format!("{}: {e}", placements_path.display()))?;
    let base = placements_path.parent().unwrap_or(Path::new("."));
    let site = plant::Site::new(base, None, options.kubectl.as_deref(), options.timeout)?;

    let (mut ok, mut drifted, mut skipped) = (0, 0, 0);
    let mut placed: HashSet<&str> = HashSet::new();
    let mut line = |status: &str, id: &str, location: &str, note: &str| {
        let note = if note.is_empty() {
            String::new()
        } else {
            format!("  ({note})")
        };
        writeln!(out, "{status:<9} {id}  {location}{note}").ok();
        progress(out);
    };
    for placement in &placements {
        let (id, location) = (placement.id.as_str(), placement.location.as_str());
        let Some(entry) = registry.get(id) else {
            drifted += 1;
            line(
                "UNKNOWN",
                id,
                location,
                "the manifest has no token with this id: if it was revoked with --force, take it out of this location by hand, then delete this entry",
            );
            continue;
        };
        placed.insert(entry.id());
        if placement.surface != SURFACE_FILE {
            // Secret stores and user-supplied commands are read by their planters.
            let (status, note) = plant::verify_elsewhere(&site, placement, entry);
            match status {
                "ok" => ok += 1,
                "SKIPPED" => skipped += 1,
                _ => drifted += 1,
            }
            line(status, id, location, &note);
            continue;
        }
        let present = match std::fs::read(base.join(location)) {
            // Every entry of a plaintext registry has its token.
            Ok(content) => Ok(entry.token().is_some_and(|t| t.occurs_in(&content))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err("the file does not exist")
            }
            Err(_) => {
                drifted += 1;
                line("UNREADABLE", id, location, "the file could not be read");
                continue;
            }
        };
        let (status, note) = match (entry.state(), present) {
            (State::Active, Ok(true)) => ("ok", ""),
            (State::Active, Ok(false)) => {
                ("ABSENT", "the file is there but the token is not in it")
            }
            (State::Active, Err(why)) => ("MISSING", why),
            (State::Retired, Ok(true)) => ("RETIRED", "a retired token is still planted here"),
            (State::Retired, _) => ("ok", "retired and removed"),
        };
        if status == "ok" {
            ok += 1;
        } else {
            drifted += 1;
        }
        line(status, id, location, note);
    }
    for entry in registry.entries() {
        if entry.state() == State::Active && !placed.contains(entry.id()) {
            drifted += 1;
            line(
                "UNPLACED",
                entry.id(),
                "-",
                "an active token with no placement recorded",
            );
        }
    }
    writeln!(out, "{ok} ok, {drifted} drifted, {skipped} skipped.").ok();
    Ok(drifted > 0)
}

// hash, keygen, sign

/// 32 bytes from the operating system's secure random source.
fn random_32() -> Result<[u8; 32], String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| format!("the system random source failed: {error}"))?;
    Ok(bytes)
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn hash_command(options: Options, out: &mut String) -> Result<(), String> {
    let manifest_path = options.manifest.ok_or("hash needs --manifest <file>")?;
    let out_path = options.out.ok_or("hash needs --out <file>")?;
    if out_path == manifest_path {
        return Err("--out must not be the manifest itself: the plaintext manifest is still needed by generate and verify".into());
    }
    let registry = Registry::from_manifest(&read_file(&manifest_path)?)
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let hashed = registry
        .to_hashed_manifest(&Salt::new(random_32()?))
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    write_private(&out_path, hashed.as_bytes())?;
    let count = registry.len();
    let plural = if count == 1 { "" } else { "s" };
    let _ = writeln!(
        out,
        "{count} token{plural} hashed into {}.\nThat file holds no token text. Give it to servers in place of the plaintext manifest.\nA server loaded from it cannot echo the token in a deny reason.",
        out_path.display()
    );
    Ok(())
}

fn keygen_command(options: Options, out: &mut String) -> Result<(), String> {
    let secret_path = options
        .secret_key
        .ok_or("keygen needs --secret-key <file>")?;
    let public_path = options
        .public_key
        .ok_or("keygen needs --public-key <file>")?;
    for path in [&secret_path, &public_path] {
        if path.exists() {
            return Err(format!(
                "{} already exists: keygen does not overwrite a key",
                path.display()
            ));
        }
    }
    let secret = SecretKey::from_seed(random_32()?);
    write_private(&secret_path, format!("{}\n", secret.to_text()).as_bytes())?;
    write_atomic(
        &public_path,
        format!("{}\n", secret.public().to_text()).as_bytes(),
        false,
    )?;
    let _ = writeln!(
        out,
        "secret key written to {} (readable by you only): it signs manifests; keep it off every server.\npublic key written to {}: give it to servers with --manifest-key.",
        secret_path.display(),
        public_path.display()
    );
    Ok(())
}

fn sign_command(options: Options, out: &mut String) -> Result<(), String> {
    let manifest_path = options.manifest.ok_or("sign needs --manifest <file>")?;
    let secret_path = options.secret_key.ok_or("sign needs --secret-key <file>")?;
    let manifest = read_file(&manifest_path)?;
    // A manifest that does not load is not worth signing.
    Registry::from_manifest(&manifest).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let key_text = String::from_utf8(read_file(&secret_path)?)
        .map_err(|_| format!("{}: not a secret key", secret_path.display()))?;
    let secret = SecretKey::parse(&key_text).map_err(|_| {
        format!(
            "{}: not a secret key (it should start with hhsk_)",
            secret_path.display()
        )
    })?;
    let mut signature_path = manifest_path.as_os_str().to_owned();
    signature_path.push(".sig");
    let signature_path = PathBuf::from(signature_path);
    write_atomic(&signature_path, secret.sign(&manifest).as_bytes(), false)?;
    let _ = writeln!(
        out,
        "signature written to {}.\nShip it with the manifest; sign again after any change.",
        signature_path.display()
    );
    Ok(())
}

// Files and dates.

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn pretty(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("JSON values always serialise");
    text.push('\n');
    text
}

/// Writes a file readable by its owner only, replacing it in one step so a
/// half-written manifest is never left behind.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic(path, bytes, true)
}

/// Replaces a file in one step: a temporary file beside it, then a rename.
/// When `private`, the file is readable by its owner only.
///
/// The temporary file has a random name and is made with `create_new`, which
/// refuses a file, or a symlink, that is already there: what is written, which
/// may be a manifest full of tokens, cannot be led elsewhere through a link
/// planted at a name that could be guessed.
fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    let error = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|error| format!("the system random source failed: {error}"))?;
    let mut name = std::ffi::OsString::from(".");
    name.push(
        path.file_name()
            .ok_or_else(|| format!("{}: does not name a file", path.display()))?,
    );
    name.push(".");
    for byte in random {
        name.push(format!("{byte:02x}"));
    }
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(&temporary).map_err(error)?;
    let written = (|| {
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.map_err(error)
}

/// Today's date in UTC, written YYYY-MM-DD.
fn today() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    civil_date((seconds / 86_400) as i64)
}

/// The calendar date `days` after 1 January 1970, written YYYY-MM-DD; empty
/// when that day is outside the years such a date can name. The arithmetic is
/// the core's, which the enforcement points use for their expiry warnings.
fn civil_date(days: i64) -> String {
    honeyhook_core::Date::from_days(days).map_or_else(String::new, |date| date.to_string())
}

mod allowlist;
#[cfg(any(test, feature = "conformance"))]
mod conformance;
mod lifecycle;
mod plant;
mod rotate;
mod status;

#[cfg(test)]
mod tests;
