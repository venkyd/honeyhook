// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! What the lifecycle commands (`plant`, `rotate`, `retire`, `revoke`,
//! `status`, `allowlist`) share: their options, the two files they rewrite,
//! the audit log, and dates.
//!
//! The manifest and the placement file are replaced in one step each (a
//! temporary file, then a rename) and stay readable by their owner only.
//!
//! A signed manifest is never left with a stale signature. A command that
//! changes the manifest refuses to start when `<manifest>.sig` exists and no
//! `--key` was given; with `--key` it signs again after every write. Before it
//! changes anything it checks the signature that is there against the key: a
//! manifest someone altered after it was signed is refused, not signed again.
//!
//! The audit log is written after the change it records, never in the middle
//! of one: a log that cannot be written is a warning and exit code 1, and the
//! manifest, the placement file and the planted locations still agree.
//!
//! A hashed manifest holds no token text, so nothing can be planted or rotated
//! from it. These commands work on the plaintext manifest; run `honeyhook hash`
//! (and `sign`) again afterwards for the copy servers load.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use honeyhook_core::signature::SecretKey;
use honeyhook_core::{Date, Registry};
use serde_json::{Map, Value, json};

use crate::{
    Placement, parse_placements, pretty, read_file, read_optional, write_atomic, write_private,
};

/// Usage of the lifecycle commands, printed after the usage of the others.
pub(crate) const USAGE: &str =
    "plant: write each token of the placement file to its location. With ids, only those.
  --root <dir>            refuse to write a `file` placement outside this directory,
                          through a symlink or otherwise
  --kubectl <path>        the kubectl to use (default: $HONEYHOOK_KUBECTL, then kubectl)
  --timeout <secs>        how long kubectl or a placement's command may take before
                          it is stopped and the placement reported as failed (default 60)
  Planting twice changes nothing. Exits 1 when a placement could not be planted.
  A placement entry is {\"id\", \"surface\", \"location\"} and, optionally:
    surface `file`: location is a path (relative to the placement file).
      \"format\": \"value\" (default) writes the line KEY=<token>, \"key-name\" writes
      <token>=VALUE, \"raw\" writes the token on a line of its own. A .json, .yaml,
      .yml, .toml or .xml file takes \"raw\" only: a KEY= line would break it.
      \"key\": KEY (default: the id in capitals); \"value\": VALUE (default: empty).
    surface `kubernetes`: location is <namespace>/<secret name>. The token is
      stored under \"key\" (\"format\": \"value\", default) or is itself the key
      name (\"format\": \"key-name\"). kubectl is given the token on its input,
      and uses the cluster and user of your current kube context.
    surface `command`: \"command\": [program, argument...] is run with the token
      on its input and HONEYHOOK_ID, HONEYHOOK_LOCATION, HONEYHOOK_SURFACE,
      HONEYHOOK_ACTION (plant, rotate, check or remove) and, when the entry has
      a \"key\", HONEYHOOK_KEY in its environment. What it prints is discarded.
      \"check\": [...] exits 0 when the token it is given is in place;
      \"remove\": [...] takes the token out. No shell is involved.

rotate: replace the token at each id's placement with a new one. The old token
  becomes retired and still matches. Run again after an interruption: it takes
  up the replacement the earlier run made.
  --revoke                remove the old token from the manifest instead
  --reason <why>          leak, schedule or other (default other); goes in the log
  --token-prefix <text>, --length <n>   shape of the new token (default: as the old one)
  --expires <YYYY-MM-DD>  expiry of the new token (default: the old token's lifetime again)
  --key <file>            the secret key to sign the manifest with again
  --root, --kubectl, --timeout   as for plant

retire: take each id's token out of its location and mark it retired. It still matches.
revoke: take each id's token out of its location and remove it from the manifest, so
  that it no longer matches. A token that could not be taken out is not revoked.
  --force                 revoke it all the same; its placement stays, and verify
                          reports it until the entry is deleted by hand
  Both take --reason, --key, --root, --kubectl and --timeout.

rotate, retire and revoke refuse a manifest that has a <manifest>.sig unless --key
is given, because the signature would go stale. They need the plaintext manifest;
run `honeyhook hash` again afterwards if servers load a hashed copy.
With --key, the signature that is there must match the manifest, or nothing is done.
plant, rotate, retire and revoke add a line to <placements>.log for each change
(not for a token that was already in place or was skipped). A log that cannot be
written is a warning and exit code 1; the change itself is still made in full.

status: list tokens by state and warn about expiry. Works on a hashed manifest too.
  --expiring-days <n>     warn about tokens that expire within n days (default 30)
  --as-of <YYYY-MM-DD>    the date to count from (default today, UTC)
  Exits 1 when a token has expired or expires within the window, otherwise 0.
  An expired token is still matched, and so is a retired one: only revoke, or
  rotate --revoke, stops a token matching. Retire it to record that its time is over.

allowlist: print what a secret scanner needs to pass over the decoys.
  --format <name>         gitleaks, trufflehog, detect-secrets or github
  --placements <file>     only `file` placements are listed
  --manifest <file>       needed by detect-secrets (plaintext manifest)
  --root <dir>            the directory the scanner runs in; paths are written
                          relative to it (default: the placement file's directory)
  --out <file>            write here, readable by you only (default: standard output)
  --baseline <file>       detect-secrets: an existing baseline to add the decoys to
  --detect-secrets <path> detect-secrets: the program to find out with which finding
                          types it reports each decoy (default: $HONEYHOOK_DETECT_SECRETS,
                          then detect-secrets on the PATH)
  --secret-type <name>    detect-secrets: list every decoy under this finding type
                          without running detect-secrets; repeat for more
  The result names the decoys. Generate it in the CI job at scan time; never commit it.";

/// The options of the lifecycle commands, and the ids named after them.
#[derive(Default)]
pub(crate) struct Args {
    pub(crate) manifest: Option<PathBuf>,
    pub(crate) placements: Option<PathBuf>,
    pub(crate) ids: Vec<String>,
    pub(crate) root: Option<PathBuf>,
    pub(crate) kubectl: Option<PathBuf>,
    pub(crate) revoke: bool,
    pub(crate) force: bool,
    pub(crate) timeout: Option<usize>,
    pub(crate) detect_secrets: Option<PathBuf>,
    pub(crate) reason: Option<String>,
    pub(crate) key: Option<PathBuf>,
    pub(crate) token_prefix: Option<String>,
    pub(crate) length: Option<usize>,
    pub(crate) expires: Option<String>,
    pub(crate) expiring_days: Option<usize>,
    pub(crate) as_of: Option<String>,
    pub(crate) format: Option<String>,
    pub(crate) out: Option<PathBuf>,
    pub(crate) baseline: Option<PathBuf>,
    pub(crate) secret_types: Vec<String>,
}

impl Args {
    /// Parses the arguments of `command`, which takes the options in `allowed`
    /// and, when `takes_ids`, token ids.
    pub(crate) fn parse(
        command: &str,
        mut args: impl Iterator<Item = String>,
        allowed: &[&str],
        takes_ids: bool,
    ) -> Result<Args, String> {
        let mut parsed = Args::default();
        while let Some(arg) = args.next() {
            if !arg.starts_with("--") {
                if !takes_ids {
                    return Err(format!("{command} takes options only, not `{arg}`"));
                }
                parsed.ids.push(arg);
                continue;
            }
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (arg.as_str(), None),
            };
            if !allowed.contains(&name) {
                return Err(format!(
                    "{command} does not take {name}; its options are: {}",
                    allowed.join(", ")
                ));
            }
            if name == "--revoke" || name == "--force" {
                // `--revoke=false` must not revoke.
                if inline.is_some() {
                    return Err(format!("{name} takes no value"));
                }
                match name {
                    "--revoke" => parsed.revoke = true,
                    _ => parsed.force = true,
                }
                continue;
            }
            let value = inline
                .or_else(|| args.next())
                .ok_or(format!("{name} needs a value"))?;
            let number = |text: &str| {
                text.parse::<usize>()
                    .map_err(|_| format!("{name} needs a whole number"))
            };
            match name {
                "--manifest" => parsed.manifest = Some(value.into()),
                "--placements" => parsed.placements = Some(value.into()),
                "--root" => parsed.root = Some(value.into()),
                "--kubectl" => parsed.kubectl = Some(value.into()),
                "--reason" => parsed.reason = Some(value),
                "--key" => parsed.key = Some(value.into()),
                "--token-prefix" => parsed.token_prefix = Some(value),
                "--length" => parsed.length = Some(number(&value)?),
                "--expires" => parsed.expires = Some(value),
                "--expiring-days" => parsed.expiring_days = Some(number(&value)?),
                "--as-of" => parsed.as_of = Some(value),
                "--format" => parsed.format = Some(value),
                "--out" => parsed.out = Some(value.into()),
                "--baseline" => parsed.baseline = Some(value.into()),
                "--secret-type" => parsed.secret_types.push(value),
                "--timeout" => parsed.timeout = Some(number(&value)?),
                "--detect-secrets" => parsed.detect_secrets = Some(value.into()),
                _ => return Err(format!("{command} does not take {name}")),
            }
        }
        Ok(parsed)
    }

    /// The reason to log: `leak`, `schedule` or `other`.
    pub(crate) fn reason(&self) -> Result<&str, String> {
        match self.reason.as_deref() {
            None => Ok("other"),
            Some(reason @ ("leak" | "schedule" | "other")) => Ok(reason),
            Some(_) => Err("--reason must be leak, schedule or other".into()),
        }
    }
}

/// The manifest and placement file a command works on.
pub(crate) struct Store {
    pub(crate) manifest_path: PathBuf,
    pub(crate) placements_path: PathBuf,
    /// The manifest as JSON; what [`Store::save_manifest`] writes.
    pub(crate) manifest: Value,
    /// The placement file as JSON; what [`Store::save_placements`] writes.
    pub(crate) placements: Value,
    key: Option<SecretKey>,
    /// How many audit log lines could not be written, and why the first could not.
    unlogged: Cell<usize>,
    log_error: RefCell<Option<String>>,
}

impl Store {
    /// Reads both files for `command`. When `changes_manifest`, a signed
    /// manifest is refused unless `--key` was given. A missing placement file
    /// is an error unless `placements_optional`.
    pub(crate) fn open(
        command: &str,
        args: &Args,
        changes_manifest: bool,
        placements_optional: bool,
    ) -> Result<Store, String> {
        let manifest_path = args
            .manifest
            .clone()
            .ok_or(format!("{command} needs --manifest <file>"))?;
        let placements_path = args
            .placements
            .clone()
            .ok_or(format!("{command} needs --placements <file>"))?;
        let bytes = read_file(&manifest_path)?;
        let registry = Registry::from_manifest(&bytes)
            .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
        if registry.is_hashed() {
            return Err(format!(
                "{} is a hashed manifest, which holds no token text: {command} needs the plaintext manifest. Run `honeyhook hash` again afterwards",
                manifest_path.display()
            ));
        }
        let manifest: Value = serde_json::from_slice(&bytes).map_err(|_| "manifest is not JSON")?;

        let key = match &args.key {
            Some(path) => Some(read_secret_key(path)?),
            None => None,
        };
        let signature = signature_path(&manifest_path);
        if changes_manifest && key.is_none() && signature.exists() {
            return Err(format!(
                "{} is signed: {command} changes it, and {} would go stale, so a server would refuse the manifest. Give --key <secret key file> to sign it again",
                manifest_path.display(),
                signature.display()
            ));
        }
        if let Some(key) = key.as_ref().filter(|_| changes_manifest) {
            // Signing again must not turn a manifest someone altered into one
            // that servers accept.
            if let Some(existing) = read_optional(&signature)? {
                if key.public().verify(&bytes, &existing).is_err() {
                    return Err(format!(
                        "{} does not match {} under this key: the manifest was changed after it was signed, or was signed with another key. {command} will not sign it again. Check the manifest, then run `honeyhook sign`",
                        signature.display(),
                        manifest_path.display()
                    ));
                }
            }
        }

        let placements = match read_optional(&placements_path)? {
            Some(bytes) => {
                parse_placements(&bytes)
                    .map_err(|e| format!("{}: {e}", placements_path.display()))?;
                serde_json::from_slice(&bytes).map_err(|_| "placement file is not JSON")?
            }
            None if placements_optional => json!({"version": 1, "placements": []}),
            None => {
                return Err(format!(
                    "{}: the placement file does not exist",
                    placements_path.display()
                ));
            }
        };
        Ok(Store {
            manifest_path,
            placements_path,
            manifest,
            placements,
            key,
            unlogged: Cell::new(0),
            log_error: RefCell::new(None),
        })
    }

    /// The directory relative locations start from.
    pub(crate) fn base(&self) -> &Path {
        self.placements_path.parent().unwrap_or(Path::new("."))
    }

    /// The manifest as a server would load it.
    pub(crate) fn registry(&self) -> Result<Registry, String> {
        Registry::from_manifest(pretty(&self.manifest).as_bytes())
            .map_err(|e| format!("the new manifest would not load: {e}"))
    }

    /// The placements, in file order.
    pub(crate) fn placement_list(&self) -> Vec<Placement> {
        // The value was checked when it was read and is only edited through
        // the methods below, which keep it well formed.
        parse_placements(pretty(&self.placements).as_bytes()).unwrap_or_default()
    }

    /// The manifest's token entries.
    pub(crate) fn tokens_mut(&mut self) -> &mut Vec<Value> {
        self.manifest["tokens"]
            .as_array_mut()
            .expect("a manifest that loaded has a tokens array")
    }

    /// The placement file's entries.
    pub(crate) fn placements_mut(&mut self) -> &mut Vec<Value> {
        self.placements["placements"]
            .as_array_mut()
            .expect("a placement file that loaded has a placements array")
    }

    /// Replaces the manifest file, and its signature when a key was given.
    /// Nothing is written unless the result loads.
    pub(crate) fn save_manifest(&self) -> Result<(), String> {
        self.registry()?;
        let bytes = pretty(&self.manifest);
        write_private(&self.manifest_path, bytes.as_bytes())?;
        if let Some(key) = &self.key {
            // Written as `honeyhook sign` writes it: a signature is not a secret.
            let path = signature_path(&self.manifest_path);
            write_atomic(&path, key.sign(bytes.as_bytes()).as_bytes(), false)?;
        }
        Ok(())
    }

    /// Replaces the placement file.
    pub(crate) fn save_placements(&self) -> Result<(), String> {
        write_private(&self.placements_path, pretty(&self.placements).as_bytes())
    }

    /// Adds one line to the audit log next to the placement file. `fields`
    /// never holds token text: callers pass ids, places and reasons only.
    ///
    /// A line that cannot be written does not stop the command, which may be
    /// half way through a change: it is counted, and [`Store::log_warning`]
    /// reports it at the end.
    pub(crate) fn log(&self, action: &str, fields: Value) {
        let mut record = Map::new();
        record.insert("time".into(), json!(timestamp()));
        record.insert("action".into(), json!(action));
        if let Value::Object(fields) = fields {
            record.extend(fields);
        }
        let mut line = Value::Object(record).to_string();
        line.push('\n');
        let path = log_path(&self.placements_path);
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let written = options
            .open(&path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, line.as_bytes()));
        if let Err(error) = written {
            self.unlogged.set(self.unlogged.get() + 1);
            self.log_error
                .borrow_mut()
                .get_or_insert_with(|| format!("{}: {error}", path.display()));
        }
    }

    /// Says, at the end of a command, that the audit log is missing lines.
    /// Returns whether it is.
    pub(crate) fn log_warning(&self, out: &mut String) -> bool {
        let Some(error) = self.log_error.borrow().clone() else {
            return false;
        };
        let count = self.unlogged.get();
        let (plural, verb) = if count == 1 { ("", "is") } else { ("s", "are") };
        out.push_str(&format!(
            "warning: the audit log could not be written ({error}): {count} line{plural} about the above {verb} missing from it. Everything else was done as reported.\n"
        ));
        true
    }

    /// Every id the audit log has ever named, as a token or as its
    /// replacement, and every rotation it records as (old id, new id).
    pub(crate) fn logged(&self) -> (HashSet<String>, HashSet<(String, String)>) {
        let (mut ids, mut rotations) = (HashSet::new(), HashSet::new());
        let text = std::fs::read(log_path(&self.placements_path)).unwrap_or_default();
        for line in text.split(|b| *b == b'\n') {
            let Ok(record) = serde_json::from_slice::<Value>(line) else {
                continue;
            };
            let id = record["id"].as_str();
            let new_id = record["new_id"].as_str();
            ids.extend(id.into_iter().chain(new_id).map(str::to_string));
            if let (Some(id), Some(new_id)) = (id, new_id) {
                rotations.insert((id.to_string(), new_id.to_string()));
            }
        }
        (ids, rotations)
    }
}

/// The fields of a log line about one placement.
pub(crate) fn placement_fields(placement: &Placement) -> Value {
    json!({"id": placement.id, "surface": placement.surface, "location": placement.location})
}

/// Where the audit log of a placement file is.
pub(crate) fn log_path(placements: &Path) -> PathBuf {
    with_suffix(placements, ".log")
}

/// Where the signature of a manifest is.
pub(crate) fn signature_path(manifest: &Path) -> PathBuf {
    with_suffix(manifest, ".sig")
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn read_secret_key(path: &Path) -> Result<SecretKey, String> {
    let not_a_key = || {
        format!(
            "{}: not a secret key (it should start with hhsk_)",
            path.display()
        )
    };
    let text = String::from_utf8(read_file(path)?).map_err(|_| not_a_key())?;
    SecretKey::parse(&text).map_err(|_| not_a_key())
}

// Dates.

/// The current time in UTC, written as in RFC 3339.
fn timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        crate::civil_date(days as i64),
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The number of days from 1 January 1970 to `date`; the inverse of
/// [`crate::civil_date`].
pub(crate) fn day_number(date: Date) -> i64 {
    date.days_from_epoch()
}

/// `date` moved by `days`, or `None` when the result cannot be written as a date.
pub(crate) fn add_days(date: Date, days: i64) -> Option<Date> {
    date.plus_days(days)
}
