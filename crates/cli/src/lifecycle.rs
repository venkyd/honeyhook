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
//! `--key` was given; with `--key` it signs again after every write.
//!
//! A hashed manifest holds no token text, so nothing can be planted or rotated
//! from it. These commands work on the plaintext manifest; run `honeyhook hash`
//! (and `sign`) again afterwards for the copy servers load.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use honeyhook_core::signature::SecretKey;
use honeyhook_core::{Date, Registry};
use serde_json::{Map, Value, json};

use crate::{Placement, parse_placements, pretty, read_file, read_optional, write_private};

/// Usage of the lifecycle commands, printed after the usage of the others.
pub(crate) const USAGE: &str =
    "plant: write each token of the placement file to its location. With ids, only those.
  --root <dir>            refuse to write a `file` placement outside this directory,
                          through a symlink or otherwise
  --kubectl <path>        the kubectl to use (default: $HONEYHOOK_KUBECTL, then kubectl)
  Planting twice changes nothing. Exits 1 when a placement could not be planted.
  A placement entry is {\"id\", \"surface\", \"location\"} and, optionally:
    surface `file`: location is a path (relative to the placement file).
      \"format\": \"value\" (default) writes the line KEY=<token>, \"key-name\" writes
      <token>=VALUE, \"raw\" writes the token on a line of its own.
      \"key\": KEY (default: the id in capitals); \"value\": VALUE (default: empty).
    surface `kubernetes`: location is <namespace>/<secret name>. The token is
      stored under \"key\" (\"format\": \"value\", default) or is itself the key
      name (\"format\": \"key-name\"). kubectl is given the token on its input.
    surface `command`: \"command\": [program, argument...] is run with the token
      on its input and HONEYHOOK_ID, HONEYHOOK_LOCATION, HONEYHOOK_SURFACE and
      HONEYHOOK_ACTION (plant, rotate, check or remove) in its environment.
      \"check\": [...] exits 0 when the token it is given is in place;
      \"remove\": [...] takes the token out. No shell is involved.

rotate: replace the token at each id's placement with a new one. The old token
  becomes retired and still matches.
  --revoke                remove the old token from the manifest instead
  --reason <why>          leak, schedule or other (default other); goes in the log
  --token-prefix <text>, --length <n>   shape of the new token (default: as the old one)
  --expires <YYYY-MM-DD>  expiry of the new token (default: the old token's lifetime again)
  --key <file>            the secret key to sign the manifest with again
  --root, --kubectl       as for plant

retire: take each id's token out of its location and mark it retired. It still matches.
revoke: remove each id's token from the manifest at once, and take it out of its location.
  Both take --reason, --key, --root and --kubectl.

rotate, retire and revoke refuse a manifest that has a <manifest>.sig unless --key
is given, because the signature would go stale. They need the plaintext manifest;
run `honeyhook hash` again afterwards if servers load a hashed copy.
plant, rotate, retire and revoke add a line to <placements>.log for each change.

status: list tokens by state and warn about expiry. Works on a hashed manifest too.
  --expiring-days <n>     warn about tokens that expire within n days (default 30)
  --as-of <YYYY-MM-DD>    the date to count from (default today, UTC)
  Exits 1 when a token has expired or expires within the window, otherwise 0.
  An expired token is still matched; retire it to record that.

allowlist: print what a secret scanner needs to pass over the decoys.
  --format <name>         gitleaks, trufflehog, detect-secrets or github
  --placements <file>     only `file` placements are listed
  --manifest <file>       needed by detect-secrets (plaintext manifest)
  --root <dir>            the directory the scanner runs in; paths are written
                          relative to it (default: the placement file's directory)
  --out <file>            write here, readable by you only (default: standard output)
  --baseline <file>       detect-secrets: an existing baseline to add the decoys to
  --secret-type <name>    detect-secrets: a finding type to list; repeat for more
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
            if name == "--revoke" {
                parsed.revoke = true;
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
            std::fs::write(&path, key.sign(bytes.as_bytes()))
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(())
    }

    /// Replaces the placement file.
    pub(crate) fn save_placements(&self) -> Result<(), String> {
        write_private(&self.placements_path, pretty(&self.placements).as_bytes())
    }

    /// Adds one line to the audit log next to the placement file. `fields`
    /// never holds token text: callers pass ids, places and reasons only.
    pub(crate) fn log(&self, action: &str, fields: Value) -> Result<(), String> {
        let mut record = Map::new();
        record.insert("time".into(), json!(timestamp()));
        record.insert("action".into(), json!(action));
        if let Value::Object(fields) = fields {
            record.extend(fields);
        }
        let mut line = Value::Object(record).to_string();
        line.push('\n');
        let path = log_path(&self.placements_path);
        let error = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(error)?;
        std::io::Write::write_all(&mut file, line.as_bytes()).map_err(error)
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
    let text = date.to_string();
    let part = |range: std::ops::Range<usize>| text[range].parse::<i64>().unwrap_or(0);
    let (year, month, day) = (part(0..4), part(5..7), part(8..10));
    // Years start on 1 March, so a leap day is the last day of its year.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// `date` moved by `days`, or `None` when the result cannot be written as a date.
pub(crate) fn add_days(date: Date, days: i64) -> Option<Date> {
    Date::parse(&crate::civil_date(day_number(date) + days))
}
