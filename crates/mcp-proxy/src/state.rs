// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The quarantine record: one small JSON file per session in the state
//! directory, so that a quarantine outlives the proxy process.
//!
//! The file never holds a token or any part of a tool result. It names the
//! token by its id.

use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use serde_json::Value;
use serde_json::json;

/// The version written into every record.
const VERSION: u64 = 1;
/// The longest session name accepted.
const MAX_SESSION_LEN: usize = 64;
/// How many names are tried for a temporary file before giving up.
const NAME_ATTEMPTS: usize = 32;

/// Why a session was quarantined. Every field is safe to show: none holds a
/// token or tool output.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reason {
    /// Id of the token found.
    pub token_id: String,
    /// The pass that found it.
    pub pass: String,
    /// The MCP method whose message held it, such as `tools/call`.
    pub method: String,
    /// The tool whose result held it, when the message was a tool result.
    pub tool: Option<String>,
    /// The program the proxy was running as the MCP server (its name only,
    /// not its arguments, which can hold credentials).
    pub server: String,
    /// The directory the proxy was started in.
    pub directory: String,
}

/// What the state file says about a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Whether the session is quarantined now.
    pub quarantined: bool,
    /// When it was last quarantined, in milliseconds since the Unix epoch.
    pub quarantined_at_ms: u64,
    /// Why it was last quarantined.
    pub reason: Reason,
    /// When it was last released, if it has been.
    pub released_at_ms: Option<u64>,
    /// Who released it, as far as the release command could tell.
    pub released_by: Option<String>,
}

impl Record {
    fn to_json(&self, session: &str) -> String {
        let mut text = json!({
            "version": VERSION,
            "session": session,
            "state": if self.quarantined { "quarantined" } else { "released" },
            "quarantined_at_ms": self.quarantined_at_ms,
            "quarantined_at": timestamp(self.quarantined_at_ms),
            "reason": {
                "token_id": self.reason.token_id,
                "pass": self.reason.pass,
                "method": self.reason.method,
                "tool": self.reason.tool,
                "server": self.reason.server,
                "directory": self.reason.directory,
            },
            "released_at_ms": self.released_at_ms,
            "released_at": self.released_at_ms.map(timestamp),
            "released_by": self.released_by,
        })
        .to_string();
        text.push('\n');
        text
    }

    fn from_json(bytes: &[u8]) -> Option<Record> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        if value.get("version")?.as_u64()? != VERSION {
            return None;
        }
        let quarantined = match value.get("state")?.as_str()? {
            "quarantined" => true,
            "released" => false,
            _ => return None,
        };
        let reason = value.get("reason")?;
        let text = |name: &str| reason.get(name).and_then(Value::as_str).map(str::to_string);
        Some(Record {
            quarantined,
            quarantined_at_ms: value.get("quarantined_at_ms")?.as_u64()?,
            reason: Reason {
                token_id: text("token_id")?,
                pass: text("pass")?,
                method: text("method")?,
                tool: text("tool"),
                server: text("server").unwrap_or_default(),
                directory: text("directory").unwrap_or_default(),
            },
            released_at_ms: value.get("released_at_ms").and_then(Value::as_u64),
            released_by: value
                .get("released_by")
                .and_then(Value::as_str)
                .map(str::to_string),
        })
    }

    /// One line for a person: what state the session is in and why.
    pub fn describe(&self) -> String {
        let reason = &self.reason;
        let place = match &reason.tool {
            Some(tool) => format!("the result of tool `{tool}`"),
            None => format!("a `{}` message", reason.method),
        };
        let found = if reason.token_id.is_empty() {
            "the record of why could not be read".to_string()
        } else {
            let mut found = format!(
                "token {} (pass {}) in {place}",
                reason.token_id, reason.pass
            );
            if !reason.server.is_empty() {
                found.push_str(&format!(" from server `{}`", reason.server));
            }
            if !reason.directory.is_empty() {
                found.push_str(&format!(", proxy started in {}", reason.directory));
            }
            found
        };
        if self.quarantined {
            return format!(
                "QUARANTINED since {}: {found}",
                timestamp(self.quarantined_at_ms)
            );
        }
        let by = self.released_by.as_deref().unwrap_or("unknown");
        format!(
            "clear; released {} by {by}; was quarantined {}: {found}",
            self.released_at_ms.map_or("?".to_string(), timestamp),
            timestamp(self.quarantined_at_ms)
        )
    }
}

/// What a release did.
#[derive(Debug, PartialEq, Eq)]
pub enum Released {
    /// The session was quarantined and is now clear.
    Cleared,
    /// The state file could not be read as a record; it has been replaced by
    /// one that says the session is clear.
    Replaced,
    /// The session was not quarantined. Nothing was written.
    NotQuarantined,
}

/// One session's record in a state directory.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
    session: String,
}

impl Store {
    /// The record for `session` in `dir`. Touches nothing on disk.
    pub fn new(dir: &Path, session: &str) -> Result<Store, String> {
        check_session(session)?;
        Ok(Store {
            dir: dir.to_path_buf(),
            session: session.to_string(),
        })
    }

    /// The session's name.
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The state file.
    pub fn path(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.session))
    }

    /// Creates the state directory if it is missing (for its owner only) and
    /// checks that a file can be written there, so that a proxy that could
    /// not record a quarantine refuses to start instead of finding out later.
    pub fn prepare(&self) -> Result<(), String> {
        let error = |e: std::io::Error| format!("state directory {}: {e}", self.dir.display());
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&self.dir).map_err(error)?;
        let (probe, file) = self.create_temporary("probe").map_err(error)?;
        drop(file);
        std::fs::remove_file(&probe).map_err(error)
    }

    /// What an operator should know about the state directory before relying
    /// on it: on Unix, that users other than its owner can write to it, and
    /// so can release a session, or plant a record that quarantines one.
    pub fn warnings(&self) -> Vec<String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&self.dir).map(|found| found.permissions().mode());
            if let Ok(mode) = mode {
                if mode & 0o022 != 0 {
                    return vec![format!(
                        "state directory {} can be written by other users (mode {:04o}): anyone who can write it can release a session or quarantine one. Make it writable by its owner only (chmod 700)",
                        self.dir.display(),
                        mode & 0o7777
                    )];
                }
            }
        }
        Vec::new()
    }

    /// Checks, on Unix, that this process runs as the user who owns the state
    /// directory. A record written by anyone else (by root, under `sudo`)
    /// would belong to that user and be readable by them alone, and a record
    /// the proxy cannot read counts as quarantined: the release would have
    /// the opposite effect. Elsewhere there is nothing to check.
    pub fn check_owner(&self) -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let error = |e: std::io::Error| format!("state directory {}: {e}", self.dir.display());
            let owner = std::fs::metadata(&self.dir).map_err(error)?.uid();
            // The standard library does not say which user the process runs
            // as; a file it creates does.
            let (probe, file) = self.create_temporary("probe").map_err(error)?;
            let me = file.metadata().map(|found| found.uid());
            drop(file);
            let _ = std::fs::remove_file(&probe);
            owner_matches(owner, me.map_err(error)?, &self.dir)?;
        }
        Ok(())
    }

    /// Reads the record. `Ok(None)` when there is none, which means the
    /// session has never been quarantined. An error when a file is there but
    /// cannot be read as a record: the caller treats that as quarantined.
    pub fn read(&self) -> Result<Option<Record>, String> {
        let path = self.path();
        match std::fs::read(&path) {
            Ok(bytes) => Record::from_json(&bytes).map(Some).ok_or(format!(
                "{} is not a honeyhook quarantine record",
                path.display()
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// Records a quarantine. A session already recorded as quarantined keeps
    /// its first record, so the file says what started it. Returns whether a
    /// new record was written.
    pub fn quarantine(&self, reason: &Reason, now_ms: u64) -> Result<bool, String> {
        if let Ok(Some(record)) = self.read() {
            if record.quarantined {
                return Ok(false);
            }
        }
        self.write(&Record {
            quarantined: true,
            quarantined_at_ms: now_ms,
            reason: reason.clone(),
            released_at_ms: None,
            released_by: None,
        })?;
        Ok(true)
    }

    /// Clears a quarantine, recording who did it and when.
    pub fn release(&self, by: &str, now_ms: u64) -> Result<Released, String> {
        let (record, outcome) = match self.read() {
            Ok(None) => return Ok(Released::NotQuarantined),
            Ok(Some(record)) if !record.quarantined => return Ok(Released::NotQuarantined),
            Ok(Some(record)) => (record, Released::Cleared),
            Err(_) => (
                Record {
                    quarantined: true,
                    quarantined_at_ms: now_ms,
                    reason: Reason::default(),
                    released_at_ms: None,
                    released_by: None,
                },
                Released::Replaced,
            ),
        };
        self.check_owner()?;
        self.write(&Record {
            quarantined: false,
            released_at_ms: Some(now_ms),
            released_by: Some(by.to_string()),
            ..record
        })?;
        Ok(outcome)
    }

    /// Creates a new file in the state directory, for its owner only, under
    /// a name that was not there before and that nobody could have known in
    /// advance. An existing file, or a link put there by someone else, is
    /// never opened: the file is created or the name is given up.
    fn create_temporary(&self, purpose: &str) -> std::io::Result<(PathBuf, std::fs::File)> {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut last = None;
        for _ in 0..NAME_ATTEMPTS {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos());
            let path = self.dir.join(format!(
                ".{}.{}.{nanos:x}.{}.{purpose}",
                self.session,
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            ));
            match options.open(&path) {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    last = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or_else(|| std::io::ErrorKind::AlreadyExists.into()))
    }

    /// Writes the record readable by its owner only, replacing the old one in
    /// one step so a half-written record is never read.
    fn write(&self, record: &Record) -> Result<(), String> {
        let path = self.path();
        let error = |e: std::io::Error| format!("{}: {e}", path.display());
        let (temporary, mut file) = self.create_temporary("tmp").map_err(error)?;
        let written = file
            .write_all(record.to_json(&self.session).as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        let written = written.and_then(|()| std::fs::rename(&temporary, &path));
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        written.map_err(error)
    }
}

/// Whether the user this process runs as (`me`) owns the state directory.
#[cfg(unix)]
fn owner_matches(owner: u32, me: u32, dir: &Path) -> Result<(), String> {
    if owner == me {
        return Ok(());
    }
    Err(format!(
        "state directory {} belongs to user id {owner}, and this command is running as user id {me}. A record written now could not be read by the proxy, which would treat the session as still quarantined. Nothing was released. Run `honeyhook-mcp-proxy release` as the user the proxy runs as, without sudo",
        dir.display()
    ))
}

/// The names of the sessions that have a record in `dir`, sorted. Empty when
/// the directory does not exist.
pub fn sessions(dir: &Path) -> Result<Vec<String>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("state directory {}: {error}", dir.display())),
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter_map(|name| name.strip_suffix(".json").map(str::to_string))
        .filter(|name| check_session(name).is_ok())
        .collect();
    names.sort();
    Ok(names)
}

/// A session name is part of a file name, so it is kept to letters, digits,
/// `.`, `_` and `-`, and may not start with a dot.
pub fn check_session(name: &str) -> Result<(), String> {
    let good = !name.is_empty()
        && name.len() <= MAX_SESSION_LEN
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if good {
        Ok(())
    } else {
        Err(format!(
            "a session name is 1 to {MAX_SESSION_LEN} letters, digits, `.`, `_` or `-`, and does not start with a dot"
        ))
    }
}

/// The session name used when `--session` is not given: the name of
/// `directory` followed by a hash of its whole path, so that every proxy
/// started in one project shares a session and two projects do not.
pub fn default_session(directory: &Path) -> String {
    let path = directory.to_string_lossy();
    // FNV-1a, 64 bits. Only a name: nothing depends on it being hard to guess,
    // and it must not change between Rust versions as the std hasher may.
    let hash = path.bytes().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    let name: String = directory
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .take(32)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if name.is_empty() {
        format!("root-{hash:016x}")
    } else {
        format!("{name}-{hash:016x}")
    }
}

/// Whether the session is quarantined, as the running proxy sees it: what the
/// state file says, plus what this process itself decided.
///
/// The file is read at every question, so a release takes effect without a
/// restart, and a quarantine set by another proxy that shares the session is
/// seen here too.
pub struct Gate {
    store: Store,
    /// When this process quarantined the session, if it did and has not seen
    /// a release since. Deleting the state file is not a release: a proxy
    /// that quarantined stays quarantined until the file says released.
    tripped: Mutex<Option<u64>>,
}

impl Gate {
    /// A gate over `store`.
    pub fn new(store: Store) -> Gate {
        Gate {
            store,
            tripped: Mutex::new(None),
        }
    }

    /// The session's name.
    pub fn session(&self) -> &str {
        self.store.session()
    }

    /// Whether the session is quarantined. An unreadable record counts as
    /// quarantined; the error says why, for the log.
    pub fn quarantined(&self) -> Result<bool, String> {
        let mut tripped = self.tripped.lock().unwrap_or_else(|e| e.into_inner());
        match self.store.read() {
            Ok(Some(record)) if record.quarantined => Ok(true),
            Ok(Some(record)) => {
                if tripped.is_some_and(|since| record.released_at_ms.is_some_and(|at| at >= since))
                {
                    *tripped = None;
                }
                Ok(tripped.is_some())
            }
            Ok(None) => Ok(tripped.is_some()),
            Err(error) => Err(error),
        }
    }

    /// Quarantines the session. It is quarantined in this process whether or
    /// not the record could be written; an error says the record was not.
    /// Returns whether this call wrote a new record.
    pub fn trip(&self, reason: &Reason) -> Result<bool, String> {
        let now = now_ms();
        self.tripped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(now);
        self.store.quarantine(reason, now)
    }
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A time in UTC, written as in RFC 3339 to the second.
pub fn timestamp(ms: u64) -> String {
    let seconds = ms / 1000;
    let (day, rest) = (seconds / 86_400, seconds % 86_400);
    // Days-to-civil conversion over 400-year eras that start on 1 March.
    let z = day as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day_of_month = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day_of_month:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::scratch;

    fn reason() -> Reason {
        Reason {
            token_id: "canary-1".into(),
            pass: "exact".into(),
            method: "tools/call".into(),
            tool: Some("read_file".into()),
            server: "server".into(),
            directory: "/work".into(),
        }
    }

    #[test]
    fn timestamps_are_utc_dates() {
        assert_eq!(timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(timestamp(1_796_000_000_000), "2026-11-30T00:53:20Z");
        assert_eq!(timestamp(951_782_400_000), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn session_names_are_safe_file_names() {
        for good in ["a", "my-project_1.2", &"x".repeat(64)] {
            assert!(check_session(good).is_ok(), "{good}");
        }
        for bad in ["", ".hidden", "a/b", "a b", "..", &"x".repeat(65), "é"] {
            assert!(check_session(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_default_session_is_stable_and_differs_between_directories() {
        let one = default_session(Path::new("/home/me/my project"));
        assert_eq!(one, default_session(Path::new("/home/me/my project")));
        assert!(one.starts_with("my-project-"), "{one}");
        assert_ne!(one, default_session(Path::new("/home/you/my project")));
        for name in [
            one,
            default_session(Path::new("/")),
            default_session(Path::new("")),
        ] {
            assert!(check_session(&name).is_ok(), "{name}");
        }
    }

    #[test]
    fn a_quarantine_is_recorded_and_read_back() {
        let dir = scratch("record");
        let store = Store::new(&dir, "s1").unwrap();
        store.prepare().unwrap();
        assert_eq!(store.read(), Ok(None));
        assert_eq!(store.quarantine(&reason(), 5_000), Ok(true));
        let record = store.read().unwrap().unwrap();
        assert!(record.quarantined);
        assert_eq!(record.quarantined_at_ms, 5_000);
        assert_eq!(record.reason, reason());

        // A second hit keeps the first record.
        let other = Reason {
            token_id: "canary-2".into(),
            ..reason()
        };
        assert_eq!(store.quarantine(&other, 6_000), Ok(false));
        assert_eq!(store.read().unwrap().unwrap().reason.token_id, "canary-1");
        assert_eq!(sessions(&dir), Ok(vec!["s1".to_string()]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn the_record_and_the_directory_are_for_the_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("modes");
        let store = Store::new(&dir, "s1").unwrap();
        store.prepare().unwrap();
        store.quarantine(&reason(), 1).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.path()), 0o600);
        assert_eq!(mode(&dir), 0o700);
        // Nothing but the record is left behind.
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(left.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn temporary_files_are_new_and_never_follow_what_is_already_there() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("temporary");
        let store = Store::new(&dir, "s1").unwrap();
        store.prepare().unwrap();

        // Two in a row never share a name, and each is the owner's alone.
        let (one, _) = store.create_temporary("tmp").unwrap();
        let (two, _) = store.create_temporary("tmp").unwrap();
        assert_ne!(one, two);
        let mode = std::fs::metadata(&one).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        for path in [&one, &two] {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.starts_with(".s1.") && name.ends_with(".tmp"), "{name}");
            // More than the session and the process id: those can be guessed.
            assert_ne!(name, format!(".s1.{}.tmp", std::process::id()));
        }
        std::fs::remove_file(&one).unwrap();
        std::fs::remove_file(&two).unwrap();

        // The name the proxy used to write through. A link left there by
        // someone else who can write the directory is not followed.
        let victim = dir.join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        for purpose in ["tmp", "probe"] {
            let old_name = dir.join(format!(".s1.{}.{purpose}", std::process::id()));
            std::os::unix::fs::symlink(&victim, &old_name).unwrap();
        }
        store.prepare().unwrap();
        store.quarantine(&reason(), 1).unwrap();
        store.release("ana", 2).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(!store.read().unwrap().unwrap().quarantined);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_others_can_write_is_warned_about() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("writable");
        let store = Store::new(&dir, "s1").unwrap();
        store.prepare().unwrap();
        assert_eq!(store.warnings(), Vec::<String>::new());
        for mode in [0o770, 0o777, 0o702, 0o1777] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            let warnings = store.warnings();
            assert_eq!(warnings.len(), 1, "{mode:o}");
            assert!(
                warnings[0].contains("written by other users"),
                "{warnings:?}"
            );
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(store.warnings().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_of_the_state_directory_releases() {
        let dir = scratch("owner");
        let store = Store::new(&dir, "s1").unwrap();
        store.prepare().unwrap();
        // This process owns the directory it made.
        assert_eq!(store.check_owner(), Ok(()));
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert!(left.is_empty(), "the check leaves nothing behind");

        // Root, under sudo, releasing a session of user 501.
        assert_eq!(owner_matches(501, 501, &dir), Ok(()));
        let refusal = owner_matches(501, 0, &dir).unwrap_err();
        assert!(refusal.contains("user id 501"), "{refusal}");
        assert!(refusal.contains("running as user id 0"), "{refusal}");
        assert!(refusal.contains("Nothing was released"), "{refusal}");
        assert!(refusal.contains("without sudo"), "{refusal}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_release_records_who_and_when_and_keeps_why() {
        let dir = scratch("release");
        let store = Store::new(&dir, "s1").unwrap();
        store.prepare().unwrap();
        assert_eq!(store.release("ana", 1), Ok(Released::NotQuarantined));
        store.quarantine(&reason(), 5_000).unwrap();
        assert!(matches!(store.release("ana", 9_000), Ok(Released::Cleared)));
        let record = store.read().unwrap().unwrap();
        assert!(!record.quarantined);
        assert_eq!(record.released_by.as_deref(), Some("ana"));
        assert_eq!(record.released_at_ms, Some(9_000));
        assert_eq!(record.reason, reason());
        assert!(record.describe().contains("released"));
        assert_eq!(store.release("ana", 9_500), Ok(Released::NotQuarantined));
        // It can be quarantined again.
        assert_eq!(store.quarantine(&reason(), 10_000), Ok(true));
        assert!(store.read().unwrap().unwrap().quarantined);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_record_counts_as_quarantined_until_released() {
        let dir = scratch("damaged");
        let store = Store::new(&dir, "s1").unwrap();
        store.prepare().unwrap();
        for damaged in ["", "{", r#"{"version":2,"state":"released"}"#, "[]"] {
            std::fs::write(store.path(), damaged).unwrap();
            assert!(store.read().is_err(), "{damaged}");
            let gate = Gate::new(store.clone());
            assert!(gate.quarantined().is_err());
        }
        assert_eq!(store.release("ana", 7), Ok(Released::Replaced));
        assert!(!store.read().unwrap().unwrap().quarantined);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_gate_follows_the_file_and_a_deleted_file_is_not_a_release() {
        let dir = scratch("gate");
        let store = Store::new(&dir, "s1").unwrap();
        store.prepare().unwrap();
        let gate = Gate::new(store.clone());
        assert_eq!(gate.quarantined(), Ok(false));
        assert_eq!(gate.trip(&reason()), Ok(true));
        assert_eq!(gate.quarantined(), Ok(true));

        // Another proxy on the same session sees it.
        let other = Gate::new(store.clone());
        assert_eq!(other.quarantined(), Ok(true));

        // Deleting the file does not release the proxy that quarantined...
        std::fs::remove_file(store.path()).unwrap();
        assert_eq!(gate.quarantined(), Ok(true));
        // ...but a proxy that never saw the hit has nothing to go on.
        assert_eq!(other.quarantined(), Ok(false));

        // A release does, without a restart.
        store.quarantine(&reason(), now_ms()).unwrap();
        store.release("ana", now_ms() + 1).unwrap();
        assert_eq!(gate.quarantined(), Ok(false));
        assert_eq!(gate.quarantined(), Ok(false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_quarantine_holds_in_memory_when_the_record_cannot_be_written() {
        let dir = scratch("unwritable");
        // The directory is never created, so the write fails.
        let gate = Gate::new(Store::new(&dir, "s1").unwrap());
        assert!(gate.trip(&reason()).is_err());
        assert_eq!(gate.quarantined(), Ok(true));
    }
}
