// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! `honeyhook plant` and the planters: the code that writes a token to its
//! location, replaces it, takes it out again, and says whether it is there.
//!
//! There are three planters, chosen by a placement's `surface`:
//!
//! - `file`: a line in a file. `"format": "value"` (the default) writes
//!   `KEY=<token>`; `"key-name"` writes `<token>=VALUE`, so the token shows in
//!   listings of names; `"raw"` writes the token on a line of its own. Other
//!   lines are left as they are, a new file is readable by its owner only, and
//!   an existing file keeps its permissions and its line endings. A file is
//!   never deleted: taking out the only line of a file leaves it empty, since
//!   the planter cannot know that it made the file.
//! - `kubernetes`: a key of a Secret, written through `kubectl`. The location
//!   is `<namespace>/<secret name>`. `kubectl` acts on the cluster of the
//!   ambient kube context, as the user it is logged in as.
//! - `command`: a program from the placement entry does the write. This is
//!   the planter for cloud secret managers, databases and wikis.
//!
//! A token only ever leaves this process on the standard input of `kubectl`
//! or of the user's command, or into the planted file: never in an argument,
//! an environment variable, a message or a log. What a child process prints
//! is not passed on, since it might echo its input.
//!
//! No child is waited for without limit. One that has not finished within
//! `--timeout` seconds is stopped and its placement reported as failed. A
//! command planter's program has nowhere to print to, so a process it leaves
//! behind cannot hold the command up; what `kubectl` prints is read with the
//! same deadline.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use honeyhook_core::{Entry, State, Token};
use serde_json::{Map, Value, json};

use crate::lifecycle::{Args, Store, placement_fields};
use crate::{Placement, SURFACE_FILE};

const SURFACE_KUBERNETES: &str = "kubernetes";
const SURFACE_COMMAND: &str = "command";
/// The label that marks a Secret as holding decoys, for the people who own it:
/// `true` on a Secret the planter created, `partial` on one it added a key to.
const DECOY_LABEL: &str = "honeyhook/decoy";

/// How long a child process may take when `--timeout` is not given, in seconds.
pub(crate) const DEFAULT_TIMEOUT: usize = 60;

/// Where planting happens: what relative locations start from, the directory
/// file placements are confined to, the `kubectl` to run, and how long a
/// child process may take.
pub(crate) struct Site {
    /// The placement file's directory, as an absolute path.
    base: PathBuf,
    root: Option<PathBuf>,
    kubectl: OsString,
    timeout: Duration,
}

impl Site {
    /// `base` is the placement file's directory. `root`, when given, must
    /// exist. `timeout` is in seconds.
    pub(crate) fn new(
        base: &Path,
        root: Option<&Path>,
        kubectl: Option<&Path>,
        timeout: Option<usize>,
    ) -> Result<Site, String> {
        let timeout = match timeout {
            Some(0) => return Err("--timeout must be 1 second or more".into()),
            Some(seconds) => seconds,
            None => DEFAULT_TIMEOUT,
        };
        let root = match root {
            Some(root) => Some(
                root.canonicalize()
                    .map_err(|e| format!("--root {}: {e}", root.display()))?,
            ),
            None => None,
        };
        let kubectl = match kubectl {
            Some(path) => path.as_os_str().to_owned(),
            None => std::env::var_os("HONEYHOOK_KUBECTL")
                .filter(|path| !path.is_empty())
                .unwrap_or_else(|| "kubectl".into()),
        };
        // Absolute, so that a relative placement file path is not applied
        // twice: once as a child's working directory and again in the name of
        // its program.
        let base = if base.as_os_str().is_empty() {
            Path::new(".")
        } else {
            base
        };
        let base = std::path::absolute(base).map_err(|e| format!("{}: {e}", base.display()))?;
        Ok(Site {
            base,
            root,
            kubectl,
            timeout: Duration::from_secs(timeout as u64),
        })
    }

    /// The site of a lifecycle command.
    pub(crate) fn of(store: &Store, args: &Args) -> Result<Site, String> {
        Site::new(
            store.base(),
            args.root.as_deref(),
            args.kubectl.as_deref(),
            args.timeout,
        )
    }
}

/// What planting did.
pub(crate) enum Planted {
    /// The token was written.
    New,
    /// The token was already there; nothing was written.
    Already,
}

/// What taking a token out did.
pub(crate) enum Removed {
    /// The token was taken out.
    Gone,
    /// The token was not there.
    NotThere,
    /// The planter could not take the token out; the text says why.
    Left(String),
}

/// Whether a token is at its location.
pub(crate) enum Presence {
    /// It is there.
    Present,
    /// The location exists but the token is not in it.
    Absent,
    /// The location does not exist.
    Missing(&'static str),
    /// The planter cannot tell.
    Unknown(&'static str),
}

/// How a token is written at its location.
#[derive(Clone, Copy, PartialEq)]
enum Format {
    /// The token is the value stored under a key.
    Value,
    /// The token is the key name.
    KeyName,
    /// The token alone.
    Raw,
}

fn format_of(placement: &Placement) -> Result<Format, String> {
    match (placement.format.as_deref(), placement.surface.as_str()) {
        (None | Some("value"), _) => Ok(Format::Value),
        (Some("key-name"), _) => Ok(Format::KeyName),
        (Some("raw"), SURFACE_FILE) => Ok(Format::Raw),
        (Some("raw"), _) => Err("`format` raw is for the file surface only".into()),
        (Some(_), _) => Err("`format` must be value, key-name or raw".into()),
    }
}

/// Writes `token` at the placement. Does nothing when it is already there.
pub(crate) fn plant(site: &Site, placement: &Placement, token: &Token) -> Result<Planted, String> {
    match placement.surface.as_str() {
        SURFACE_FILE => file::plant(site, placement, token),
        SURFACE_KUBERNETES => kube::plant(site, placement, None, token),
        SURFACE_COMMAND => command::plant(site, placement, "plant", token),
        _ => Err(no_planter()),
    }
}

/// Writes `new` at the placement in place of `old`.
pub(crate) fn replace(
    site: &Site,
    placement: &Placement,
    old: &Token,
    new: &Token,
) -> Result<Planted, String> {
    match placement.surface.as_str() {
        SURFACE_FILE => file::replace(site, placement, old, new),
        SURFACE_KUBERNETES => kube::plant(site, placement, Some(old), new),
        SURFACE_COMMAND => command::plant(site, placement, "rotate", new),
        _ => Err(no_planter()),
    }
}

/// Takes `token` out of the placement, where the planter can.
pub(crate) fn remove(site: &Site, placement: &Placement, token: &Token) -> Result<Removed, String> {
    match placement.surface.as_str() {
        SURFACE_FILE => file::remove(site, placement, token),
        SURFACE_KUBERNETES => kube::remove(site, placement, token),
        SURFACE_COMMAND => command::remove(site, placement, token),
        _ => Ok(Removed::Left(no_planter())),
    }
}

/// Whether `token` is at a `kubernetes` or `command` placement.
fn presence(site: &Site, placement: &Placement, token: &Token) -> Result<Presence, String> {
    match placement.surface.as_str() {
        SURFACE_KUBERNETES => kube::presence(site, placement, token),
        SURFACE_COMMAND => command::presence(site, placement, token),
        _ => Ok(Presence::Unknown(
            "no planter for this surface: only file, kubernetes and command are checked",
        )),
    }
}

fn no_planter() -> String {
    "no planter for this surface; the surfaces are file, kubernetes and command".into()
}

/// `verify` for a placement that is not a file: the status word and a note.
pub(crate) fn verify_elsewhere(
    site: &Site,
    placement: &Placement,
    entry: &Entry,
) -> (&'static str, String) {
    // Every entry of a plaintext registry has its token.
    let Some(token) = entry.token() else {
        return ("SKIPPED", "the manifest holds no token text".into());
    };
    match (entry.state(), presence(site, placement, token)) {
        (_, Err(why)) => ("UNREADABLE", why),
        (_, Ok(Presence::Unknown(why))) => ("SKIPPED", format!("not verified: {why}")),
        (State::Active, Ok(Presence::Present)) => ("ok", String::new()),
        (State::Active, Ok(Presence::Absent)) => {
            ("ABSENT", "the token is not at this location".into())
        }
        (State::Active, Ok(Presence::Missing(why))) => ("MISSING", why.into()),
        (State::Retired, Ok(Presence::Present)) => {
            ("RETIRED", "a retired token is still planted here".into())
        }
        (State::Retired, Ok(_)) => ("ok", "retired and removed".into()),
    }
}

/// `honeyhook plant`: writes every token of the placement file to its location.
pub(crate) fn plant_command(
    args: impl Iterator<Item = String>,
    out: &mut String,
) -> Result<u8, String> {
    let args = Args::parse(
        "plant",
        args,
        &[
            "--manifest",
            "--placements",
            "--root",
            "--kubectl",
            "--timeout",
        ],
        true,
    )?;
    let store = Store::open("plant", &args, false, false)?;
    let site = Site::of(&store, &args)?;
    let registry = store.registry()?;
    let placements = store.placement_list();
    for id in &args.ids {
        if !placements.iter().any(|p| &p.id == id) {
            return Err(format!("{id} has no placement in the placement file"));
        }
    }

    let (mut planted, mut already, mut failed) = (0, 0, 0);
    for placement in &placements {
        if !args.ids.is_empty() && !args.ids.contains(&placement.id) {
            continue;
        }
        let (id, location) = (&placement.id, &placement.location);
        let result = match registry.get(id).map(|entry| (entry.state(), entry.token())) {
            None => Err("the manifest has no token with this id".to_string()),
            Some((State::Retired, _)) => {
                writeln!(
                    out,
                    "{:<9} {id}  {location}  (retired: not planted)",
                    "skipped"
                )
                .ok();
                crate::progress(out);
                continue;
            }
            Some((State::Active, None)) => Err("the manifest holds no token text".to_string()),
            Some((State::Active, Some(token))) => plant(&site, placement, token),
        };
        let mut record = placement_fields(placement);
        match result {
            Ok(Planted::Already) => {
                already += 1;
                writeln!(out, "{:<9} {id}  {location}", "already").ok();
                crate::progress(out);
                continue;
            }
            Ok(Planted::New) => {
                planted += 1;
                record["result"] = json!("planted");
                writeln!(out, "{:<9} {id}  {location}", "planted").ok();
            }
            Err(why) => {
                failed += 1;
                record["result"] = json!("failed");
                writeln!(out, "{:<9} {id}  {location}  ({why})", "FAILED").ok();
            }
        }
        crate::progress(out);
        // The token is where it is whether or not this line can be written.
        store.log("plant", record);
    }
    writeln!(
        out,
        "{planted} planted, {already} already in place, {failed} failed."
    )
    .ok();
    let unlogged = store.log_warning(out);
    Ok(u8::from(failed > 0 || unlogged))
}

/// The `file` planter.
mod file {
    use super::*;

    /// The line the planter writes for a token, without its line ending.
    fn line(placement: &Placement, token: &Token) -> Result<Vec<u8>, String> {
        let text = match format_of(placement)? {
            Format::Value => format!("{}={}", key(placement)?, token.as_str()),
            Format::KeyName => {
                if !usable_as_name(token) {
                    return Err(
                        "this token has characters a key name cannot hold; use `format` value"
                            .into(),
                    );
                }
                let value = placement.value.as_deref().unwrap_or("");
                if value.contains(['\n', '\r']) {
                    return Err("`value` must be a single line".into());
                }
                format!("{}={value}", token.as_str())
            }
            Format::Raw => token.as_str().to_string(),
        };
        Ok(text.into_bytes())
    }

    /// The variable name for `format` value: `key`, or the id in capitals.
    fn key(placement: &Placement) -> Result<String, String> {
        let key = match &placement.key {
            Some(key) => key.clone(),
            None => {
                let mut key: String = placement
                    .id
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() {
                            c.to_ascii_uppercase()
                        } else {
                            '_'
                        }
                    })
                    .collect();
                if key.starts_with(|c: char| c.is_ascii_digit()) {
                    key.insert(0, '_');
                }
                key
            }
        };
        let valid = !key.is_empty()
            && !key.starts_with(|c: char| c.is_ascii_digit())
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
        if valid {
            Ok(key)
        } else {
            Err("`key` must be letters, digits, `_`, `.` or `-`, and not start with a digit".into())
        }
    }

    /// File types that a `KEY=<token>` line would make unreadable.
    const STRUCTURED: [&str; 5] = ["json", "yaml", "yml", "toml", "xml"];

    fn structured(path: &Path) -> bool {
        path.extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                STRUCTURED
                    .iter()
                    .any(|known| extension.eq_ignore_ascii_case(known))
            })
    }

    /// The file a location names, with symlinks followed, and whether it
    /// exists. With `--root`, a location that leads outside it is refused.
    /// Missing directories are made when `create`, for their owner only.
    fn resolve(site: &Site, location: &str, create: bool) -> Result<(PathBuf, bool), String> {
        let outside = || format!("{location} is outside --root: not touched");
        let path = site.base.join(location);
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err("the location does not name a file".into());
        };
        let mut parent = if parent.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            parent.to_path_buf()
        };
        if let Some(root) = &site.root {
            // The location's own parts: how the placement file itself was
            // named on the command line has no say in this.
            if Path::new(location)
                .components()
                .any(|c| c == Component::ParentDir)
            {
                return Err(format!("{location} has `..` in it: refused with --root"));
            }
            // The deepest directory that exists decides, with its symlinks
            // followed; what is made below it is made inside it.
            let absolute = std::path::absolute(&parent).map_err(|e| format!("{location}: {e}"))?;
            let mut existing = absolute.as_path();
            while !existing.exists() {
                existing = existing.parent().ok_or_else(outside)?;
            }
            let canonical = existing
                .canonicalize()
                .map_err(|e| format!("{location}: {e}"))?;
            if !canonical.starts_with(root) {
                return Err(outside());
            }
            let rest = absolute.strip_prefix(existing).unwrap_or(Path::new(""));
            parent = canonical.join(rest);
        }
        if create {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(&parent)
                .map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let mut target = parent.join(name);
        let Ok(metadata) = std::fs::symlink_metadata(&target) else {
            return Ok((target, false));
        };
        if metadata.file_type().is_symlink() {
            target = target
                .canonicalize()
                .map_err(|_| format!("{location} is a symlink that leads nowhere"))?;
            if site
                .root
                .as_ref()
                .is_some_and(|root| !target.starts_with(root))
            {
                return Err(outside());
            }
        }
        if !target.is_file() {
            return Err(format!("{location} is not a regular file"));
        }
        Ok((target, true))
    }

    fn read(path: &Path, exists: bool) -> Result<Vec<u8>, String> {
        if !exists {
            return Ok(Vec::new());
        }
        std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Replaces a file in one step. A new file is readable by its owner only;
    /// an existing one keeps its permissions.
    fn write(path: &Path, exists: bool, bytes: &[u8]) -> Result<(), String> {
        let error = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut name = OsString::from(".");
        name.push(path.file_name().unwrap_or_default());
        name.push(".honeyhook-tmp");
        let temporary = path.with_file_name(name);
        let mut options = std::fs::OpenOptions::new();
        // `create_new` refuses a temporary file someone else put there, symlink included.
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|e| {
            format!(
                "{}: {e} (a leftover temporary file? remove it and run again)",
                temporary.display()
            )
        })?;
        let written = (|| {
            if exists {
                file.set_permissions(std::fs::metadata(path)?.permissions())?;
            }
            std::io::Write::write_all(&mut file, bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        written.map_err(error)
    }

    pub(super) fn plant(
        site: &Site,
        placement: &Placement,
        token: &Token,
    ) -> Result<Planted, String> {
        let line = line(placement, token)?;
        let (path, exists) = resolve(site, &placement.location, true)?;
        let content = read(&path, exists)?;
        if token.occurs_in(&content) {
            return Ok(Planted::Already);
        }
        append(placement, &path, exists, content, &line)
    }

    fn append(
        placement: &Placement,
        path: &Path,
        exists: bool,
        mut content: Vec<u8>,
        line: &[u8],
    ) -> Result<Planted, String> {
        let format = format_of(placement)?;
        if format != Format::Raw && (structured(path) || structured(Path::new(&placement.location)))
        {
            return Err(
                "a line of the form NAME=VALUE would break a .json, .yaml, .yml, .toml or .xml file: plant in another file, or use `format` raw and a file whose format takes a bare line"
                    .into(),
            );
        }
        if format == Format::Value {
            // A decoy must not shadow, or be shadowed by, a setting that is in use.
            let key = key(placement)?;
            if content.split(|b| *b == b'\n').any(|line| sets(line, &key)) {
                return Err(format!(
                    "the file already sets {key}; give the placement another `key`"
                ));
            }
        }
        // The file's own line ending, judged by its first line.
        let first_break = content.iter().position(|b| *b == b'\n');
        let ending: &[u8] = match first_break {
            Some(at) if at > 0 && content[at - 1] == b'\r' => b"\r\n",
            _ => b"\n",
        };
        if !content.is_empty() && !content.ends_with(b"\n") {
            content.extend_from_slice(ending);
        }
        content.extend_from_slice(line);
        content.extend_from_slice(ending);
        write(path, exists, &content)?;
        Ok(Planted::New)
    }

    /// Whether a line of a dotenv file assigns `key`.
    fn sets(line: &[u8], key: &str) -> bool {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_start();
        let line = line.strip_prefix("export ").unwrap_or(line);
        line.split_once('=')
            .is_some_and(|(name, _)| name.trim() == key)
    }

    pub(super) fn replace(
        site: &Site,
        placement: &Placement,
        old: &Token,
        new: &Token,
    ) -> Result<Planted, String> {
        let line = line(placement, new)?;
        let (path, exists) = resolve(site, &placement.location, true)?;
        let content = read(&path, exists)?;
        if new.occurs_in(&content) {
            return Ok(Planted::Already);
        }
        if !old.occurs_in(&content) {
            return append(placement, &path, exists, content, &line);
        }
        // The new token goes exactly where the old one was, whatever the
        // file's format, and the rest of the file is untouched.
        let (old, new) = (old.as_bytes(), new.as_bytes());
        let mut replaced = Vec::with_capacity(content.len());
        let mut rest = content.as_slice();
        while let Some(at) = rest.windows(old.len()).position(|window| window == old) {
            replaced.extend_from_slice(&rest[..at]);
            replaced.extend_from_slice(new);
            rest = &rest[at + old.len()..];
        }
        replaced.extend_from_slice(rest);
        write(&path, exists, &replaced)?;
        Ok(Planted::New)
    }

    pub(super) fn remove(
        site: &Site,
        placement: &Placement,
        token: &Token,
    ) -> Result<Removed, String> {
        let (path, exists) = resolve(site, &placement.location, false)?;
        let content = read(&path, exists)?;
        if !token.occurs_in(&content) {
            return Ok(Removed::NotThere);
        }
        // Only a line the planter would have written is removed whole.
        let planted = line(placement, token)?;
        let is_planted = |line: &[u8]| {
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            match format_of(placement) {
                Ok(Format::KeyName) => {
                    line.starts_with(token.as_bytes())
                        && line.get(token.as_bytes().len()) == Some(&b'=')
                }
                _ => line == planted,
            }
        };
        let kept: Vec<u8> = content
            .split_inclusive(|b| *b == b'\n')
            .filter(|line| !is_planted(line))
            .flatten()
            .copied()
            .collect();
        if kept.len() == content.len() {
            return Ok(Removed::Left(
                "the token is in the file, but not on a line the planter wrote: remove it by hand"
                    .into(),
            ));
        }
        // The file stays even when nothing is left in it: it may have been
        // there, empty, before the token was planted, and nothing records
        // which.
        write(&path, exists, &kept)?;
        if token.occurs_in(&kept) {
            return Ok(Removed::Left(
                "the token is still in the file on a line the planter did not write: remove it by hand"
                    .into(),
            ));
        }
        Ok(Removed::Gone)
    }
}

/// Whether a token can be a variable name or the key of a Secret.
fn usable_as_name(token: &Token) -> bool {
    token
        .as_bytes()
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
}

/// What a child process printed, as far as it has been read.
type Printed = Arc<Mutex<Vec<u8>>>;

/// Reads a stream on a thread of its own. The receiver hears when the stream
/// has ended; what was read up to any moment is in the buffer.
fn collect(stream: Option<impl Read + Send + 'static>) -> (Printed, mpsc::Receiver<()>) {
    let printed = Printed::default();
    let (ended, wait) = mpsc::channel();
    if let Some(mut stream) = stream {
        let printed = Arc::clone(&printed);
        std::thread::spawn(move || {
            let mut buffer = [0u8; 8192];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if let Ok(mut printed) = printed.lock() {
                            printed.extend_from_slice(&buffer[..read]);
                        }
                    }
                }
            }
            let _ = ended.send(());
        });
    }
    (printed, wait)
}

/// How long the output of a child that has exited is waited for. It is there
/// at once unless a process the child left behind still holds the pipe.
const OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// Runs a program with `input` on its standard input and nothing of ours in
/// its arguments. Returns whether it exited with 0 and, when `capture`, what
/// it printed; otherwise it prints to nowhere.
///
/// The program is given until `timeout` and then killed. Nothing here waits
/// for a pipe to close: a process the program leaves running, holding its
/// output, delays the result by [`OUTPUT_GRACE`] at most.
pub(crate) fn run(
    mut command: Command,
    input: &[u8],
    capture: bool,
    timeout: Duration,
) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = || {
        if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        }
    };
    command
        .stdin(Stdio::piped())
        .stdout(output())
        .stderr(output());
    let mut tries = 0;
    let mut child = loop {
        match command.spawn() {
            Ok(child) => break child,
            // A script that was only just written can still be open for
            // writing somewhere for a moment; that passes.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("could not run {program}: {e}")),
        }
    };
    let deadline = Instant::now() + timeout;
    if let Some(mut stdin) = child.stdin.take() {
        // On a thread, so that a program that does not read cannot block us.
        // One that exits without reading its input is judged by its exit
        // status, not by the broken pipe.
        let input = input.to_vec();
        std::thread::spawn(move || {
            let _ = std::io::Write::write_all(&mut stdin, &input);
        });
    }
    let (stdout, stdout_ended) = collect(child.stdout.take());
    let (stderr, stderr_ended) = collect(child.stderr.take());

    let mut pause = Duration::from_millis(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{program} did not finish within {} seconds and was stopped",
                    timeout.as_secs()
                ));
            }
            Ok(None) => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("could not run {program}: {e}")),
        }
    };
    let grace = Instant::now() + OUTPUT_GRACE;
    for ended in [stdout_ended, stderr_ended] {
        // An error means the stream ended (or was never there): no wait.
        let _ = ended.recv_timeout(grace.saturating_duration_since(Instant::now()));
    }
    let take = |printed: Printed| {
        printed
            .lock()
            .map(|mut printed| std::mem::take(&mut *printed))
            .unwrap_or_default()
    };
    Ok((status.success(), take(stdout), take(stderr)))
}

/// The `kubernetes` planter.
mod kube {
    use super::*;

    /// A Secret as it is in the cluster: its `data`, and whether it carries
    /// the decoy label.
    type Stored = (Map<String, Value>, bool);

    /// A placement, checked: the Secret, the key and what is stored under it.
    struct Target<'a> {
        site: &'a Site,
        namespace: &'a str,
        name: &'a str,
        /// The key for `format` value.
        key: &'a str,
        format: Format,
        /// The value for `format` key-name.
        value: &'a str,
    }

    impl<'a> Target<'a> {
        fn new(site: &'a Site, placement: &'a Placement) -> Result<Self, String> {
            // Names are checked so that none can be read as an option of kubectl.
            let dns = |text: &str| {
                !text.is_empty()
                    && text.len() <= 253
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
                    && text.starts_with(|c: char| c.is_ascii_alphanumeric())
            };
            let (namespace, name) = placement
                .location
                .split_once('/')
                .filter(|(namespace, name)| dns(namespace) && dns(name))
                .ok_or("a kubernetes location is <namespace>/<secret name>, in lower case")?;
            let key = placement.key.as_deref().unwrap_or(&placement.id);
            let valid = !key.is_empty()
                && key.len() <= 253
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
            if !valid {
                return Err("`key` must be letters, digits, `_`, `.` or `-`".into());
            }
            Ok(Target {
                site,
                namespace,
                name,
                key,
                format: format_of(placement)?,
                value: placement.value.as_deref().unwrap_or(""),
            })
        }

        /// The key and value that hold `token` in the Secret's `data`.
        fn pair(&self, token: &Token) -> Result<(String, String), String> {
            match self.format {
                Format::KeyName if !usable_as_name(token) => Err(
                    "this token has characters a key name cannot hold; use `format` value".into(),
                ),
                Format::KeyName => Ok((token.as_str().to_string(), BASE64.encode(self.value))),
                _ => Ok((self.key.to_string(), BASE64.encode(token.as_bytes()))),
            }
        }

        /// Runs kubectl. `secret` is what must never be shown: an error
        /// message of kubectl that holds any of it is dropped.
        fn kubectl(
            &self,
            args: &[&str],
            input: &[u8],
            secret: &[&Token],
        ) -> Result<Vec<u8>, String> {
            let mut command = Command::new(&self.site.kubectl);
            command.args(args).args(["--namespace", self.namespace]);
            let (success, stdout, stderr) = run(command, input, true, self.site.timeout)?;
            if success {
                return Ok(stdout);
            }
            let stderr = String::from_utf8_lossy(&stderr);
            let mut said = stderr
                .lines()
                .find(|line| !line.trim().is_empty())
                .unwrap_or("it said nothing")
                .chars()
                .take(200)
                .collect::<String>();
            let leaks = secret.iter().any(|token| {
                stderr.contains(token.as_str()) || stderr.contains(&BASE64.encode(token.as_bytes()))
            });
            if leaks {
                said = "its message is withheld because it held token text".into();
            }
            Err(format!("kubectl {} failed: {said}", args[0]))
        }

        /// The Secret, or `None` when there is none of that name.
        fn get(&self, secret: &[&Token]) -> Result<Option<Stored>, String> {
            let stdout = self.kubectl(
                &[
                    "get",
                    "secret",
                    self.name,
                    "--ignore-not-found",
                    "--output",
                    "json",
                ],
                b"",
                secret,
            )?;
            if stdout.iter().all(u8::is_ascii_whitespace) {
                return Ok(None);
            }
            let value: Value = serde_json::from_slice(&stdout)
                .map_err(|_| "kubectl get did not print JSON".to_string())?;
            let data = value
                .get("data")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let labelled = value
                .pointer("/metadata/labels")
                .and_then(Value::as_object)
                .is_some_and(|labels| labels.contains_key(DECOY_LABEL));
            Ok(Some((data, labelled)))
        }

        /// Sets and removes keys of the Secret, making it when there is none.
        /// The change goes to kubectl on its standard input.
        fn write(
            &self,
            existing: Option<bool>,
            data: Map<String, Value>,
            secret: &[&Token],
        ) -> Result<(), String> {
            let Some(labelled) = existing else {
                let manifest = json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "type": "Opaque",
                    "metadata": {"name": self.name, "labels": {DECOY_LABEL: "true"}},
                    "data": data,
                });
                return self
                    .kubectl(
                        &["create", "--filename", "-"],
                        manifest.to_string().as_bytes(),
                        secret,
                    )
                    .map(|_| ());
            };
            let mut patch = json!({"data": data});
            if !labelled {
                patch["metadata"] = json!({"labels": {DECOY_LABEL: "partial"}});
            }
            if cfg!(not(unix)) {
                return Err(
                    "changing an existing Secret needs /dev/stdin, so a Unix system, in this version"
                        .into(),
                );
            }
            self.kubectl(
                &[
                    "patch",
                    "secret",
                    self.name,
                    "--type",
                    "merge",
                    "--patch-file",
                    "/dev/stdin",
                ],
                patch.to_string().as_bytes(),
                secret,
            )
            .map(|_| ())
        }

        /// Whether the Secret's `data` holds `token` as this placement stores it.
        fn holds(&self, data: &Map<String, Value>, token: &Token) -> bool {
            match self.format {
                Format::KeyName => data.contains_key(token.as_str()),
                _ => data
                    .get(self.key)
                    .and_then(Value::as_str)
                    .and_then(|text| BASE64.decode(text).ok())
                    .is_some_and(|bytes| bytes == token.as_bytes()),
            }
        }
    }

    /// Plants `token`, in place of `old` when rotating.
    pub(super) fn plant(
        site: &Site,
        placement: &Placement,
        old: Option<&Token>,
        token: &Token,
    ) -> Result<Planted, String> {
        let target = Target::new(site, placement)?;
        let secret: Vec<&Token> = old.into_iter().chain([token]).collect();
        let (key, value) = target.pair(token)?;
        let existing = target.get(&secret)?;
        let mut change = Map::new();
        if let Some((data, _)) = &existing {
            let has_new = target.holds(data, token);
            let old_held = old.filter(|old| target.holds(data, old));
            match (target.format, old_held) {
                // The old token is a key of its own: it goes as the new one arrives.
                (Format::KeyName, Some(old)) => {
                    change.insert(old.as_str().to_string(), Value::Null);
                }
                _ if has_new => return Ok(Planted::Already),
                (Format::KeyName, None) | (_, Some(_)) => {}
                // A decoy must not overwrite a key that is in use.
                (_, None) if data.contains_key(&key) => {
                    return Err(format!(
                        "the Secret already has a key {key} that holds something else; give the placement another `key`"
                    ));
                }
                (_, None) => {}
            }
        }
        change.insert(key, json!(value));
        target.write(existing.map(|(_, labelled)| labelled), change, &secret)?;
        Ok(Planted::New)
    }

    pub(super) fn remove(
        site: &Site,
        placement: &Placement,
        token: &Token,
    ) -> Result<Removed, String> {
        let target = Target::new(site, placement)?;
        let Some((data, _)) = target.get(&[token])? else {
            return Ok(Removed::NotThere);
        };
        if !target.holds(&data, token) {
            return Ok(Removed::NotThere);
        }
        let (key, _) = target.pair(token)?;
        let mut change = Map::new();
        change.insert(key, Value::Null);
        // The label stays as it is: other decoys may share the Secret.
        target.write(Some(true), change, &[token])?;
        Ok(Removed::Gone)
    }

    pub(super) fn presence(
        site: &Site,
        placement: &Placement,
        token: &Token,
    ) -> Result<Presence, String> {
        let target = Target::new(site, placement)?;
        Ok(match target.get(&[token])? {
            None => Presence::Missing("the Secret does not exist"),
            Some((data, _)) if target.holds(&data, token) => Presence::Present,
            Some(_) => Presence::Absent,
        })
    }
}

/// The `command` planter: the user supplies the write.
mod command {
    use super::*;

    /// Runs one of the placement's commands with the token on its input.
    /// Returns whether it exited with 0. What it prints is dropped.
    fn run_one(
        site: &Site,
        placement: &Placement,
        words: &[String],
        action: &str,
        token: &Token,
    ) -> Result<bool, String> {
        let program = Path::new(&words[0]);
        // A program named with a directory is found from the placement file,
        // like a location; a bare name is looked up on the PATH. The base is
        // absolute, so the name holds whatever the working directory is.
        let program = if program.components().count() > 1 && program.is_relative() {
            site.base.join(program)
        } else {
            program.to_path_buf()
        };
        let mut command = Command::new(program);
        command
            .args(&words[1..])
            .current_dir(&site.base)
            .env("HONEYHOOK_ID", &placement.id)
            .env("HONEYHOOK_SURFACE", &placement.surface)
            .env("HONEYHOOK_LOCATION", &placement.location)
            .env("HONEYHOOK_ACTION", action);
        if let Some(key) = &placement.key {
            command.env("HONEYHOOK_KEY", key);
        }
        run(command, token.as_bytes(), false, site.timeout).map(|(success, _, _)| success)
    }

    pub(super) fn plant(
        site: &Site,
        placement: &Placement,
        action: &str,
        token: &Token,
    ) -> Result<Planted, String> {
        if placement.command.is_empty() {
            return Err(
                "a command placement needs \"command\": [program, argument...] to do the write"
                    .into(),
            );
        }
        if !placement.check.is_empty()
            && run_one(site, placement, &placement.check, "check", token)?
        {
            return Ok(Planted::Already);
        }
        if run_one(site, placement, &placement.command, action, token)? {
            Ok(Planted::New)
        } else {
            Err("the placement's command did not exit with 0".into())
        }
    }

    pub(super) fn remove(
        site: &Site,
        placement: &Placement,
        token: &Token,
    ) -> Result<Removed, String> {
        if placement.remove.is_empty() {
            return Ok(Removed::Left(
                "the placement has no `remove` command: take the token out yourself".into(),
            ));
        }
        if run_one(site, placement, &placement.remove, "remove", token)? {
            Ok(Removed::Gone)
        } else {
            Err("the placement's `remove` command did not exit with 0".into())
        }
    }

    pub(super) fn presence(
        site: &Site,
        placement: &Placement,
        token: &Token,
    ) -> Result<Presence, String> {
        if placement.check.is_empty() {
            return Ok(Presence::Unknown("the placement has no `check` command"));
        }
        Ok(
            if run_one(site, placement, &placement.check, "check", token)? {
                Presence::Present
            } else {
                Presence::Absent
            },
        )
    }
}
