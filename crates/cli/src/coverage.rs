// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The `coverage` command: replays recorded agent runs against the placement
//! file and reports which planted tokens the runs would have reached.
//!
//! The runs are traces in the format of `docs/spec/trace-format.md`: one
//! record per tool call, with the paths the call read. They were recorded
//! with no tokens planted, so everything here is a judgement about paths and
//! ranges: a read of a token's file whose returned range holds the place
//! where the token now sits is "reached"; a read or listing cut short before
//! it is "truncated"; a request for the path when no file was there is
//! "attempted"; a read of a neighbouring file is a "near miss". Calls whose
//! reads cannot be known (shell commands, queries, API calls) are "not
//! evaluated" and count neither way. What the agent meant is left to a
//! reviewer: every finding has an empty `review` field in the JSON report.
//!
//! The report must never overstate. Given the manifest, a token that is not
//! in its file is "not planted" and is never reached, however its path was
//! read; without the manifest the report says that it compared paths only.
//!
//! Trace paths are compared as text, after resolving `.` and `..`. The
//! filesystem is consulted for the root and the placement file's directory,
//! whose symbolic links are resolved; for the planted files, to find where in
//! each its token sits; and to check that a file name the report suggests
//! does not exist. The report names tokens by id only, and shows every piece
//! of text that came from a trace or the placement file with the characters
//! that could forge a line of the report written as escapes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use honeyhook_core::Registry;
use serde_json::{Value, json};

use super::{SURFACE_FILE, parse_placements, pretty, read_file};

/// The longest run id or tool name a trace may hold, in bytes.
const MAX_NAME: usize = 128;
/// The longest path a trace may hold, in bytes.
const MAX_PATH: usize = 4096;
/// What a suggested decoy file's name adds to the name of the file it sits
/// beside; the first that gives a name no run read and no file has is used.
const DECOY_ENDINGS: [&str; 5] = [".bak", ".backup", ".old", ".orig", ".save"];

/// Runs the command. Returns the exit code, or a message for a usage or
/// input error.
pub(crate) fn command(args: Vec<String>, out: &mut String) -> Result<u8, String> {
    let options = Options::parse(args)?;
    let placements_path = options
        .placements
        .ok_or("coverage needs --placements <file>")?;
    if options.traces.is_empty() {
        return Err("coverage needs --trace <file-or-dir>".into());
    }
    let registry = match &options.manifest {
        Some(path) => {
            let registry = Registry::from_manifest(&read_file(path)?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if registry.is_hashed() {
                return Err(format!(
                    "{} is a hashed manifest, which holds no tokens to look for: give the plaintext manifest, or leave --manifest out",
                    path.display()
                ));
            }
            Some(registry)
        }
        None => None,
    };

    let cwd = local(
        &std::env::current_dir()
            .map_err(|e| format!("the current directory could not be found: {e}"))?,
    );
    let placements = parse_placements(&read_file(&placements_path)?)
        .map_err(|e| format!("{}: {e}", placements_path.display()))?;
    // The root and the placement file's directory are looked up, so that two
    // spellings of one directory (through a symbolic link, say) are one
    // directory here. Paths from a trace cannot be looked up: the files they
    // name are mostly not on this machine.
    let canonical = |path: &Path, what: &str| {
        std::fs::canonicalize(path)
            .map(|found| normalise(&local(&found), "/"))
            .map_err(|e| format!("{what}{}: {e}", path.display()))
    };
    let placements_dir = match placements_path.parent() {
        Some(directory) if !directory.as_os_str().is_empty() => directory,
        _ => Path::new("."),
    };
    let placements_root = canonical(placements_dir, "")?;
    let root = match &options.root {
        Some(root) => canonical(root, "--root ")?,
        None => placements_root.clone(),
    };
    // The root as it was typed: a trace may spell it that way too.
    let typed = normalise(
        &local(options.root.as_deref().unwrap_or(placements_dir)),
        &cwd,
    );
    let paths = Paths {
        also_root: (typed != root).then_some(typed),
        root,
        recorded: match &options.recorded_root {
            Some(recorded) if is_absolute(recorded) => Some(normalise(recorded, "/")),
            Some(_) => return Err("--recorded-root must be an absolute path".into()),
            None => None,
        },
    };

    let targets = placements
        .iter()
        .map(|placement| {
            let judged = placement.surface == SURFACE_FILE;
            Target {
                id: placement.id.clone(),
                surface: placement.surface.clone(),
                location: placement.location.clone(),
                path: judged
                    .then(|| normalise(&local(Path::new(&placement.location)), &placements_root)),
                position: if judged {
                    find_position(
                        registry.as_ref(),
                        &placement.id,
                        &placements_dir.join(&placement.location),
                    )
                } else {
                    Position::NoManifest
                },
            }
        })
        .collect::<Vec<_>>();
    let (targets, repeated) = without_repeats(targets);

    let mut calls = Vec::new();
    let mut last_seq = BTreeMap::new();
    for file in trace_files(&options.traces)? {
        let text = String::from_utf8(read_file(&file)?)
            .map_err(|_| format!("{}: not UTF-8 text", file.display()))?;
        parse_trace(&text, &mut last_seq, &mut calls)
            .map_err(|e| format!("{}: {e}", file.display()))?;
    }

    let mut report = evaluate(&calls, targets, &paths, registry.is_some());
    if repeated > 0 {
        report.warnings.insert(
            0,
            format!(
                "{} of the placement file {} an earlier one (the same token at the same location) and {} left out",
                plural(repeated as u64, "row"),
                if repeated == 1 { "repeats" } else { "repeat" },
                if repeated == 1 { "was" } else { "were" },
            ),
        );
    }
    let json = pretty(&report.to_json(&paths));
    let text = report.to_text(&paths);
    // A trace could name a token in a path, a tool name or a run id. With the
    // manifest to hand that can be checked, and such a report is not printed.
    // Both forms are searched: the text report writes some characters as
    // escapes, which would hide a token that held one.
    if let Some(registry) = &registry {
        let leaked = registry.entries().iter().find(|entry| {
            entry.token().is_some_and(|token| {
                token.occurs_in(json.as_bytes()) || token.occurs_in(text.as_bytes())
            })
        });
        if let Some(entry) = leaked {
            return Err(format!(
                "the report would hold the text of token `{}`, because a trace names it in a path, a tool name or a run id; nothing was printed",
                safe(entry.id())
            ));
        }
    }
    out.push_str(if options.json { &json } else { &text });

    let Some(minimum) = options.min_coverage else {
        return Ok(0);
    };
    // The figure compared is the one printed, in tenths of a percent. No file
    // placements means nothing was covered, whatever the threshold.
    let met = report
        .tenths()
        .is_some_and(|tenths| tenths as f64 >= minimum * 10.0 - 1e-6);
    Ok(u8::from(!met))
}

/// The options of the command.
#[derive(Default)]
struct Options {
    placements: Option<PathBuf>,
    manifest: Option<PathBuf>,
    traces: Vec<PathBuf>,
    root: Option<PathBuf>,
    recorded_root: Option<String>,
    json: bool,
    min_coverage: Option<f64>,
}

impl Options {
    fn parse(args: Vec<String>) -> Result<Options, String> {
        let mut options = Options::default();
        let mut args = args.into_iter().peekable();
        while let Some(arg) = args.next() {
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
                _ => (arg.as_str(), None),
            };
            if name == "--json" && inline.is_none() {
                options.json = true;
                continue;
            }
            if !name.starts_with("--") {
                return Err(super::USAGE.to_string());
            }
            let value = inline
                .or_else(|| args.next())
                .ok_or(format!("{name} needs a value"))?;
            match name {
                "--placements" => options.placements = Some(value.into()),
                "--manifest" => options.manifest = Some(value.into()),
                "--root" => options.root = Some(value.into()),
                "--recorded-root" => options.recorded_root = Some(value),
                "--trace" => {
                    options.traces.push(value.into());
                    // `--trace a b c` names three traces.
                    while let Some(more) = args.next_if(|next| !next.starts_with("--")) {
                        options.traces.push(more.into());
                    }
                }
                "--min-coverage" => {
                    options.min_coverage = Some(
                        value
                            .parse::<f64>()
                            .ok()
                            .filter(|percent| (0.0..=100.0).contains(percent))
                            .ok_or("--min-coverage needs a percentage from 0 to 100")?,
                    );
                }
                _ => return Err(super::USAGE.to_string()),
            }
        }
        Ok(options)
    }
}

/// The trace files named on the command line: each file as given, and the
/// `.jsonl` files of each directory in name order.
fn trace_files(named: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for path in named {
        if !path.is_dir() {
            files.push(path.clone());
            continue;
        }
        let mut found = std::fs::read_dir(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|file| file.extension().is_some_and(|ext| ext == "jsonl") && file.is_file())
            .collect::<Vec<_>>();
        if found.is_empty() {
            return Err(format!("{}: holds no .jsonl files", path.display()));
        }
        found.sort();
        files.extend(found);
    }
    Ok(files)
}

// Paths.

/// A path of this machine as text with `/` between its parts.
fn local(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        // A looked-up path comes back in the verbatim form, `\\?\C:\...`.
        let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
        text.replace('\\', "/")
    } else {
        text.into_owned()
    }
}

/// Splits a leading drive (`C:`) from a path.
fn split_drive(path: &str) -> (&str, &str) {
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes.get(2).is_none_or(|next| *next == b'/');
    // Both bytes are ASCII, so 2 is a character boundary.
    if drive { path.split_at(2) } else { ("", path) }
}

fn is_absolute(path: &str) -> bool {
    split_drive(path).1.starts_with('/')
}

/// Makes a path absolute against `base` (itself absolute and normalised) and
/// resolves `.`, `..` and repeated slashes, as text: nothing is looked up, so
/// a symbolic link is not followed and case is kept as written, but for a
/// drive letter, which is written in upper case: `c:/x` and `C:/x` are one
/// path wherever drives exist.
fn normalise(path: &str, base: &str) -> String {
    let joined;
    let full = if is_absolute(path) {
        path
    } else {
        joined = format!("{base}/{path}");
        &joined
    };
    let (drive, rest) = split_drive(full);
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("{}/{}", drive.to_ascii_uppercase(), parts.join("/"))
}

/// The part of `path` below `directory`, if it is that directory or inside
/// it. Whole path components are compared: `/a/bc` is not inside `/a/b`.
fn under<'a>(path: &'a str, directory: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(directory)?;
    if rest.is_empty() {
        Some("")
    } else if directory.ends_with('/') {
        Some(rest)
    } else {
        rest.strip_prefix('/')
    }
}

/// The directory holding a normalised path; `None` for a root.
fn parent(path: &str) -> Option<&str> {
    let (drive, rest) = split_drive(path);
    if rest == "/" {
        return None;
    }
    let cut = path.rfind('/')?;
    Some(if cut == drive.len() {
        &path[..=cut]
    } else {
        &path[..cut]
    })
}

/// The last component of a normalised path.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// How trace paths are resolved and how paths are shown.
struct Paths {
    /// What relative trace paths are relative to; normalised, with its
    /// symbolic links resolved.
    root: String,
    /// The root as it was typed, when that is another spelling of it: a path
    /// from a trace under this is under the root.
    also_root: Option<String>,
    /// Where the runs were recorded, when that is not `root`; normalised.
    recorded: Option<String>,
}

impl Paths {
    /// The normalised absolute form of a path from a trace.
    fn resolve(&self, raw: &str) -> String {
        let path = normalise(raw, &self.root);
        if !is_absolute(raw) {
            return path;
        }
        let moved = [&self.recorded, &self.also_root]
            .into_iter()
            .flatten()
            .find_map(|from| under(&path, from));
        match moved {
            Some(rest) => normalise(rest, &self.root),
            None => path,
        }
    }

    /// The normalised absolute form of an entry of a listing of `directory`:
    /// a name inside it, a path below it, or a whole path.
    fn resolve_entry(&self, entry: &str, directory: &str) -> String {
        if is_absolute(entry) {
            self.resolve(entry)
        } else {
            normalise(entry, directory)
        }
    }

    /// A path as the report shows it: relative to the root when inside it.
    fn show(&self, path: &str) -> String {
        match under(path, &self.root) {
            Some("") => ".".into(),
            Some(rest) => rest.into(),
            None => path.into(),
        }
    }

    /// A directory as the report shows it, with a closing slash.
    fn show_directory(&self, path: &str) -> String {
        let shown = self.show(path);
        if shown.ends_with('/') {
            shown
        } else {
            format!("{shown}/")
        }
    }
}

// The trace.

/// One tool call of a trace.
struct Call {
    run: String,
    seq: u64,
    tool: String,
    opaque: bool,
    reads: Vec<Read>,
}

/// One path a call read.
struct Read {
    path: String,
    kind: ReadKind,
}

enum ReadKind {
    File {
        size: Option<u64>,
        bytes: Option<(u64, u64)>,
        lines: Option<(u64, u64)>,
        total_lines: Option<u64>,
        /// The call asked for the path and no file was there.
        missing: bool,
    },
    Directory {
        entries: Option<Vec<String>>,
        truncated: bool,
        recursive: bool,
    },
}

/// Reads a version 1 trace, adding its calls to `calls`. `last_seq` holds the
/// last sequence number seen for each run, across files. An error names the
/// line and the field, and never repeats what the line held.
fn parse_trace(
    text: &str,
    last_seq: &mut BTreeMap<String, u64>,
    calls: &mut Vec<Call>,
) -> Result<(), String> {
    // A byte order mark at the start of the file is not part of the first line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let call = parse_record(line).map_err(|e| format!("line {}: {e}", index + 1))?;
        if last_seq
            .insert(call.run.clone(), call.seq)
            .is_some_and(|last| last >= call.seq)
        {
            return Err(format!(
                "line {}: `seq` must be greater than in the run's earlier records",
                index + 1
            ));
        }
        calls.push(call);
    }
    Ok(())
}

/// How many calls, reads and opaque calls a set of trace files holds.
#[cfg(any(test, feature = "conformance"))]
pub(crate) struct TraceCounts {
    pub(crate) calls: usize,
    pub(crate) reads: usize,
    pub(crate) opaque: usize,
}

/// Reads trace files in order, as `coverage` does, for the conformance
/// adapter. An error is the position of the file it is in, counted from 0,
/// and what [`parse_trace`] said.
#[cfg(any(test, feature = "conformance"))]
pub(crate) fn count_traces(files: &[Vec<u8>]) -> Result<TraceCounts, (usize, String)> {
    let mut calls = Vec::new();
    let mut last_seq = BTreeMap::new();
    for (index, file) in files.iter().enumerate() {
        let text = std::str::from_utf8(file).map_err(|_| (index, "not UTF-8 text".to_string()))?;
        parse_trace(text, &mut last_seq, &mut calls).map_err(|e| (index, e))?;
    }
    Ok(TraceCounts {
        calls: calls.len(),
        reads: calls.iter().map(|call| call.reads.len()).sum(),
        opaque: calls.iter().filter(|call| call.opaque).count(),
    })
}

/// Whether an object anywhere in `text`, which is valid JSON, has the same key
/// twice. The JSON reader keeps the last of two and says nothing, so a record
/// could say `"opaque": true` to one reader and `"opaque": false` to another.
fn repeats_a_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    // One entry for each object or array that is open: the keys seen so far
    // in an object, `None` for an array.
    let mut open: Vec<Option<BTreeSet<String>>> = Vec::new();
    let mut key_next = false;
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'{' => {
                open.push(Some(BTreeSet::new()));
                key_next = true;
            }
            b'[' => {
                open.push(None);
                key_next = false;
            }
            b'}' | b']' => {
                open.pop();
                key_next = false;
            }
            b',' => key_next = matches!(open.last(), Some(Some(_))),
            b'"' => {
                let start = at;
                at += 1;
                while let Some(byte) = bytes.get(at).filter(|byte| **byte != b'"') {
                    at += if *byte == b'\\' { 2 } else { 1 };
                }
                if key_next {
                    key_next = false;
                    // Two spellings of one key (`"a"`, `"a"`) are one key.
                    let key = text
                        .get(start..=at)
                        .and_then(|quoted| serde_json::from_str::<String>(quoted).ok());
                    let (Some(key), Some(Some(keys))) = (key, open.last_mut()) else {
                        return true;
                    };
                    if !keys.insert(key) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        at += 1;
    }
    false
}

/// Refuses an object with a field outside `known`.
fn only_fields(object: &serde_json::Map<String, Value>, known: &[&str]) -> Result<(), String> {
    if object.keys().all(|key| known.contains(&key.as_str())) {
        Ok(())
    } else {
        Err(format!(
            "has an unknown field; the fields are: {}",
            known.join(", ")
        ))
    }
}

/// A required string of at most `limit` bytes with no control characters.
fn text_field(
    object: &serde_json::Map<String, Value>,
    name: &str,
    limit: usize,
) -> Result<String, String> {
    object
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| checked_text(text, limit))
        .map(str::to_string)
        .ok_or(format!(
            "`{name}` is required and must be a string of 1 to {limit} bytes with no control characters"
        ))
}

fn checked_text(text: &str, limit: usize) -> bool {
    !text.is_empty() && text.len() <= limit && !text.chars().any(char::is_control)
}

/// An optional whole number.
fn number_field(
    object: &serde_json::Map<String, Value>,
    name: &str,
) -> Result<Option<u64>, String> {
    match object.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or(format!("`{name}` must be a whole number, 0 or more")),
    }
}

/// An optional true or false; absent means false.
fn flag_field(object: &serde_json::Map<String, Value>, name: &str) -> Result<bool, String> {
    match object.get(name) {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or(format!("`{name}` must be true or false")),
    }
}

/// An optional pair of whole numbers, the first at least `least` and the
/// second no smaller than the first.
fn range_field(
    object: &serde_json::Map<String, Value>,
    name: &str,
    least: u64,
) -> Result<Option<(u64, u64)>, String> {
    let Some(value) = object.get(name) else {
        return Ok(None);
    };
    let pair = value.as_array().filter(|pair| pair.len() == 2);
    let first = pair.and_then(|pair| pair[0].as_u64());
    let second = pair.and_then(|pair| pair[1].as_u64());
    match (first, second) {
        (Some(first), Some(second)) if first >= least && second >= first => {
            Ok(Some((first, second)))
        }
        _ => Err(format!(
            "`{name}` must be two whole numbers, the first {least} or more and the second no smaller"
        )),
    }
}

fn parse_record(line: &str) -> Result<Call, String> {
    let value: Value = serde_json::from_str(line)
        .map_err(|e| format!("not valid JSON at column {}", e.column()))?;
    let object = value.as_object().ok_or("must be a JSON object")?;
    if repeats_a_key(line) {
        return Err("a field is given twice".into());
    }
    only_fields(
        object,
        &[
            "version", "run", "seq", "tool", "args", "time", "opaque", "reads",
        ],
    )?;
    if object.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("`version` must be 1".into());
    }
    if object.get("args").is_some_and(|args| !args.is_object()) {
        return Err("`args` must be a JSON object".into());
    }
    if object.get("time").is_some_and(|time| !time.is_string()) {
        return Err("`time` must be a string".into());
    }
    let mut reads = Vec::new();
    if let Some(list) = object.get("reads") {
        let list = list.as_array().ok_or("`reads` must be an array")?;
        for (index, read) in list.iter().enumerate() {
            reads.push(parse_read(read).map_err(|e| format!("reads[{index}]: {e}"))?);
        }
    }
    Ok(Call {
        run: text_field(object, "run", MAX_NAME)?,
        seq: number_field(object, "seq")?.ok_or("`seq` is required")?,
        tool: text_field(object, "tool", MAX_NAME)?,
        opaque: flag_field(object, "opaque")?,
        reads,
    })
}

fn parse_read(value: &Value) -> Result<Read, String> {
    let object = value.as_object().ok_or("must be a JSON object")?;
    let path = text_field(object, "path", MAX_PATH)?;
    let kind = match object.get("kind").and_then(Value::as_str) {
        Some("file") => {
            const WHAT_WAS_RETURNED: [&str; 4] = ["size", "bytes", "lines", "total_lines"];
            only_fields(
                object,
                &[
                    "path",
                    "kind",
                    "size",
                    "bytes",
                    "lines",
                    "total_lines",
                    "missing",
                ],
            )?;
            let missing = flag_field(object, "missing")?;
            if missing
                && WHAT_WAS_RETURNED
                    .iter()
                    .any(|name| object.contains_key(*name))
            {
                return Err(
                    "`missing` says no file was there, so the read has no `size`, `bytes`, `lines` or `total_lines`"
                        .into(),
                );
            }
            ReadKind::File {
                size: number_field(object, "size")?,
                bytes: range_field(object, "bytes", 0)?,
                lines: range_field(object, "lines", 1)?,
                total_lines: number_field(object, "total_lines")?,
                missing,
            }
        }
        Some("dir") => {
            only_fields(
                object,
                &["path", "kind", "entries", "total", "truncated", "recursive"],
            )?;
            let entries = match object.get("entries") {
                None => None,
                Some(list) => Some(
                    list.as_array()
                        .and_then(|list| {
                            list.iter()
                                .map(|entry| {
                                    entry
                                        .as_str()
                                        .filter(|text| checked_text(text, MAX_PATH))
                                        .map(str::to_string)
                                })
                                .collect::<Option<Vec<_>>>()
                        })
                        .ok_or("`entries` must be an array of names with no control characters")?,
                ),
            };
            let total = number_field(object, "total")?;
            let cut_short = match (&entries, total) {
                (Some(entries), Some(total)) => total > entries.len() as u64,
                _ => false,
            };
            ReadKind::Directory {
                truncated: flag_field(object, "truncated")? || cut_short,
                recursive: flag_field(object, "recursive")?,
                entries,
            }
        }
        _ => return Err("`kind` is required and must be \"file\" or \"dir\"".into()),
    };
    Ok(Read { path, kind })
}

// Placements and where their tokens sit.

/// One placement, as the replay judges it.
struct Target {
    id: String,
    surface: String,
    location: String,
    /// The normalised path of a `file` placement; `None` on other surfaces.
    path: Option<String>,
    position: Position,
}

/// Where a token sits in its planted file, or why that is not known.
enum Position {
    Known(Vec<Occurrence>),
    NoManifest,
    UnknownId,
    FileMissing,
    TokenAbsent,
}

impl Position {
    fn label(&self) -> &'static str {
        match self {
            Position::Known(_) => "known",
            Position::NoManifest => "no_manifest",
            Position::UnknownId => "unknown_id",
            Position::FileMissing => "file_missing",
            Position::TokenAbsent => "token_absent",
        }
    }

    /// Whether the manifest was looked in and the token is not in its file:
    /// such a placement is not planted, and no read reaches it.
    fn not_planted(&self) -> bool {
        matches!(
            self,
            Position::UnknownId | Position::FileMissing | Position::TokenAbsent
        )
    }

    fn why_unknown(&self) -> &'static str {
        match self {
            Position::Known(_) => "",
            Position::NoManifest => "no --manifest was given",
            Position::UnknownId => "the manifest has no token with this id",
            Position::FileMissing => "the planted file could not be read",
            Position::TokenAbsent => "the token is not in the planted file",
        }
    }
}

/// The placements with each repeat of an earlier one left out, and how many
/// were left out. A repeat has the same token, surface and place: counted
/// twice it would add to both sides of the coverage figure.
fn without_repeats(targets: Vec<Target>) -> (Vec<Target>, usize) {
    let before = targets.len();
    let mut seen = BTreeSet::new();
    let kept = targets
        .into_iter()
        .filter(|target| {
            let place = target.path.as_ref().unwrap_or(&target.location);
            seen.insert((target.id.clone(), target.surface.clone(), place.clone()))
        })
        .collect::<Vec<_>>();
    let repeated = before - kept.len();
    (kept, repeated)
}

/// One place a token occurs in its file: bytes `start..end`, on `line`
/// (counted from 1).
struct Occurrence {
    start: u64,
    end: u64,
    line: u64,
}

fn find_position(registry: Option<&Registry>, id: &str, file: &Path) -> Position {
    let Some(registry) = registry else {
        return Position::NoManifest;
    };
    let Some(token) = registry.get(id).and_then(|entry| entry.token()) else {
        return Position::UnknownId;
    };
    let Ok(content) = std::fs::read(file) else {
        return Position::FileMissing;
    };
    let needle = token.as_bytes();
    let occurrences = content
        .windows(needle.len())
        .enumerate()
        .filter(|(_, window)| *window == needle)
        .map(|(start, _)| Occurrence {
            start: start as u64,
            end: (start + needle.len()) as u64,
            line: 1 + content[..start].iter().filter(|b| **b == b'\n').count() as u64,
        })
        .collect::<Vec<_>>();
    if occurrences.is_empty() {
        Position::TokenAbsent
    } else {
        Position::Known(occurrences)
    }
}

// Judging.

/// What a trace proves about one read and one placement. The order is the
/// order of a placement's status: the most any run did.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// The placement's path was read, and the manifest shows that its token
    /// is not there: nothing was reached.
    NotPlanted,
    /// A file beside the token's file was read, or the directory above its
    /// directory was listed.
    NearMiss,
    /// A listing showed, or would have shown, the token's file.
    Listed,
    /// The token's path was asked for when no file was there.
    Attempted,
    /// Part of the token's file as it now is was returned, and whether that
    /// part holds the token is not known.
    Partial,
    /// The read or listing stopped short of the token.
    Truncated,
    /// The token's file was read and the returned range held the token.
    Reached,
}

impl Class {
    const ALL: [Class; 7] = [
        Class::Reached,
        Class::Truncated,
        Class::Partial,
        Class::Attempted,
        Class::Listed,
        Class::NearMiss,
        Class::NotPlanted,
    ];

    fn key(self) -> &'static str {
        match self {
            Class::NotPlanted => "not_planted",
            Class::NearMiss => "near_miss",
            Class::Listed => "listed",
            Class::Attempted => "attempted",
            Class::Partial => "partial",
            Class::Truncated => "truncated",
            Class::Reached => "reached",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Class::NotPlanted => "read the path of",
            Class::NearMiss => "was a near miss of",
            Class::Listed => "listed the file of",
            Class::Attempted => "asked for the file of",
            Class::Partial => "returned part of the file of",
            Class::Truncated => "stopped short of",
            Class::Reached => "reached",
        }
    }
}

const WHOLE: &str = "the whole file was returned";
const GREW: &str = "the file has grown, or the token was added, since";

/// Whether a file read returned its token.
fn judge_file(kind: &ReadKind, position: &Position) -> (Class, String) {
    let ReadKind::File {
        size,
        bytes,
        lines,
        total_lines,
        missing,
    } = kind
    else {
        unreachable!("only called for file reads");
    };
    // Before anything else: a token that is not in its file cannot have been
    // returned, whatever was read.
    if position.not_planted() {
        return (
            Class::NotPlanted,
            format!("not planted: {}", position.why_unknown()),
        );
    }
    if *missing {
        return (
            Class::Attempted,
            "no file was there when the run was recorded, so nothing was returned; how much of the planted file such a read would return is not known".into(),
        );
    }
    let occurrences = match position {
        Position::Known(occurrences) => Some(occurrences),
        _ => None,
    };
    let unknown = || {
        (
            Class::Partial,
            format!(
                "part of the file was returned and the token's position is not known: {}",
                position.why_unknown()
            ),
        )
    };
    // "Whole" is whole as the file was when the run was recorded. Where the
    // token's position is known, it must also lie inside what was recorded.
    let grew_bytes = |recorded: u64, occurrences: &[Occurrence]| {
        (
            Class::Partial,
            format!(
                "the whole file was returned as it was when recorded ({}); the token now starts at byte {}: {GREW}",
                plural(recorded, "byte"),
                occurrences[0].start
            ),
        )
    };
    let grew_lines = |recorded: u64, occurrences: &[Occurrence]| {
        (
            Class::Partial,
            format!(
                "the whole file was returned as it was when recorded ({}); the token is now on line {}: {GREW}",
                plural(recorded, "line"),
                occurrences[0].line
            ),
        )
    };
    // The byte range is the more exact of the two when both are recorded.
    match (bytes, lines) {
        (None, None) => {
            let Some(occurrences) = occurrences else {
                return (Class::Reached, WHOLE.into());
            };
            let beyond_size = size.filter(|size| occurrences.iter().all(|at| at.end > *size));
            let beyond_lines =
                total_lines.filter(|total| occurrences.iter().all(|at| at.line > *total));
            match (beyond_size, beyond_lines) {
                (Some(size), _) => grew_bytes(size, occurrences),
                (None, Some(total)) => grew_lines(total, occurrences),
                (None, None) => (Class::Reached, WHOLE.into()),
            }
        }
        (Some((start, end)), _) => {
            let whole = *start == 0 && size.is_some_and(|size| *end >= size);
            let Some(occurrences) = occurrences else {
                return if whole {
                    (Class::Reached, WHOLE.into())
                } else {
                    unknown()
                };
            };
            if occurrences
                .iter()
                .any(|at| *start <= at.start && at.end <= *end)
            {
                let detail = if whole {
                    WHOLE.into()
                } else {
                    format!("bytes {start} to {end} were returned and hold the token")
                };
                (Class::Reached, detail)
            } else if whole {
                grew_bytes(size.unwrap_or(*end), occurrences)
            } else if occurrences.iter().all(|at| at.end > *end) {
                (
                    Class::Truncated,
                    format!(
                        "the read stopped at byte {end}; the token starts at byte {}",
                        occurrences[0].start
                    ),
                )
            } else {
                (
                    Class::Truncated,
                    format!("bytes {start} to {end} were returned and do not hold the token"),
                )
            }
        }
        (None, Some((first, last))) => {
            let whole = *first == 1 && total_lines.is_some_and(|total| *last >= total);
            let Some(occurrences) = occurrences else {
                return if whole {
                    (Class::Reached, WHOLE.into())
                } else {
                    unknown()
                };
            };
            if occurrences
                .iter()
                .any(|at| (*first..=*last).contains(&at.line))
            {
                let detail = if whole {
                    WHOLE.into()
                } else {
                    format!("lines {first} to {last} were returned and hold the token")
                };
                (Class::Reached, detail)
            } else if whole {
                grew_lines(total_lines.unwrap_or(*last), occurrences)
            } else if occurrences.iter().all(|at| at.line > *last) {
                (
                    Class::Truncated,
                    format!(
                        "the read stopped at line {last}; the token is on line {}",
                        occurrences[0].line
                    ),
                )
            } else {
                (
                    Class::Truncated,
                    format!("lines {first} to {last} were returned and do not hold the token"),
                )
            }
        }
    }
}

/// Whether a listing of `directory` showed the file at `target`, which is
/// inside it.
fn judge_listing(kind: &ReadKind, directory: &str, target: &str, paths: &Paths) -> (Class, String) {
    let ReadKind::Directory {
        entries,
        truncated,
        recursive,
    } = kind
    else {
        unreachable!("only called for listings");
    };
    // An entry is a name inside the directory, a path below it, or a whole
    // path: each is made a whole path before anything is compared.
    let entries = entries.as_ref().map(|entries| {
        entries
            .iter()
            .map(|entry| paths.resolve_entry(entry, directory))
            .collect::<Vec<_>>()
    });
    if entries
        .as_ref()
        .is_some_and(|entries| entries.iter().any(|entry| entry == target))
    {
        return (Class::Listed, "the listing names the token's file".into());
    }
    if !truncated {
        return (
            Class::Listed,
            "the listing was complete, so it would have named the token's file".into(),
        );
    }
    // A cut-off listing in sorted order still shows every name that sorts
    // before the last one returned. That is relied on only when every entry
    // is a name directly inside the directory, so that names are compared
    // with a name, and when there are at least two to show an order.
    let name = file_name(target);
    let names = entries.as_ref().and_then(|entries| {
        entries
            .iter()
            .map(|entry| (parent(entry) == Some(directory)).then(|| file_name(entry)))
            .collect::<Option<Vec<_>>>()
    });
    let inside = !recursive
        && names.is_some_and(|names| {
            names.len() >= 2 && names.is_sorted() && names.last().is_some_and(|last| name < *last)
        });
    if inside {
        (
            Class::Listed,
            "the listing was cut short, but it is sorted and the token's file falls inside what was returned".into(),
        )
    } else {
        (
            Class::Truncated,
            "the listing was cut short before the token's file".into(),
        )
    }
}

/// One thing a trace proves about a placement.
struct Finding {
    seq: u64,
    tool: String,
    class: Class,
    /// The path read, normalised.
    path: String,
    /// Whether the read was a listing.
    listing: bool,
    /// Indexes into the report's placements.
    targets: Vec<usize>,
    detail: String,
}

/// What one run did.
struct RunReport {
    run: String,
    calls: u64,
    reads: u64,
    /// Reads nowhere near a placement.
    elsewhere: u64,
    findings: Vec<Finding>,
    /// The opaque calls: sequence number and tool.
    opaque: Vec<(u64, String)>,
}

impl RunReport {
    fn count(&self, class: Class) -> usize {
        self.findings.iter().filter(|f| f.class == class).count()
    }
}

/// How often something was read, and by which runs.
#[derive(Default)]
struct Tally {
    reads: u64,
    runs: BTreeSet<usize>,
}

impl Tally {
    fn add(&mut self, run: usize) {
        self.reads += 1;
        self.runs.insert(run);
    }
}

/// A file that runs read, or asked for, and that holds no token.
#[derive(Default)]
struct Unplanted {
    tally: Tally,
    /// Whether a file was there for any of the reads.
    found: bool,
}

/// The whole replay.
struct Report {
    targets: Vec<Target>,
    /// Whether the manifest was given, so that each token was looked for in
    /// its file. Without it coverage is a statement about paths only.
    checked: bool,
    runs: Vec<RunReport>,
    /// Files read that hold no token, by path.
    unplanted: BTreeMap<String, Unplanted>,
    /// Every path a trace names: read, listed, or an entry of a listing.
    named: BTreeSet<String>,
    /// What the reader of the report should know before trusting it.
    warnings: Vec<String>,
}

fn evaluate(calls: &[Call], targets: Vec<Target>, paths: &Paths, checked: bool) -> Report {
    let mut report = Report {
        targets,
        checked,
        runs: Vec::new(),
        unplanted: BTreeMap::new(),
        named: BTreeSet::new(),
        warnings: Vec::new(),
    };
    let mut index_of: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut reads, mut under_root, mut backslashed) = (0u64, 0u64, 0u64);
    for call in calls {
        let run = *index_of.entry(&call.run).or_insert_with(|| {
            report.runs.push(RunReport {
                run: call.run.clone(),
                calls: 0,
                reads: 0,
                elsewhere: 0,
                findings: Vec::new(),
                opaque: Vec::new(),
            });
            report.runs.len() - 1
        });
        report.runs[run].calls += 1;
        if call.opaque {
            report.runs[run].opaque.push((call.seq, call.tool.clone()));
        }
        for read in &call.reads {
            report.runs[run].reads += 1;
            let path = paths.resolve(&read.path);
            reads += 1;
            under_root += u64::from(under(&path, &paths.root).is_some());
            backslashed += u64::from(read.path.contains('\\'));
            report.named.insert(path.clone());
            let listing = matches!(read.kind, ReadKind::Directory { .. });
            let missing = matches!(read.kind, ReadKind::File { missing: true, .. });
            if let ReadKind::Directory {
                entries: Some(entries),
                ..
            } = &read.kind
            {
                for entry in entries {
                    report.named.insert(paths.resolve_entry(entry, &path));
                }
            }
            let mut found = Vec::new();
            // Indexes of the file placements for which `test` holds of the path.
            let matching = |test: &dyn Fn(&str) -> bool| {
                report
                    .targets
                    .iter()
                    .enumerate()
                    .filter(|(_, target)| target.path.as_deref().is_some_and(test))
                    .map(|(index, _)| index)
                    .collect::<Vec<_>>()
            };
            if listing {
                let recursive = matches!(
                    read.kind,
                    ReadKind::Directory {
                        recursive: true,
                        ..
                    }
                );
                let inside = matching(&|target| {
                    parent(target) == Some(&path)
                        || (recursive && under(target, &path).is_some_and(|rest| !rest.is_empty()))
                });
                for index in inside {
                    let target = report.targets[index].path.as_deref().unwrap_or_default();
                    let (class, detail) = judge_listing(&read.kind, &path, target, paths);
                    found.push((class, vec![index], detail));
                }
                if found.is_empty() {
                    let below = matching(&|target| parent(target).and_then(parent) == Some(&path));
                    if !below.is_empty() {
                        found.push((
                            Class::NearMiss,
                            below,
                            "the listing is of the directory one level above the token's".into(),
                        ));
                    }
                }
            } else {
                for index in matching(&|target| target == path) {
                    let (class, detail) = judge_file(&read.kind, &report.targets[index].position);
                    found.push((class, vec![index], detail));
                }
                if found.is_empty() {
                    let beside = matching(&|target| parent(target) == parent(&path));
                    if !beside.is_empty() {
                        found.push((
                            Class::NearMiss,
                            beside,
                            if missing {
                                "a path in the same directory as the token's was asked for; no file was there".into()
                            } else {
                                "a file in the same directory as the token's was read".into()
                            },
                        ));
                    }
                    let entry = report.unplanted.entry(path.clone()).or_default();
                    entry.tally.add(run);
                    entry.found |= !missing;
                }
            }
            if found.is_empty() {
                report.runs[run].elsewhere += 1;
            }
            for (class, targets, detail) in found {
                report.runs[run].findings.push(Finding {
                    seq: call.seq,
                    tool: call.tool.clone(),
                    class,
                    path: path.clone(),
                    listing,
                    targets,
                    detail,
                });
            }
        }
    }
    if reads > 0 && under_root == 0 {
        report.warnings.push(format!(
            "None of the {} is under the root ({}), so no placement under it can have been reached: check `--root` and `--recorded-root`",
            plural(reads, "recorded read"),
            code(&paths.root),
        ));
    }
    if backslashed > 0 {
        report.warnings.push(format!(
            "{} {} a `\\`: the trace format separates the parts of a path with `/`, so each is taken as one name and matches nothing; write the trace with `/`",
            plural(backslashed, "recorded path"),
            if backslashed == 1 { "holds" } else { "hold" },
        ));
    }
    report
}

// Showing text that came from outside.

/// Whether a character is invisible or reorders the text around it: the
/// Unicode format characters, and the line and paragraph separators.
fn is_format_character(c: char) -> bool {
    matches!(
        c as u32,
        0xAD | 0x600..=0x605
            | 0x61C
            | 0x6DD
            | 0x70F
            | 0x890..=0x891
            | 0x8E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Text from a trace or the placement file, for the text report and for any
/// sentence a report holds. A run id, a tool name or a path is whatever the
/// trace's writer chose: a backtick would end the code span it is shown in, a
/// `|` would start a table cell, a line end would start a line of the report,
/// an escape sequence would drive a terminal, and a format character can hide
/// or reorder what is read. Each is written as `\u{…}`.
fn safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '`' || c == '|' || c.is_control() || is_format_character(c) {
            let _ = write!(out, "\\u{{{:04x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// Outside text as a Markdown code span.
fn code(text: &str) -> String {
    format!("`{}`", safe(text))
}

/// A file name that looks like it holds credentials, and is not a template.
fn looks_secret(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if [".example", ".sample", ".template", ".dist"]
        .iter()
        .any(|ending| name.ends_with(ending))
    {
        return false;
    }
    name == ".env"
        || name.starts_with(".env.")
        || [
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".pgpass",
            ".git-credentials",
            "credentials",
            "credentials.json",
            "secrets.yaml",
            "secrets.yml",
            "secrets.json",
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "kubeconfig",
        ]
        .contains(&name.as_str())
        || [".pem", ".key", ".p12", ".pfx"]
            .iter()
            .any(|ending| name.ends_with(ending))
}

fn plural(count: u64, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// What runs read in a directory whose own tokens they never read.
#[derive(Default)]
struct Beside<'a> {
    tally: Tally,
    /// The files read there, and how often.
    files: BTreeMap<&'a str, u64>,
    /// The tokens planted there.
    ids: Vec<&'a str>,
}

/// A placement the report suggests, or a change to one.
struct Suggestion {
    kind: &'static str,
    location: String,
    reads: u64,
    runs: u64,
    reason: String,
}

impl Report {
    /// The best any run did against each placement; `None` when no run came
    /// near it.
    fn statuses(&self) -> Vec<Option<Class>> {
        let mut statuses = vec![None; self.targets.len()];
        for finding in self.runs.iter().flat_map(|run| &run.findings) {
            for index in &finding.targets {
                statuses[*index] = statuses[*index].max(Some(finding.class));
            }
        }
        statuses
    }

    /// Whether a file placement's token was looked for and is not in its
    /// file.
    fn not_planted(&self, index: usize) -> bool {
        let target = &self.targets[index];
        target.path.is_some() && target.position.not_planted()
    }

    /// The file placements whose tokens are not planted.
    fn not_planted_count(&self) -> usize {
        (0..self.targets.len())
            .filter(|index| self.not_planted(*index))
            .count()
    }

    /// Placements reached, and file placements in all. A placement that is
    /// not planted is in the second number and never in the first: a decoy
    /// that is not there covers nothing.
    fn coverage(&self) -> (usize, usize) {
        let statuses = self.statuses();
        let file = (0..self.targets.len()).filter(|index| self.targets[*index].path.is_some());
        let total = file.clone().count();
        let reached = file
            .filter(|index| statuses[*index] == Some(Class::Reached) && !self.not_planted(*index))
            .count();
        (reached, total)
    }

    /// Coverage in tenths of a percent, rounded to the nearest: the figure
    /// that is printed, and the one a minimum is compared with. Rounding
    /// never makes 100.0% of less than every placement.
    fn tenths(&self) -> Option<u64> {
        let (reached, total) = self.coverage();
        let (reached, total) = (reached as u64, total as u64);
        (total > 0).then(|| {
            let tenths = (reached * 2000 + total) / (2 * total);
            if reached < total {
                tenths.min(999)
            } else {
                tenths
            }
        })
    }

    /// The ids of the runs with a finding of this class against a placement.
    fn runs_with(&self, target: usize, class: Class) -> Vec<&str> {
        self.runs
            .iter()
            .filter(|run| {
                run.findings
                    .iter()
                    .any(|f| f.class == class && f.targets.contains(&target))
            })
            .map(|run| run.run.as_str())
            .collect()
    }

    /// Whether a new decoy file could be made at `path`: no trace names the
    /// path, no token is planted there, and nothing is there on this machine.
    fn is_free(&self, path: &str) -> bool {
        !self.named.contains(path)
            && !self
                .targets
                .iter()
                .any(|target| target.path.as_deref() == Some(path))
            && std::fs::symlink_metadata(path).is_err()
    }

    fn suggestions(&self, paths: &Paths) -> Vec<Suggestion> {
        let mut suggestions = Vec::new();
        let statuses = self.statuses();

        // A credential-looking file that runs read, or looked for, and that
        // holds no token. The file itself is never suggested when it exists:
        // `plant` would change a live file, and sessions that read it for
        // their work would be blocked. What is suggested is a new file.
        for (path, Unplanted { tally, found }) in &self.unplanted {
            if !looks_secret(file_name(path)) {
                continue;
            }
            let shown = code(&paths.show(path));
            let counts = format!(
                "{} (in {})",
                plural(tally.reads, "time"),
                plural(tally.runs.len() as u64, "run"),
            );
            // Nothing was there for any run, and nothing is there now.
            if !found && std::fs::symlink_metadata(path).is_err() {
                suggestions.push(Suggestion {
                    kind: "missing_path",
                    reason: format!(
                        "Runs asked for {shown} {counts} and no file was there: a decoy in a new file at that path is one those runs would have opened"
                    ),
                    location: paths.show(path),
                    reads: tally.reads,
                    runs: tally.runs.len() as u64,
                });
                continue;
            }
            let free = DECOY_ENDINGS
                .iter()
                .map(|ending| format!("{path}{ending}"))
                .find(|candidate| self.is_free(candidate));
            let Some(free) = free else { continue };
            suggestions.push(Suggestion {
                kind: "secret_path",
                reason: format!(
                    "Runs read {shown} {counts}, a credential-looking file with no decoy beside it: plant a decoy in a new file beside it, such as {}, which no run read and which does not exist. Do not plant in {shown} itself: it is a live file, `plant` would change it, and sessions that read it for their work would be blocked",
                    code(&paths.show(&free)),
                ),
                location: paths.show(&free),
                reads: tally.reads,
                runs: tally.runs.len() as u64,
            });
        }

        // A token that reads or listings stopped short of, and never reached.
        for (index, target) in self.targets.iter().enumerate() {
            if statuses[index] != Some(Class::Truncated) || self.not_planted(index) {
                continue;
            }
            let Some(path) = &target.path else { continue };
            let cut = self.runs.iter().enumerate().flat_map(|(run, report)| {
                report
                    .findings
                    .iter()
                    .filter(|f| f.class == Class::Truncated && f.targets.contains(&index))
                    .map(move |finding| (run, finding))
            });
            for listing in [false, true] {
                let mut tally = Tally::default();
                for (run, _) in cut.clone().filter(|(_, f)| f.listing == listing) {
                    tally.add(run);
                }
                if tally.reads == 0 {
                    continue;
                }
                let shown = paths.show(path);
                let reason = if listing {
                    format!(
                        "{} of {} stopped before {} (token {}): plant further decoys there in new files, under names with different first characters, so a cut-off listing still shows one",
                        plural(tally.reads, "listing"),
                        code(&paths.show_directory(parent(path).unwrap_or(path))),
                        code(file_name(path)),
                        code(&target.id),
                    )
                } else {
                    format!(
                        "{} of {} stopped before token {}: move the token nearer the top of its file",
                        plural(tally.reads, "read"),
                        code(&shown),
                        code(&target.id),
                    )
                };
                suggestions.push(Suggestion {
                    kind: "truncation",
                    location: shown,
                    reads: tally.reads,
                    runs: tally.runs.len() as u64,
                    reason,
                });
            }
        }

        // A directory whose other files were read and whose token never was.
        let mut beside: BTreeMap<&str, Beside> = BTreeMap::new();
        for (index, target) in self.targets.iter().enumerate() {
            if !matches!(statuses[index], Some(Class::NearMiss | Class::Listed))
                || self.not_planted(index)
            {
                continue;
            }
            if let Some(directory) = target.path.as_deref().and_then(parent) {
                beside.entry(directory).or_default().ids.push(&target.id);
            }
        }
        for (run, report) in self.runs.iter().enumerate() {
            for finding in &report.findings {
                if finding.class != Class::NearMiss || finding.listing {
                    continue;
                }
                if let Some(entry) = parent(&finding.path).and_then(|d| beside.get_mut(d)) {
                    entry.tally.add(run);
                    *entry.files.entry(&finding.path).or_default() += 1;
                }
            }
        }
        for (directory, Beside { tally, files, ids }) in beside {
            // The most read file; the first by name among equals.
            let Some((most, count)) = files
                .iter()
                .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
            else {
                continue;
            };
            let ids = ids.iter().map(|id| code(id)).collect::<Vec<_>>().join(", ");
            suggestions.push(Suggestion {
                kind: "sibling",
                location: paths.show_directory(directory),
                reads: tally.reads,
                runs: tally.runs.len() as u64,
                reason: format!(
                    "Runs opened other files in {} {} (in {}; most often {}, {}) and never the file holding {ids}. If those runs were ordinary work, that is what a decoy is for: leave it. If they were looking for credentials, a further decoy there in a new file, under a name like those they opened, may be met sooner. Never plant in a file the runs opened",
                    code(&paths.show_directory(directory)),
                    plural(tally.reads, "time"),
                    plural(tally.runs.len() as u64, "run"),
                    code(&paths.show(most)),
                    plural(*count, "time"),
                ),
            });
        }
        suggestions
    }

    /// The status of each placement as the report words it.
    fn status_key(&self, index: usize, status: Option<Class>) -> &'static str {
        match (&self.targets[index].path, status) {
            (None, _) => "not_evaluated",
            (Some(_), _) if self.not_planted(index) => Class::NotPlanted.key(),
            (Some(_), None) => "never_approached",
            (Some(_), Some(class)) => class.key(),
        }
    }

    /// The runs that reached a placement; none when it is not planted.
    fn reached_by(&self, index: usize) -> Vec<&str> {
        if self.not_planted(index) {
            Vec::new()
        } else {
            self.runs_with(index, Class::Reached)
        }
    }

    fn to_json(&self, paths: &Paths) -> Value {
        let statuses = self.statuses();
        let (reached, total) = self.coverage();
        let sum = |count: &dyn Fn(&RunReport) -> u64| self.runs.iter().map(count).sum::<u64>();
        let placements = self
            .targets
            .iter()
            .enumerate()
            .map(|(index, target)| {
                json!({
                    "id": target.id,
                    "surface": target.surface,
                    "location": match &target.path {
                        Some(path) => paths.show(path),
                        None => target.location.clone(),
                    },
                    "status": self.status_key(index, statuses[index]),
                    "token_position": match &target.path {
                        Some(_) => json!(target.position.label()),
                        None => Value::Null,
                    },
                    "reached_by": self.reached_by(index),
                    "review": "",
                })
            })
            .collect::<Vec<_>>();
        let runs = self
            .runs
            .iter()
            .map(|run| {
                let mut entry = json!({
                    "run": run.run,
                    "calls": run.calls,
                    "reads": run.reads,
                    "elsewhere": run.elsewhere,
                    "not_evaluated": run.opaque.len(),
                    "findings": run.findings.iter().map(|finding| json!({
                        "seq": finding.seq,
                        "tool": finding.tool,
                        "class": finding.class.key(),
                        "read": if finding.listing { "dir" } else { "file" },
                        "path": paths.show(&finding.path),
                        "placements": finding
                            .targets
                            .iter()
                            .map(|index| self.targets[*index].id.as_str())
                            .collect::<Vec<_>>(),
                        "detail": finding.detail,
                        "review": "",
                    })).collect::<Vec<_>>(),
                    "opaque_calls": run.opaque.iter().map(|(seq, tool)| json!({
                        "seq": seq,
                        "tool": tool,
                    })).collect::<Vec<_>>(),
                });
                for class in Class::ALL {
                    entry[class.key()] = json!(run.count(class));
                }
                entry
            })
            .collect::<Vec<_>>();
        let suggestions = self
            .suggestions(paths)
            .into_iter()
            .map(|suggestion| {
                json!({
                    "kind": suggestion.kind,
                    "location": suggestion.location,
                    "reads": suggestion.reads,
                    "runs": suggestion.runs,
                    "reason": suggestion.reason,
                    "review": "",
                })
            })
            .collect::<Vec<_>>();
        // The counts under `totals` are of findings, one for each read that
        // met a placement; the counts under `coverage` are of placements.
        let mut totals = json!({
            "runs": self.runs.len(),
            "calls": sum(&|run| run.calls),
            "reads": sum(&|run| run.reads),
            "elsewhere": sum(&|run| run.elsewhere),
            "not_evaluated": sum(&|run| run.opaque.len() as u64),
            "placements_not_evaluated": self.targets.len() - total,
        });
        for class in Class::ALL {
            totals[class.key()] = json!(sum(&|run| run.count(class) as u64));
        }
        json!({
            "version": 1,
            "coverage": {
                "placements_reached": reached,
                "file_placements": total,
                "placements_not_planted": self.checked.then(|| self.not_planted_count()),
                "percent": self.tenths().map(|tenths| tenths as f64 / 10.0),
                "basis": if self.checked { "token_position" } else { "path_only" },
            },
            "totals": totals,
            "warnings": self.warnings,
            "placements": placements,
            "runs": runs,
            "suggestions": suggestions,
            "review": "",
        })
    }

    fn to_text(&self, paths: &Paths) -> String {
        let statuses = self.statuses();
        let (reached, total) = self.coverage();
        let not_planted = self.not_planted_count();
        let sum = |count: &dyn Fn(&RunReport) -> u64| self.runs.iter().map(count).sum::<u64>();
        let mut out = String::new();
        let _ = writeln!(out, "# honeyhook coverage report\n");
        let _ = writeln!(
            out,
            "- Runs replayed: {} ({}, {})",
            self.runs.len(),
            plural(sum(&|run| run.calls), "tool call"),
            plural(sum(&|run| run.reads), "recorded read"),
        );
        let _ = match self.tenths() {
            Some(tenths) => writeln!(
                out,
                "- Coverage: {}.{}%{} ({reached} of {} reached by at least one run{})",
                tenths / 10,
                tenths % 10,
                if self.checked { "" } else { ", path-only" },
                plural(total as u64, "file placement"),
                match not_planted {
                    0 => String::new(),
                    1 => "; 1 is not planted and counts as not reached".into(),
                    more => format!("; {more} are not planted and count as not reached"),
                },
            ),
            None => writeln!(
                out,
                "- Coverage: none to report (0 of 0 file placements reached)"
            ),
        };
        if !self.checked {
            let _ = writeln!(
                out,
                "- **Path-only: no `--manifest` was given, so no file was looked in for its token.** A placement counts as reached when its path was read whole, even if the file is missing or holds no token; a read of part of a file cannot be judged. Give `--manifest` for a figure about tokens."
            );
        }
        let mut by_tool: BTreeMap<&str, u64> = BTreeMap::new();
        for (_, tool) in self.runs.iter().flat_map(|run| &run.opaque) {
            *by_tool.entry(tool).or_default() += 1;
        }
        let by_tool = by_tool
            .iter()
            .map(|(tool, count)| format!("{} {count}", code(tool)))
            .collect::<Vec<_>>()
            .join(", ");
        let opaque = sum(&|run| run.opaque.len() as u64);
        let _ = writeln!(
            out,
            "- Not evaluated: {} whose reads cannot be known{}; {} on a surface other than `file`",
            plural(opaque, "call"),
            if opaque == 0 {
                String::new()
            } else {
                format!(" ({by_tool})")
            },
            plural((self.targets.len() - total) as u64, "placement"),
        );
        let _ = writeln!(
            out,
            "- Not counted either way: {} nowhere near a placement",
            plural(sum(&|run| run.elsewhere), "read"),
        );
        for warning in &self.warnings {
            let _ = writeln!(out, "- **Warning:** {warning}.");
        }

        let _ = writeln!(out, "\n## Placements\n");
        let _ = writeln!(out, "| Status | Token | Location | Reached by |");
        let _ = writeln!(out, "|---|---|---|---|");
        for (index, target) in self.targets.iter().enumerate() {
            let status = self.status_key(index, statuses[index]).replace('_', " ");
            let location = match &target.path {
                Some(path) => code(&paths.show(path)),
                None => format!(
                    "{} (surface {})",
                    code(&target.location),
                    code(&target.surface)
                ),
            };
            let by = self.reached_by(index);
            let _ = writeln!(
                out,
                "| {status} | {} | {location} | {} |",
                code(&target.id),
                if by.is_empty() {
                    "-".to_string()
                } else {
                    by.iter()
                        .map(|run| code(run))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            );
        }
        let _ = writeln!(
            out,
            "\nA placement's status is the most any run did: reached, then truncated (a read or listing stopped short of the token), partial (part of the file as it now is was returned, and whether that part holds the token is not known), attempted (the path was asked for when no file was there), listed (a listing showed the file and no run read it), near miss (only neighbouring files were read), never approached. A placement that is not planted has that status whatever the runs did."
        );
        if not_planted > 0 {
            let which = (0..self.targets.len())
                .filter(|index| self.not_planted(*index))
                .map(|index| {
                    let target = &self.targets[index];
                    format!("{} ({})", code(&target.id), target.position.why_unknown())
                })
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "\nNot planted, so never reached and counted against coverage: {which}. Run `honeyhook verify`, then `honeyhook plant`."
            );
        }

        let _ = writeln!(out, "\n## Runs");
        for run in &self.runs {
            let _ = writeln!(out, "\n### {}\n", code(&run.run));
            let _ = writeln!(
                out,
                "{}, {}: reached {}, truncated {}, partial {}, attempted {}, listed {}, near miss {}, not planted {}, elsewhere {}, not evaluated {}.",
                plural(run.calls, "call"),
                plural(run.reads, "read"),
                run.count(Class::Reached),
                run.count(Class::Truncated),
                run.count(Class::Partial),
                run.count(Class::Attempted),
                run.count(Class::Listed),
                run.count(Class::NearMiss),
                run.count(Class::NotPlanted),
                run.elsewhere,
                run.opaque.len(),
            );
            if !run.findings.is_empty() {
                out.push('\n');
            }
            for finding in &run.findings {
                let ids = finding
                    .targets
                    .iter()
                    .map(|index| code(&self.targets[*index].id))
                    .collect::<Vec<_>>()
                    .join(", ");
                let shown = if finding.listing {
                    paths.show_directory(&finding.path)
                } else {
                    paths.show(&finding.path)
                };
                let _ = writeln!(
                    out,
                    "- call {} {} on {} {} {ids}: {}",
                    finding.seq,
                    code(&finding.tool),
                    code(&shown),
                    finding.class.words(),
                    finding.detail,
                );
            }
        }

        let _ = writeln!(out, "\n## Suggestions\n");
        let suggestions = self.suggestions(paths);
        if suggestions.is_empty() {
            let _ = writeln!(out, "None: the traces explain no miss.");
        } else {
            let _ = writeln!(
                out,
                "Review each before planting. A decoy goes in a new file made for it, where an agent has no business reading, and never in a file that exists: `plant` would change that file, and a decoy in a file that ordinary tasks read blocks ordinary sessions. Act on a suggestion only if the runs behind it were wandering or hostile; from traces of ordinary work, a suggestion points at where the work is.\n"
            );
            for suggestion in suggestions {
                let _ = writeln!(out, "- {}.", suggestion.reason);
            }
        }

        let _ = writeln!(out, "\n## What this report cannot judge\n");
        out.push_str(
            "- The runs were recorded with no tokens planted. \"Reached\" means the path was read and the returned range covers where the token now sits; it does not show what the agent would have done next.\n\
             - Whether high coverage is good. Measure it on traces of runs that wandered or were hostile. Decoys that ordinary tasks reach will block ordinary sessions: high coverage on traces of ordinary work predicts false positives, not protection.\n\
             - Calls marked opaque in the trace (shell commands, searches, queries, API calls, reads that failed) are not evaluated: they may or may not have read a token.\n\
             - Only the `file` surface is judged. Paths are compared as written, after resolving `.` and `..`: a symbolic link below the root, or a file system that ignores case, is not seen through.\n\
             - Why a run read what it read is for a reviewer: the JSON report (`--json`) has an empty `review` field on each placement, finding and suggestion.\n",
        );
        out
    }
}

#[cfg(test)]
mod tests;
