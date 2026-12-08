// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! `honeyhook rotate`, `retire` and `revoke`: the ways a token's life ends.
//!
//! - `rotate` plants a new token where an old one was. The old one becomes
//!   retired and still matches, or with `--revoke` leaves the manifest.
//! - `retire` takes a token out of its location and marks it retired. It
//!   still matches, because copies persist in history, backups and caches.
//! - `revoke` takes a token out of its location and removes it from the
//!   manifest, so sessions that meet a leaked copy are no longer blocked.
//!
//! Order matters when a step fails half way. A token is added to the manifest
//! before it is planted and leaves the manifest only after it was replaced or
//! taken out, so a planted token is always one the manifest knows. The audit
//! log is written last, after the files that record the change, and a log
//! that cannot be written never stops a change half way.
//!
//! The cost is that a failed or interrupted rotation can leave a new,
//! unplanted token in the manifest; the command says so, and `verify` reports
//! it as unplaced. Running `rotate` again takes that token up where it was
//! left (see [`successor`]) and does not make another.
//!
//! `revoke` does not drop a token it could not take out of a location: the
//! decoy would stay planted, match nothing and be tracked nowhere. It leaves
//! the token in the manifest and says so. With `--force` the token leaves the
//! manifest all the same and the placement entry stays, so that `verify`
//! keeps reporting the location (as an entry with no token in the manifest)
//! until someone cleans it and deletes the entry. The token's text is gone by
//! then, so no later run can take it out or tell whether it is still there.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use honeyhook_core::{Date, Registry, State, Token, generate};
use serde_json::{Map, Value, json};

use crate::Placement;
use crate::lifecycle::{Args, Store, add_days, day_number, placement_fields};
use crate::plant::{Planted, Removed, Site, remove, replace};

/// Ids are at most this long (`honeyhook_core::registry::MAX_NAME_LEN`).
const MAX_ID_LEN: usize = 64;

/// The options every one of the three commands takes.
const COMMON: [&str; 7] = [
    "--manifest",
    "--placements",
    "--reason",
    "--key",
    "--root",
    "--kubectl",
    "--timeout",
];

const HASH_AGAIN: &str = "If servers load a hashed copy of the manifest, run `honeyhook hash` on it again, and sign that copy.";

/// The ids a command was given, checked: at least one, none twice, all in the manifest.
fn checked_ids<'a>(
    command: &str,
    args: &'a Args,
    registry: &Registry,
) -> Result<&'a [String], String> {
    if args.ids.is_empty() {
        return Err(format!("{command} needs the id of at least one token"));
    }
    for (index, id) in args.ids.iter().enumerate() {
        if registry.get(id).is_none() {
            return Err(format!("the manifest has no token with the id {id}"));
        }
        if args.ids[..index].contains(id) {
            return Err(format!("{id} is named twice"));
        }
    }
    Ok(&args.ids)
}

/// `honeyhook rotate`.
pub(crate) fn rotate_command(
    args: impl Iterator<Item = String>,
    out: &mut String,
) -> Result<u8, String> {
    let mut allowed = COMMON.to_vec();
    allowed.extend(["--revoke", "--token-prefix", "--length", "--expires"]);
    let args = Args::parse("rotate", args, &allowed, true)?;
    let reason = args.reason()?;
    let mut store = Store::open("rotate", &args, true, false)?;
    let site = Site::of(&store, &args)?;
    let registry = store.registry()?;
    let ids = checked_ids("rotate", &args, &registry)?;
    let placements = store.placement_list();
    let (logged, rotations) = store.logged();
    for id in ids {
        if registry
            .get(id)
            .is_some_and(|e| e.state() == State::Retired)
        {
            return Err(format!(
                "{id} is retired: there is nothing planted to rotate"
            ));
        }
        if !placements.iter().any(|p| &p.id == id)
            && successor(id, &registry, &placements, &rotations).is_none()
        {
            return Err(format!(
                "{id} has no placement, so there is nowhere to plant its replacement; use retire or revoke"
            ));
        }
    }
    let today = Date::parse(&crate::today()).ok_or("the clock gives no usable date")?;
    let expires = match &args.expires {
        Some(text) => {
            let date = Date::parse(text).ok_or("--expires must be a date written YYYY-MM-DD")?;
            if date < today {
                return Err("--expires is in the past".into());
            }
            Some(date)
        }
        None => None,
    };

    let (mut rotated, mut failed) = (0, 0);
    for id in ids {
        let entry = registry.get(id).expect("checked above");
        let old = entry.token().expect("a plaintext manifest").clone();
        let current = store.registry()?;
        // The placements as they stand now: an earlier id of this run may
        // have changed them.
        let placements = store.placement_list();
        let (new_id, new) = match successor(id, &current, &placements, &rotations) {
            // An earlier run got as far as making the replacement.
            Some(new_id) => {
                let new = current
                    .get(&new_id)
                    .and_then(|entry| entry.token())
                    .expect("a plaintext manifest")
                    .clone();
                writeln!(
                    out,
                    "{:<9} {id} -> {new_id}  (an earlier rotate of {id} left {new_id} in the manifest: it is used, not a new token)",
                    "resuming"
                )
                .ok();
                (new_id, new)
            }
            None => {
                let new_id = next_id(id, &current, &logged)?;
                let (prefix, length) = shape(&old, &args);
                let new = random_token(&prefix, length)?;
                // The lifetime the old token was given, counted again from today.
                let expires = expires.or_else(|| {
                    let lifetime = day_number(entry.expires()?) - day_number(entry.created()?);
                    add_days(today, lifetime)
                });
                let mut added = Map::new();
                added.insert("id".into(), json!(new_id));
                added.insert("tenant".into(), json!(entry.tenant()));
                added.insert("state".into(), json!("active"));
                added.insert("created".into(), json!(today.to_string()));
                if let Some(expires) = expires {
                    added.insert("expires".into(), json!(expires.to_string()));
                }
                added.insert("token".into(), json!(new.as_str()));
                store.tokens_mut().push(Value::Object(added));
                // The new token is in the manifest before it is anywhere else.
                store.save_manifest()?;
                (new_id, new)
            }
        };

        let fate = if args.revoke { "revoked" } else { "retired" };
        let mut records = Vec::new();
        let mut all_replaced = true;
        let mut any = false;
        for (index, placement) in placements.iter().enumerate() {
            if &placement.id != id {
                continue;
            }
            any = true;
            let location = &placement.location;
            let mut record = placement_fields(placement);
            record["new_id"] = json!(new_id);
            record["reason"] = json!(reason);
            match replace(&site, placement, &old, &new) {
                Ok(Planted::New | Planted::Already) => {
                    rotated += 1;
                    store.placements_mut()[index]["id"] = json!(new_id);
                    record["old_token"] = json!(fate);
                    record["result"] = json!("rotated");
                    writeln!(out, "{:<9} {id} -> {new_id}  {location}", "rotated").ok();
                }
                Err(why) => {
                    failed += 1;
                    all_replaced = false;
                    record["result"] = json!("failed");
                    writeln!(out, "{:<9} {id}  {location}  ({why})", "FAILED").ok();
                }
            }
            crate::progress(out);
            records.push(record);
        }
        if !any {
            // Everything was replaced by a run that stopped before it could
            // end the old token's life.
            writeln!(
                out,
                "{:<9} {id} -> {new_id}  -  ({new_id} is already at every placement)",
                "rotated"
            )
            .ok();
            records.push(json!({
                "id": id, "new_id": new_id, "reason": reason, "old_token": fate, "result": "rotated",
            }));
        }
        // The files first, then the log: a log that cannot be written must
        // not leave the manifest, the placement file and the location at odds.
        let saved = finish_rotation(&mut store, id, all_replaced, args.revoke);
        for record in records {
            store.log("rotate", record);
        }
        saved?;
        if !all_replaced {
            writeln!(
                out,
                "{id} stays active because it was not replaced everywhere. {new_id} is in the manifest; fix the placement and run rotate {id} again, which will use {new_id}, or revoke {new_id}."
            )
            .ok();
        }
    }
    let fate = if args.revoke {
        "Replaced tokens were removed from the manifest and no longer match."
    } else {
        "Replaced tokens are retired and still match."
    };
    writeln!(
        out,
        "{rotated} rotated, {failed} failed. {fate}\n{HASH_AGAIN}"
    )
    .ok();
    let unlogged = store.log_warning(out);
    Ok(u8::from(failed > 0 || unlogged))
}

/// Records a rotation in the placement file and, when the old token was
/// replaced everywhere, ends its life in the manifest.
fn finish_rotation(
    store: &mut Store,
    id: &str,
    all_replaced: bool,
    revoke: bool,
) -> Result<(), String> {
    store.save_placements()?;
    if all_replaced {
        let tokens = store.tokens_mut();
        if revoke {
            tokens.retain(|token| token["id"] != json!(id));
        } else if let Some(token) = tokens.iter_mut().find(|token| token["id"] == json!(id)) {
            token["state"] = json!("retired");
        }
        store.save_manifest()?;
    }
    Ok(())
}

/// An id as a stem and a rotation number: `decoy-001-r3` is (`decoy-001`, 3),
/// and an id that does not end in `-r<number>` is its own stem, number 1.
fn stem_number(id: &str) -> (&str, u32) {
    if let Some((stem, digits)) = id.rsplit_once("-r") {
        if !stem.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(number) = digits.parse() {
                return (stem, number);
            }
        }
    }
    (id, 1)
}

/// The replacement an earlier, unfinished rotation of `id` made, if there is
/// one: an active token of the same tenant whose id is a later `-rN` of the
/// same stem, and which either has no placement yet (the run stopped before
/// the placement file was written), or is named in the audit log as the
/// replacement of `id` (the run replaced `id` at some of its placements), or
/// holds placements while `id` holds none (the run stopped before the old
/// token was retired). The lowest such number: the first one made is the one
/// that may already be planted.
///
/// A rotation that finished leaves `id` retired or gone, so an active `id`
/// beside such a token is a rotation that did not finish.
fn successor(
    id: &str,
    registry: &Registry,
    placements: &[Placement],
    rotations: &HashSet<(String, String)>,
) -> Option<String> {
    let entry = registry.get(id)?;
    let (stem, number) = stem_number(id);
    let placed = |id: &str| placements.iter().any(|p| p.id == id);
    registry
        .entries()
        .iter()
        .filter(|other| other.state() == State::Active && other.tenant() == entry.tenant())
        .filter_map(|other| {
            let (other_stem, other_number) = stem_number(other.id());
            let later = other_stem == stem && other_number > number && other.id() != id;
            let unfinished = !placed(other.id())
                || !placed(id)
                || rotations.contains(&(id.to_string(), other.id().to_string()));
            (later && unfinished).then_some((other_number, other.id()))
        })
        .min()
        .map(|(_, id)| id.to_string())
}

/// The id of the token that replaces `id`: its rotation number plus one, so
/// `x` gives `x-r2` and `x-r5` gives `x-r6`. An id that the manifest holds,
/// or that the audit log has ever named, is passed over: the id of a revoked
/// token is not given to another.
fn next_id(id: &str, registry: &Registry, logged: &HashSet<String>) -> Result<String, String> {
    let (stem, number) = stem_number(id);
    let new_id = (number.saturating_add(1)..=u32::MAX)
        .map(|number| format!("{stem}-r{number}"))
        .find(|candidate| registry.get(candidate).is_none() && !logged.contains(candidate))
        .ok_or(format!(
            "{id}: no rotation number is left for its replacement"
        ))?;
    if new_id.len() > MAX_ID_LEN {
        return Err(format!(
            "{id}: the id of its replacement would be longer than {MAX_ID_LEN} characters"
        ));
    }
    Ok(new_id)
}

/// A prefix is inferred only when it is this short: a longer run before the
/// last separator is more likely the body of an imported token than a prefix.
const MAX_INFERRED_PREFIX: usize = 12;

/// The prefix and the number of random characters of a replacement: what the
/// options say, and otherwise the shape of the old token. Its prefix is
/// everything up to its last character that is not a letter or digit, when
/// that is at most [`MAX_INFERRED_PREFIX`] characters and leaves enough
/// random ones; otherwise the replacement has no prefix, so that no part of
/// the old token's body is carried into the new one.
fn shape(old: &Token, args: &Args) -> (String, usize) {
    let text = old.as_str();
    let split = text
        .rfind(|c: char| !c.is_ascii_alphanumeric())
        .map_or(0, |at| {
            at + text[at..].chars().next().map_or(1, char::len_utf8)
        });
    let (prefix, length) =
        if split <= MAX_INFERRED_PREFIX && text.len() - split >= generate::MIN_RANDOM_CHARS {
            (&text[..split], text.len() - split)
        } else {
            ("", text.len().max(generate::MIN_RANDOM_CHARS))
        };
    (
        args.token_prefix.clone().unwrap_or(prefix.to_string()),
        args.length.unwrap_or(length),
    )
}

fn random_token(prefix: &str, length: usize) -> Result<Token, String> {
    let mut failed = None;
    let mut fill = |buffer: &mut [u8]| {
        if let Err(error) = getrandom::fill(buffer) {
            failed = Some(error);
        }
    };
    let token = generate(prefix, length, &mut fill).map_err(|e| e.to_string())?;
    match failed {
        Some(error) => Err(format!(
            "the operating system's random source failed: {error}"
        )),
        None => Ok(token),
    }
}

/// `honeyhook retire`.
pub(crate) fn retire_command(
    args: impl Iterator<Item = String>,
    out: &mut String,
) -> Result<u8, String> {
    let args = Args::parse("retire", args, &COMMON, true)?;
    let reason = args.reason()?;
    let mut store = Store::open("retire", &args, true, false)?;
    let site = Site::of(&store, &args)?;
    let registry = store.registry()?;
    let ids = checked_ids("retire", &args, &registry)?;
    for token in store.tokens_mut() {
        if ids.iter().any(|id| token["id"] == json!(id)) {
            token["state"] = json!("retired");
        }
    }
    // A retired token still matches, so nothing is lost by recording it first.
    store.save_manifest()?;
    let unplanted = unplant(&store, &site, &registry, ids, "retire", reason, out);
    let saved = unplanted.save(&mut store);
    for record in unplanted.records {
        store.log("retire", record);
    }
    saved?;
    let left = unplanted.left.len();
    writeln!(
        out,
        "{} retired{}. Retired tokens stay in the manifest and still match.\n{HASH_AGAIN}",
        ids.len(),
        left_note(left)
    )
    .ok();
    let unlogged = store.log_warning(out);
    Ok(u8::from(left > 0 || unlogged))
}

/// `honeyhook revoke`.
pub(crate) fn revoke_command(
    args: impl Iterator<Item = String>,
    out: &mut String,
) -> Result<u8, String> {
    let mut allowed = COMMON.to_vec();
    allowed.push("--force");
    let args = Args::parse("revoke", args, &allowed, true)?;
    let reason = args.reason()?;
    let mut store = Store::open("revoke", &args, true, true)?;
    let site = Site::of(&store, &args)?;
    let registry = store.registry()?;
    let ids = checked_ids("revoke", &args, &registry)?;
    if ids.len() == registry.len() {
        return Err(
            "revoke would leave the manifest empty, and an empty manifest does not load. To stop screening altogether, take the manifest away from the servers".into(),
        );
    }
    // Out of the locations first: a token that left the manifest while it was
    // still planted would be a decoy that matches nothing and that nothing
    // tracks.
    let mut unplanted = unplant(&store, &site, &registry, ids, "revoke", reason, out);
    let kept: Vec<&String> = ids
        .iter()
        .filter(|id| !args.force && unplanted.left.contains(id.as_str()))
        .collect();
    for record in &mut unplanted.records {
        let kept = kept.iter().any(|id| record["id"] == json!(id));
        record["manifest"] = json!(if kept { "kept" } else { "removed" });
    }
    store.tokens_mut().retain(|token| {
        !ids.iter()
            .any(|id| token["id"] == json!(id) && !kept.contains(&id))
    });
    // A manifest that loses nothing is not written again.
    let saved = if kept.len() < ids.len() {
        store.save_manifest()
    } else {
        Ok(())
    }
    .and_then(|()| unplanted.save(&mut store));
    for record in std::mem::take(&mut unplanted.records) {
        store.log("revoke", record);
    }
    saved?;
    for id in &kept {
        writeln!(
            out,
            "{id} was NOT REVOKED and still matches: it could not be taken out of every location. Take it out there and run revoke again, or give --force to revoke it now; its placement then stays until you delete the entry."
        )
        .ok();
    }
    let forced = unplanted.left.len() - kept.len();
    if forced > 0 {
        writeln!(
            out,
            "{forced} revoked with --force while still at a location. Their placements stay and verify reports them: take the token out by hand, then delete the entry from the placement file."
        )
        .ok();
    }
    writeln!(
        out,
        "{} revoked, {} not revoked. Revoked tokens are out of the manifest and no longer match once servers load it.\n{HASH_AGAIN}",
        ids.len() - kept.len(),
        kept.len(),
    )
    .ok();
    let unlogged = store.log_warning(out);
    Ok(u8::from(!unplanted.left.is_empty() || unlogged))
}

fn left_note(left: usize) -> String {
    if left == 0 {
        String::new()
    } else {
        format!(", {left} still at a location")
    }
}

/// What taking tokens out of their locations did.
struct Unplanted {
    /// The ids of tokens that are still at one location or more.
    left: HashSet<String>,
    /// Which placement entries stay, in file order: those whose token could
    /// not be taken out.
    keep: Vec<bool>,
    /// The audit log lines, to be written once the files are.
    records: Vec<Value>,
}

impl Unplanted {
    /// Drops the placements whose token was taken out, and writes the file.
    fn save(&self, store: &mut Store) -> Result<(), String> {
        if !self.keep.contains(&false) {
            return Ok(());
        }
        let mut keep = self.keep.iter();
        store
            .placements_mut()
            .retain(|_| keep.next().copied().unwrap_or(true));
        store.save_placements()
    }
}

/// Takes the tokens of `ids` out of their locations, reporting each as it is
/// done. `registry` is the manifest as it was, which has the tokens. Nothing
/// is written to the placement file or the log here.
///
/// A token that could not be taken out keeps its placement, so that `verify`
/// goes on reporting it.
fn unplant(
    store: &Store,
    site: &Site,
    registry: &Registry,
    ids: &[String],
    action: &str,
    reason: &str,
    out: &mut String,
) -> Unplanted {
    let done = if action == "retire" {
        "retired"
    } else {
        "revoked"
    };
    let placements = store.placement_list();
    let mut placed: HashMap<&str, usize> = HashMap::new();
    let mut unplanted = Unplanted {
        left: HashSet::new(),
        keep: vec![true; placements.len()],
        records: Vec::new(),
    };
    for (index, placement) in placements.iter().enumerate() {
        let Some(id) = ids.iter().find(|id| **id == placement.id) else {
            continue;
        };
        *placed.entry(id).or_default() += 1;
        let location = &placement.location;
        let result = match registry.get(id).and_then(|entry| entry.token()) {
            Some(token) => remove(site, placement, token),
            None => Err("the manifest holds no token text".into()),
        };
        let mut record = placement_fields(placement);
        record["reason"] = json!(reason);
        let (removed, note) = match result {
            Ok(Removed::Gone) => (true, "removed from its location".to_string()),
            Ok(Removed::NotThere) => (true, "was not at its location".to_string()),
            Ok(Removed::Left(why)) | Err(why) => (false, format!("NOT REMOVED: {why}")),
        };
        record["result"] = json!(if removed { done } else { "left-in-place" });
        if !removed {
            unplanted.left.insert(id.clone());
        }
        unplanted.keep[index] = !removed;
        let word = if removed || action == "retire" {
            done
        } else {
            "FAILED"
        };
        writeln!(out, "{word:<9} {id}  {location}  ({note})").ok();
        crate::progress(out);
        unplanted.records.push(record);
    }
    for id in ids {
        if !placed.contains_key(id.as_str()) {
            writeln!(out, "{done:<9} {id}  -  (it had no placement)").ok();
            unplanted
                .records
                .push(json!({"id": id, "reason": reason, "result": done}));
        }
    }
    unplanted
}
