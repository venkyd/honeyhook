// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! `honeyhook rotate`, `retire` and `revoke`: the ways a token's life ends.
//!
//! - `rotate` plants a new token where an old one was. The old one becomes
//!   retired and still matches, or with `--revoke` leaves the manifest.
//! - `retire` takes a token out of its location and marks it retired. It
//!   still matches, because copies persist in history, backups and caches.
//! - `revoke` removes a token from the manifest at once, so sessions that
//!   meet a leaked copy are no longer blocked.
//!
//! Order matters when a step fails half way. A token is added to the manifest
//! before it is planted and leaves the manifest only after it was replaced, so
//! a planted token is always one the manifest knows. The cost is that a failed
//! rotation can leave a new, unplanted token in the manifest; the command says
//! so, and `verify` reports it as unplaced.

use std::collections::HashMap;
use std::fmt::Write as _;

use honeyhook_core::{Date, Registry, State, Token, generate};
use serde_json::{Map, Value, json};

use crate::lifecycle::{Args, Store, add_days, day_number, placement_fields};
use crate::plant::{Planted, Removed, Site, remove, replace};

/// Ids are at most this long (`honeyhook_core::registry::MAX_NAME_LEN`).
const MAX_ID_LEN: usize = 64;

/// The options every one of the three commands takes.
const COMMON: [&str; 6] = [
    "--manifest",
    "--placements",
    "--reason",
    "--key",
    "--root",
    "--kubectl",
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
    for id in ids {
        if registry
            .get(id)
            .is_some_and(|e| e.state() == State::Retired)
        {
            return Err(format!(
                "{id} is retired: there is nothing planted to rotate"
            ));
        }
        if !placements.iter().any(|p| &p.id == id) {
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
        let new_id = next_id(id, &store.registry()?)?;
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

        let mut all_replaced = true;
        for (index, placement) in placements.iter().enumerate() {
            if &placement.id != id {
                continue;
            }
            let location = &placement.location;
            let mut record = placement_fields(placement);
            record["new_id"] = json!(new_id);
            record["reason"] = json!(reason);
            match replace(&site, placement, &old, &new) {
                Ok(Planted::New | Planted::Already) => {
                    rotated += 1;
                    store.placements_mut()[index]["id"] = json!(new_id);
                    record["old_token"] = json!(if args.revoke { "revoked" } else { "retired" });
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
            store.log("rotate", record)?;
        }
        store.save_placements()?;
        if all_replaced {
            let tokens = store.tokens_mut();
            if args.revoke {
                tokens.retain(|token| token["id"] != json!(id));
            } else if let Some(token) = tokens.iter_mut().find(|token| token["id"] == json!(id)) {
                token["state"] = json!("retired");
            }
            store.save_manifest()?;
        } else {
            writeln!(
                out,
                "{id} stays active because it was not replaced everywhere. {new_id} is in the manifest; where it was not planted, fix the placement and run plant, or revoke {new_id}."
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
    Ok(u8::from(failed > 0))
}

/// The id of the token that replaces `id`: `<id>-r2`, then `-r3`, and so on.
fn next_id(id: &str, registry: &Registry) -> Result<String, String> {
    let stem = match id.rsplit_once("-r") {
        Some((stem, number))
            if !stem.is_empty()
                && !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit()) =>
        {
            stem
        }
        _ => id,
    };
    let new_id = (2u32..)
        .map(|number| format!("{stem}-r{number}"))
        .find(|candidate| registry.get(candidate).is_none())
        .expect("a manifest has fewer than 2^32 tokens");
    if new_id.len() > MAX_ID_LEN {
        return Err(format!(
            "{id}: the id of its replacement would be longer than {MAX_ID_LEN} characters"
        ));
    }
    Ok(new_id)
}

/// The prefix and the number of random characters of a replacement: what the
/// options say, and otherwise the shape of the old token, taking everything up
/// to its last character that is not a letter or digit as the prefix.
fn shape(old: &Token, args: &Args) -> (String, usize) {
    let text = old.as_str();
    let split = text
        .rfind(|c: char| !c.is_ascii_alphanumeric())
        .map_or(0, |at| at + 1);
    let (prefix, length) = if text.len() - split >= generate::MIN_RANDOM_CHARS {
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
    store.save_manifest()?;
    let left = unplant(&mut store, &site, &registry, ids, "retire", reason, out)?;
    writeln!(
        out,
        "{} retired{}. Retired tokens stay in the manifest and still match.\n{HASH_AGAIN}",
        ids.len(),
        left_note(left)
    )
    .ok();
    Ok(u8::from(left > 0))
}

/// `honeyhook revoke`.
pub(crate) fn revoke_command(
    args: impl Iterator<Item = String>,
    out: &mut String,
) -> Result<u8, String> {
    let args = Args::parse("revoke", args, &COMMON, true)?;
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
    store
        .tokens_mut()
        .retain(|token| !ids.iter().any(|id| token["id"] == json!(id)));
    // Out of the registry first: that is what unblocks sessions.
    store.save_manifest()?;
    let left = unplant(&mut store, &site, &registry, ids, "revoke", reason, out)?;
    writeln!(
        out,
        "{} revoked{}. Revoked tokens are out of the manifest and no longer match once servers load it.\n{HASH_AGAIN}",
        ids.len(),
        left_note(left)
    )
    .ok();
    Ok(u8::from(left > 0))
}

fn left_note(left: usize) -> String {
    if left == 0 {
        String::new()
    } else {
        format!(", {left} still at a location")
    }
}

/// Takes the tokens of `ids` out of their locations and drops their
/// placements, logging each. `registry` is the manifest as it was, which
/// still has the tokens. Returns how many tokens could not be taken out.
///
/// A retired token that could not be taken out keeps its placement, so that
/// `verify` goes on reporting it. A revoked one is no longer in the manifest,
/// so its placement is dropped either way.
fn unplant(
    store: &mut Store,
    site: &Site,
    registry: &Registry,
    ids: &[String],
    action: &str,
    reason: &str,
    out: &mut String,
) -> Result<usize, String> {
    let done = if action == "retire" {
        "retired"
    } else {
        "revoked"
    };
    let placements = store.placement_list();
    let mut placed: HashMap<&str, usize> = HashMap::new();
    let mut keep = vec![true; placements.len()];
    let mut left = 0;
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
            left += 1;
        }
        keep[index] = !removed && action == "retire";
        writeln!(out, "{done:<9} {id}  {location}  ({note})").ok();
        store.log(action, record)?;
    }
    for id in ids {
        if !placed.contains_key(id.as_str()) {
            writeln!(out, "{done:<9} {id}  -  (it had no placement)").ok();
            store.log(action, json!({"id": id, "reason": reason, "result": done}))?;
        }
    }
    if keep.contains(&false) {
        let mut keep = keep.into_iter();
        store
            .placements_mut()
            .retain(|_| keep.next().unwrap_or(true));
        store.save_placements()?;
    }
    Ok(left)
}
