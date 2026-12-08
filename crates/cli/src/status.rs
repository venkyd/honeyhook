// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! `honeyhook status`: lists the tokens of a manifest by state and warns
//! ahead of each expiry date, so that expiry is never silent.
//!
//! An expiry date is a record, not a switch: a matcher screens for a token
//! whatever its dates say, so an expired token is still caught. This command
//! is what tells a person that the date has come or is coming; `retire` is
//! how they record that the token's time is over. A retired token is still
//! matched too: only `revoke` (or `rotate --revoke`) stops a token matching.

use std::fmt::Write as _;

use honeyhook_core::{Date, Registry, State};

use crate::lifecycle::Args;
use crate::read_file;

/// How far ahead of an expiry date the warning starts, in days.
const DEFAULT_EXPIRING_DAYS: usize = 30;

/// `honeyhook status`. Exits 1 when an active token has expired or expires
/// within the window.
pub(crate) fn status_command(
    args: impl Iterator<Item = String>,
    out: &mut String,
) -> Result<u8, String> {
    let args = Args::parse(
        "status",
        args,
        &["--manifest", "--expiring-days", "--as-of"],
        false,
    )?;
    let path = args.manifest.ok_or("status needs --manifest <file>")?;
    let registry = Registry::from_manifest(&read_file(&path)?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let window = args.expiring_days.unwrap_or(DEFAULT_EXPIRING_DAYS);
    let today = args.as_of.unwrap_or_else(crate::today);
    let today = Date::parse(&today).ok_or("--as-of must be a date written YYYY-MM-DD")?;

    let (mut active, mut retired, mut expired, mut expiring) = (0, 0, 0, 0);
    for entry in registry.entries() {
        let state = match entry.state() {
            State::Active => {
                active += 1;
                "active"
            }
            State::Retired => {
                retired += 1;
                "retired"
            }
        };
        let expires = entry
            .expires()
            .map_or("no expiry".to_string(), |date| format!("expires {date}"));
        // The rule is the core's, and the enforcement points warn by it too:
        // a retired token's date has nothing left to warn about. No date is
        // further ahead than the widest window.
        let within = u32::try_from(window).unwrap_or(u32::MAX);
        let note = match entry.expiry(today, within) {
            Some(expiry) if expiry.is_expired() => {
                expired += 1;
                "  EXPIRED: still matched; retire it"
            }
            Some(_) => {
                expiring += 1;
                "  EXPIRING"
            }
            None => "",
        };
        writeln!(
            out,
            "{state:<8} {}  tenant {}  {expires}{note}",
            entry.id(),
            entry.tenant()
        )
        .ok();
    }
    writeln!(
        out,
        "{active} active, {retired} retired; {expired} expired, {expiring} expiring within {window} days (as of {today})."
    )
    .ok();
    if expired > 0 {
        writeln!(
            out,
            "An expired token is still matched, and a retired one is too: only `honeyhook revoke <id>` stops it matching. Run `honeyhook retire <id>` to take it out of its location and record that its time is over, or `honeyhook rotate <id>` to replace it."
        )
        .ok();
    }
    Ok(u8::from(expired + expiring > 0))
}
