// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Warnings ahead of, and after, each token's expiry date, so that expiry is
//! never silent.
//!
//! An expiry date changes nothing about what is matched: an expired token is
//! screened for as a retired one is. The warning is how a running enforcement
//! point tells a person that the date has come or is coming. Which dates are
//! worth a warning is the core's rule ([`Expiry`]), the one `honeyhook status`
//! goes by.

use std::collections::HashSet;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use honeyhook_core::Date;
use honeyhook_core::Expiry;
use honeyhook_core::Registry;

/// How many days ahead of an expiry date the warnings start, unless
/// `--expiry-warning-days` says otherwise.
pub const EXPIRY_WARNING_DAYS: u32 = 30;

/// How often a program that has no other reason to wake looks at the date, so
/// that the warnings come again each day.
pub const EXPIRY_CHECK_INTERVAL: Duration = Duration::from_secs(3600);

/// Today's date in UTC, by the system clock. `None` if the clock is set
/// before 1970 or past the year 9999.
pub fn today_utc() -> Option<Date> {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Date::from_unix_seconds(since_epoch.as_secs())
}

/// One active token with an expiry date. No token text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Dated {
    id: String,
    tenant: String,
    expires: Date,
}

/// The expiry dates of the tokens in force, and which warnings have been
/// given today.
///
/// It keeps ids, tenants and dates, never token text, so a program can hold
/// one after it has dropped the registry. Give it each registry that comes
/// into force with [`ExpiryWatch::load`], and ask it for the lines to log
/// with [`ExpiryWatch::lines`]: at startup, after a reload, and at least once
/// a day. It gives the same warning, for the same token and date, once a day.
#[derive(Debug)]
pub struct ExpiryWatch {
    /// The warning window in days; 0 means no warnings.
    within_days: u32,
    /// The active tokens in force that have an expiry date.
    dated: Vec<Dated>,
    /// The day `said` belongs to.
    day: Option<Date>,
    /// The warnings given on `day`.
    said: HashSet<Dated>,
}

impl ExpiryWatch {
    /// A watch that warns from `within_days` days ahead of an expiry date,
    /// and about every date that has passed. With 0 it never warns.
    pub fn new(within_days: u32) -> ExpiryWatch {
        ExpiryWatch {
            within_days,
            dated: Vec::new(),
            day: None,
            said: HashSet::new(),
        }
    }

    /// Whether this watch ever warns: false when the window is 0.
    pub fn is_on(&self) -> bool {
        self.within_days > 0
    }

    /// Takes the expiry dates of `registry`, the tokens now in force, in
    /// place of the ones held before. Plaintext and hashed manifests carry
    /// the same dates; a token list has none.
    pub fn load(&mut self, registry: &Registry) {
        if !self.is_on() {
            return;
        }
        self.dated = registry
            .entries()
            .iter()
            .filter_map(|entry| {
                Some(Dated {
                    id: entry.id().to_string(),
                    tenant: entry.tenant().to_string(),
                    expires: entry.expiry_due()?,
                })
            })
            .collect();
    }

    /// The warnings due on `today`, each a line for the log: one for every
    /// token that has expired or expires within the window, less those
    /// already returned on this day for the same token and date. A line names
    /// the token's id, its tenant, the date and the days left, never token
    /// text.
    pub fn lines(&mut self, today: Date) -> Vec<String> {
        if !self.is_on() {
            return Vec::new();
        }
        if self.day != Some(today) {
            self.day = Some(today);
            self.said.clear();
        }
        let mut lines = Vec::new();
        for dated in &self.dated {
            let Some(expiry) = Expiry::of(dated.expires, today, self.within_days) else {
                continue;
            };
            // Checked first, so a token already warned about costs no copy.
            if !self.said.contains(dated) {
                self.said.insert(dated.clone());
                lines.push(line(dated, expiry));
            }
        }
        lines
    }

    /// [`ExpiryWatch::lines`] for today by the system clock; nothing when
    /// the clock gives no usable date.
    pub fn lines_now(&mut self) -> Vec<String> {
        today_utc().map_or_else(Vec::new, |today| self.lines(today))
    }
}

/// The warning for one token.
fn line(dated: &Dated, expiry: Expiry) -> String {
    let Dated {
        id,
        tenant,
        expires,
    } = dated;
    let days = expiry.days_left().unsigned_abs();
    let plural = if days == 1 { "" } else { "s" };
    if expiry.is_expired() {
        format!(
            "expiry warning: token {id} (tenant {tenant}), expiry date {expires}, {days} day{plural} ago: expired; still matched, as a retired token is"
        )
    } else {
        format!(
            "expiry warning: token {id} (tenant {tenant}), expiry date {expires}, {days} day{plural} left: expires soon; it stays matched after that date"
        )
    }
}
