// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Loading a changed tokens file into a running program.

use honeyhook_core::Date;
use honeyhook_core::Registry;

use crate::Digest;
use crate::ExpiryWatch;
use crate::TokenSource;

/// A running program's token set, as a [`Reloader`] sees it. Each program
/// keeps its compiled tokens its own way.
pub trait Reloadable {
    /// Puts the tokens of `registry` in force in place of the ones in force
    /// now, keeping the decoding settings. Returns how many tokens were in
    /// force before and are now. On an error nothing changes; the error must
    /// not hold token text.
    fn install(&self, registry: &Registry) -> Result<(usize, usize), String>;

    /// How many tokens are in force now.
    fn token_count(&self) -> usize;
}

/// A program that shares its token set between threads is reloaded through
/// the shared handle.
impl<T: Reloadable + ?Sized> Reloadable for std::sync::Arc<T> {
    fn install(&self, registry: &Registry) -> Result<(usize, usize), String> {
        (**self).install(registry)
    }

    fn token_count(&self) -> usize {
        (**self).token_count()
    }
}

/// Watches a tokens file and loads it into a running program when it changes.
#[derive(Debug)]
pub struct Reloader {
    source: TokenSource,
    /// Digest of the file contents now in force (of the manifest and its
    /// signature, when signed).
    loaded: Digest,
    /// Digest seen at the last check, if it differed from `loaded`. A change is
    /// acted on only when two checks in a row see the same contents, so a file
    /// that is still being written is not loaded half-way.
    pending: Option<Digest>,
    /// Digest of contents that failed to load, so the failure is logged once.
    failed: Option<Digest>,
    /// The expiry dates of the tokens in force, if expiry warnings are given.
    expiry: Option<ExpiryWatch>,
}

impl Reloader {
    /// `loaded`: the digest of what the program started with, as
    /// [`TokenSource::load`] returned it.
    pub fn new(source: TokenSource, loaded: Digest) -> Reloader {
        Reloader {
            source,
            loaded,
            pending: None,
            failed: None,
            expiry: None,
        }
    }

    /// Has this reloader give the expiry warnings too, through
    /// [`Reloader::tick`]. `expiry`: the watch that holds the dates of the
    /// tokens the program started with. Every reload hands it the new dates.
    pub fn with_expiry(mut self, expiry: ExpiryWatch) -> Reloader {
        self.expiry = Some(expiry);
        self
    }

    /// What the program does at every interval: [`Reloader::check`], and then
    /// the expiry warnings that are due. Returns the lines for the log.
    ///
    /// The warnings are due after a reload, for a token and date not yet
    /// warned about today, and on the first tick of each new day, for every
    /// token that has expired or will soon; so a program that ticks more often
    /// than daily warns once a day. `today`: the date in UTC, as
    /// [`today_utc`](crate::today_utc) gives it; with `None` the file is
    /// still checked and no warning is given.
    pub fn tick(
        &mut self,
        running: &(impl Reloadable + ?Sized),
        today: Option<Date>,
    ) -> Vec<String> {
        let mut lines: Vec<String> = self.check(running).into_iter().collect();
        if let (Some(expiry), Some(today)) = (&mut self.expiry, today) {
            lines.extend(expiry.lines(today));
        }
        lines
    }

    /// Looks at the file once, and at its signature if one is required.
    /// Returns a line for the log if the token set changed or a changed file
    /// could not be loaded; a file that cannot be loaded is reported once and
    /// leaves the tokens in force as they are.
    pub fn check(&mut self, running: &(impl Reloadable + ?Sized)) -> Option<String> {
        let read = self.source.read();
        let digest = match &read {
            Ok(contents) => contents.digest(),
            Err(error) => Digest::unreadable(error),
        };
        if digest == self.loaded {
            (self.pending, self.failed) = (None, None);
            return None;
        }
        if self.pending != Some(digest) {
            self.pending = Some(digest);
            return None;
        }
        if self.failed == Some(digest) {
            return None;
        }
        let outcome = read
            .and_then(|contents| self.source.parse(&contents))
            .map_err(|error| error.to_string())
            .and_then(|registry| {
                let counts = running.install(&registry)?;
                // The dates follow the tokens: only those now in force.
                if let Some(expiry) = &mut self.expiry {
                    expiry.load(&registry);
                }
                Ok(counts)
            });
        let path = self.source.path();
        match outcome {
            Ok((old, new)) => {
                let plural = if new == 1 { "" } else { "s" };
                let line = format!("reloaded {path}: {new} token{plural} in force (was {old})");
                (self.loaded, self.pending, self.failed) = (digest, None, None);
                Some(line)
            }
            Err(error) => {
                let kept = running.token_count();
                let line = format!(
                    "reload of {path} failed, the tokens loaded before stay in force ({kept}): {error}"
                );
                self.failed = Some(digest);
                Some(line)
            }
        }
    }
}
