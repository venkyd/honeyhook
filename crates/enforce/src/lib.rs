// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! What honeyhook's enforcement points have in common.
//!
//! The hook server, the Envoy filter and the MCP proxy each stop content
//! that holds a honeytoken. They differ in how the content reaches them and
//! in how they answer. This crate holds the rest:
//!
//! - [`TokenSource`]: the tokens file (one token per line, a JSON manifest,
//!   or a signed manifest), read and verified into a [`Registry`], and
//!   [`compile`], which turns that into a [`Matcher`].
//! - [`Reloader`]: loads a changed tokens file into a running program,
//!   through the program's implementation of [`Reloadable`].
//! - [`ExpiryWatch`]: the log lines that warn ahead of a token's expiry date
//!   and after it. An expired token is still matched.
//! - [`Options`] and [`Flag`]: the command-line options the programs share,
//!   and [`add_alert_label`] for `--alert-label`.
//! - [`deny_reply`], [`refusal_reply`] and the wording that goes with them.
//!
//! Nothing here logs, opens a socket or starts a thread; [`today_utc`] is the
//! one place that reads the clock. No error or log line built here holds
//! token text.
//!
//! [`Registry`]: honeyhook_core::Registry
//! [`Matcher`]: honeyhook_core::Matcher

mod expiry;
mod options;
mod reload;
mod reply;
mod source;
#[cfg(test)]
mod tests;

pub use expiry::EXPIRY_CHECK_INTERVAL;
pub use expiry::EXPIRY_WARNING_DAYS;
pub use expiry::ExpiryWatch;
pub use expiry::today_utc;
pub use options::DECODE_TIME;
pub use options::Flag;
pub use options::Options;
pub use options::add_alert_label;
pub use options::parse_passes;
pub use reload::Reloadable;
pub use reload::Reloader;
pub use reply::BUDGET_EXCEEDED;
pub use reply::DENY_REASON;
pub use reply::DENY_UNSCREENED;
pub use reply::UNSCREENED_REASON;
pub use reply::deny_reply;
pub use reply::refusal_reply;
pub use source::Digest;
pub use source::LoadError;
pub use source::TokenSource;
pub use source::compile;
pub use source::registry_from;
pub use source::signature_path;

/// What to do with content that could not be fully screened, because the
/// decoding passes hit a limit before they finished.
///
/// There is no default: failing open lets unscreened content through, and
/// failing closed stops content that may be harmless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetPolicy {
    /// Fail open: let it through, and say so in the log and in an alert.
    Allow,
    /// Fail closed: stop it.
    Deny,
}
