// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The deny reply, in the shape of the Inference hooks deny reply, so that a
//! client sees the same thing from every enforcement point.

/// The start of the reason given when a token was found. A full stop follows,
/// or a colon and the token.
pub const DENY_REASON: &str = "This request contains a string your organization has blocked";

/// The reason given when a request was stopped because it could not be fully
/// screened.
pub const UNSCREENED_REASON: &str =
    "This request could not be fully screened for strings your organization has blocked.";

/// The `reference_id` of a reply to a request that was stopped because the
/// decoding passes hit a limit.
pub const BUDGET_EXCEEDED: &str = "budget-exceeded";

/// The reply when the decode budget ran out and the policy is to deny:
/// [`refusal_reply`] of [`UNSCREENED_REASON`] and [`BUDGET_EXCEEDED`].
pub const DENY_UNSCREENED: &str = r#"{"action":"deny","deny_reason":"This request could not be fully screened for strings your organization has blocked.","reference_id":"budget-exceeded"}"#;

/// The deny reply for the token called `id`. Its reason names the token when
/// `token` is given, and otherwise does not. `reference_id` says which token
/// was found and never the token's value.
pub fn deny_reply(id: &str, token: Option<&str>) -> String {
    let reason = match token {
        Some(token) => format!("{DENY_REASON}: {token}"),
        None => format!("{DENY_REASON}."),
    };
    refusal_reply(&reason, id)
}

/// A deny reply with the given reason and `reference_id`, as one line of JSON.
///
/// A token or a token id holds no character that JSON escapes, so those go in
/// as they are; anything else that needs escaping is escaped.
pub fn refusal_reply(reason: &str, reference_id: &str) -> String {
    let text = |text: &str| serde_json::Value::from(text).to_string();
    format!(
        r#"{{"action":"deny","deny_reason":{},"reference_id":{}}}"#,
        text(reason),
        text(reference_id)
    )
}
