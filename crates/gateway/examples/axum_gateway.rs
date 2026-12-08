// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! A small gateway built with axum: every request body is screened before the
//! handler, which stands in for the code that forwards to a model vendor.
//!
//! ```text
//! cargo run -p honeyhook-gateway --example axum_gateway
//!
//! # Allowed: the handler answers.
//! curl -i -d '{"messages":"hello"}' http://127.0.0.1:3000/v1/messages
//!
//! # Denied with 403: the body holds the decoy below.
//! curl -i -H 'x-request-id: req-1' -H 'x-agent-id: build-fixer' \
//!   -d '{"messages":"KEY=hh9f2c61d07ab34e5c8a1f6b3d"}' http://127.0.0.1:3000/v1/messages
//! ```
//!
//! The alert for the denied request is printed on standard output. It names
//! the agent the `x-agent-id` header gives, and carries the label set below.

use std::sync::Arc;

use axum::Router;
use axum::routing::post;
use bytes::Bytes;
use honeyhook_alert::{Alerts, Target};
use honeyhook_core::{Limits, Passes, Registry};
use honeyhook_gateway::{BudgetPolicy, MatcherHandle, MatcherSet, ScreenLayer};
use http::HeaderName;

/// A decoy for this example only. A real deployment loads its tokens from a
/// file that is kept out of the repository.
const DECOY: &str = "hh9f2c61d07ab34e5c8a1f6b3d";

/// Stands in for the call to the model vendor. It runs only for a request
/// that passed the screen, and gets the body exactly as the client sent it.
async fn forward(body: Bytes) -> String {
    format!("forwarded {} bytes to the model\n", body.len())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let registry = Registry::from_token_list(DECOY)?;
    let matchers = MatcherHandle::new(MatcherSet::from_registry(
        &registry,
        Passes::ALL,
        Limits::default(),
    )?);
    // A host that reloads its tokens keeps a clone of `matchers` and calls
    // `matchers.replace(..)` with a newly compiled set.

    let alerts = Arc::new(Alerts::start(vec![Target::Stdout], |problem| {
        eprintln!("{problem}")
    })?);

    let screen = ScreenLayer::new(matchers, BudgetPolicy::Deny)
        .max_body_bytes(8 * 1024 * 1024)
        .alerts(alerts)
        // What the alert says about the caller. A real gateway names a header
        // that its own front end sets: a client's own header is only a claim.
        .agent_header(HeaderName::from_static("x-agent-id"))
        .alert_label("env", "example")?
        .report(|line| eprintln!("honeyhook: {line}"));

    let app = Router::new()
        .route("/v1/messages", post(forward))
        .layer(screen);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    eprintln!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
