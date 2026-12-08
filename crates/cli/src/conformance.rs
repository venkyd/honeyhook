// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! honeyhook's adapter for the conformance suite of the open spec
//! (`docs/spec/conformance`).
//!
//! The suite's runner starts one program and exchanges one JSON request and
//! one JSON reply per line with it. This module is that program for
//! honeyhook: `honeyhook conformance-adapter`, in a build made with the
//! `conformance` feature. Release builds do not have the feature, so the
//! released `honeyhook` does not have the command.
//!
//! Each operation goes through the code an enforcement point runs: the
//! registry and matcher of the core, the gateway's own choice of matcher for
//! a tenant, the deny reply of `honeyhook-enforce`, the gateway layer for the
//! HTTP answer, the alert of the core, and this crate's readers of traces and
//! placement files. Nothing is decided here.
//!
//! A reply names a token by its id. The one reply that can hold token text is
//! the deny reply with echoing on, which is what that option means.

use std::convert::Infallible;
use std::future::Future;
use std::io::{BufRead, Write};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use honeyhook_core::alert::{
    Alert, AlertContext, AlertLabels, Finding, MAX_LABELS_OFFERED, Outcome,
};
use honeyhook_core::signature::PublicKey;
use honeyhook_core::{Limits, Passes, Registry, State, Verdict};
use honeyhook_enforce::{DENY_UNSCREENED, deny_reply, parse_passes};
use honeyhook_gateway::{BudgetPolicy, MatcherHandle, MatcherSet, ScreenLayer};
use http::header::{CONTENT_ENCODING, HeaderName};
use http::{Request, Response};
use http_body::{Body, Frame};
use serde_json::{Value, json};
use tower::{Layer, Service};

/// What this adapter implements, in the suite's words.
const CLAIMS: [&str; 16] = [
    "manifest",
    "manifest-hashed",
    "signature",
    "scan",
    "scan-hashed",
    "scan-stream",
    "pass-json",
    "pass-percent",
    "pass-base64",
    "pass-hex",
    "deny-reply-hook",
    "deny-reply-http",
    "alert",
    "alert-context",
    "trace",
    "placement",
];

/// The request header the gateway is told carries the tenant.
const TENANT_HEADER: &str = "x-conformance-tenant";

/// Answers requests from `input` on `output`, one line each, until the input
/// ends.
pub(crate) fn serve(input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    for line in input.lines() {
        let line = line.map_err(|e| format!("could not read a request: {e}"))?;
        if line.trim().is_empty() {
            continue;
        }
        writeln!(output, "{}", answer(&line))
            .and_then(|()| output.flush())
            .map_err(|e| format!("could not write a reply: {e}"))?;
    }
    Ok(())
}

/// The reply to one request line.
fn answer(line: &str) -> Value {
    let Ok(request) = serde_json::from_str::<Value>(line) else {
        return json!({"id": null, "result": "error", "message": "the request is not JSON"});
    };
    let mut reply =
        handle(&request).unwrap_or_else(|message| json!({"result": "error", "message": message}));
    reply["id"] = request.get("id").cloned().unwrap_or(Value::Null);
    reply
}

fn handle(request: &Value) -> Result<Value, String> {
    match request.get("op").and_then(Value::as_str) {
        Some("describe") => Ok(json!({
            "result": "ok",
            "name": "honeyhook",
            "version": env!("CARGO_PKG_VERSION"),
            "spec": "1.1",
            "claims": CLAIMS,
        })),
        Some("load-manifest") => Ok(load_manifest(&bytes(request, "manifest")?)),
        Some("verify-signature") => verify_signature(request),
        Some("scan") => scan(request),
        Some("deny-reply") => match text(request, "transport")? {
            "hook" => hook_reply(request),
            "http" => http_reply(request),
            _ => Ok(json!({"result": "unsupported"})),
        },
        Some("alert") => alert(request),
        Some("parse-trace") => parse_trace(request),
        Some("load-placements") => Ok(
            match crate::parse_placements(&bytes(request, "placements")?) {
                Ok(placements) => json!({"result": "loaded", "count": placements.len()}),
                Err(message) => json!({"result": "refused", "message": message}),
            },
        ),
        Some(_) => Ok(json!({"result": "unsupported"})),
        None => Err("the request has no `op`".into()),
    }
}

/// A member that holds bytes, which the runner sends in base64.
fn bytes(request: &Value, name: &str) -> Result<Vec<u8>, String> {
    request
        .get(name)
        .and_then(Value::as_str)
        .and_then(|encoded| BASE64.decode(encoded).ok())
        .ok_or(format!("`{name}` must be bytes in base64"))
}

fn text<'a>(request: &'a Value, name: &str) -> Result<&'a str, String> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or(format!("`{name}` must be a string"))
}

fn flag(request: &Value, name: &str) -> bool {
    request.get(name).and_then(Value::as_bool).unwrap_or(false)
}

fn load_manifest(manifest: &[u8]) -> Value {
    match Registry::from_manifest(manifest) {
        Ok(registry) => {
            let tokens: Vec<Value> = registry
                .entries()
                .iter()
                .map(|entry| {
                    let mut token = json!({
                        "id": entry.id(),
                        "tenant": entry.tenant(),
                        "state": match entry.state() {
                            State::Active => "active",
                            State::Retired => "retired",
                        },
                    });
                    if let Some(created) = entry.created() {
                        token["created"] = json!(created.to_string());
                    }
                    if let Some(expires) = entry.expires() {
                        token["expires"] = json!(expires.to_string());
                    }
                    token
                })
                .collect();
            json!({"result": "loaded", "hashed": registry.is_hashed(), "tokens": tokens})
        }
        Err(error) => json!({"result": "refused", "message": error.to_string()}),
    }
}

fn verify_signature(request: &Value) -> Result<Value, String> {
    let manifest = bytes(request, "manifest")?;
    let signature = bytes(request, "signature")?;
    let checked =
        PublicKey::parse(text(request, "key")?).and_then(|key| key.verify(&manifest, &signature));
    Ok(match checked {
        Ok(()) => json!({"result": "valid"}),
        Err(error) => json!({"result": "refused", "message": error.to_string()}),
    })
}

/// What a request asks to be screened, and how.
struct Screening {
    registry: Registry,
    passes: Passes,
    limits: Limits,
    body: Vec<u8>,
    tenant: Option<String>,
    /// The request says the body cannot be fully screened, and why.
    condition: Option<String>,
}

impl Screening {
    fn of(request: &Value) -> Result<Screening, String> {
        let registry = Registry::from_manifest(&bytes(request, "manifest")?)
            .map_err(|e| format!("the manifest did not load: {e}"))?;
        let names: Vec<&str> = match request.get("passes") {
            None => Vec::new(),
            Some(list) => list
                .as_array()
                .and_then(|list| list.iter().map(Value::as_str).collect())
                .ok_or("`passes` must be a list of pass names")?,
        };
        let mut passes = if names.is_empty() {
            Passes::EXACT
        } else {
            parse_passes(&names.join(","))?
        };
        let condition = match request.get("condition") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or("`condition` must be a string")?
                    .to_string(),
            ),
        };
        let mut limits = Limits::default();
        if condition.as_deref() == Some("budget-exceeded") {
            // No room to decode anything, so that a body with something to
            // decode ends as a real `BudgetExceeded`.
            passes |= Passes::JSON;
            limits.max_decoded_bytes = 0;
        }
        Ok(Screening {
            registry,
            passes,
            limits,
            body: bytes(request, "body")?,
            tenant: request
                .get("tenant")
                .and_then(Value::as_str)
                .map(str::to_string),
            condition,
        })
    }

    /// The matchers, compiled as the gateway compiles them: one over every
    /// token and one for each tenant.
    fn matchers(&self) -> Result<MatcherSet, String> {
        MatcherSet::from_registry(&self.registry, self.passes, self.limits)
            .map_err(|e| e.to_string())
    }

    /// Checks that a verdict is what the request's `condition` asked for.
    fn check(&self, verdict: &Verdict<'_>) -> Result<(), String> {
        match self.condition.as_deref() {
            None => Ok(()),
            Some("budget-exceeded") if matches!(verdict, Verdict::BudgetExceeded) => Ok(()),
            Some("budget-exceeded") => Err(
                "`condition` is budget-exceeded, but this body has nothing to decode: \
                 give one with a JSON escape in it and no token"
                    .into(),
            ),
            Some(_) => Err("this operation knows no such `condition`".into()),
        }
    }
}

fn verdict_json(verdict: &Verdict<'_>) -> Value {
    match verdict {
        Verdict::Allow => json!({"result": "allow"}),
        Verdict::Deny(hit) => {
            let mut reply = json!({
                "result": "deny",
                "token_id": hit.token_id(),
                "tenant": hit.tenant(),
                "pass": hit.pass().name(),
            });
            if let Some(offset) = hit.offset() {
                reply["offset"] = json!(offset);
            }
            reply
        }
        _ => json!({"result": "budget-exceeded"}),
    }
}

fn scan(request: &Value) -> Result<Value, String> {
    let screening = Screening::of(request)?;
    if screening.condition.is_some() {
        return Ok(json!({"result": "unsupported"}));
    }
    let matchers = screening.matchers()?;
    let matcher = matchers.matcher_for(screening.tenant.as_deref());
    let Some(split) = request.get("split") else {
        return Ok(verdict_json(&matcher.scan(&screening.body)));
    };
    // The body in pieces: `split` lists where each piece after the first starts.
    let bad = "`split` must be a list of offsets into the body, in order";
    let mut stream = matcher.stream();
    let mut from = 0;
    for offset in split.as_array().ok_or(bad)? {
        let to = offset
            .as_u64()
            .and_then(|to| usize::try_from(to).ok())
            .filter(|to| (from..=screening.body.len()).contains(to))
            .ok_or(bad)?;
        stream.push(&screening.body[from..to]);
        from = to;
    }
    stream.push(&screening.body[from..]);
    Ok(verdict_json(&stream.finish()))
}

/// The hook server's answer: the reply body it sends with status 200.
fn hook_reply(request: &Value) -> Result<Value, String> {
    let screening = Screening::of(request)?;
    if screening.tenant.is_some() {
        // The hook server screens every request against every token.
        return Ok(json!({"result": "unsupported"}));
    }
    let matchers = screening.matchers()?;
    let verdict = matchers.all().scan(&screening.body);
    screening.check(&verdict)?;
    Ok(match verdict {
        Verdict::Allow => json!({"result": "allow"}),
        Verdict::Deny(hit) => {
            let token = hit
                .token()
                .filter(|_| flag(request, "echo"))
                .map(|token| token.as_str());
            json!({"result": "deny", "body": deny_reply(hit.token_id(), token)})
        }
        _ => json!({"result": "deny", "body": DENY_UNSCREENED}),
    })
}

/// A request or response body that is one piece of bytes, or nothing.
struct Whole(Option<Bytes>);

impl Body for Whole {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.take().map(|bytes| Ok(Frame::data(bytes))))
    }
}

/// Stands where the model vendor would: answers 200 with no body.
#[derive(Clone)]
struct Upstream;

impl<B> Service<Request<B>> for Upstream {
    type Response = Response<Whole>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Response<Whole>, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<B>) -> Self::Future {
        std::future::ready(Ok(Response::new(Whole(None))))
    }
}

/// Runs a future that never waits on anything outside itself.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

/// The gateway's answer: the request goes through the real layer, and the
/// status and body are what the layer wrote.
fn http_reply(request: &Value) -> Result<Value, String> {
    let screening = Screening::of(request)?;
    let mut layer = ScreenLayer::new(
        MatcherHandle::new(screening.matchers()?),
        BudgetPolicy::Deny,
    )
    .echo_token(flag(request, "echo"))
    .tenant_header(HeaderName::from_static(TENANT_HEADER));
    let mut builder = Request::post("/");
    if let Some(tenant) = &screening.tenant {
        builder = builder.header(TENANT_HEADER, tenant);
    }
    match screening.condition.as_deref() {
        None | Some("budget-exceeded") => {}
        Some("body-too-large") => {
            layer = layer.max_body_bytes(screening.body.len().saturating_sub(1));
        }
        Some("body-encoded") => builder = builder.header(CONTENT_ENCODING, "gzip"),
        Some(_) => return Ok(json!({"result": "unsupported"})),
    }
    let http_request = builder
        .body(Whole(Some(Bytes::from(screening.body))))
        .map_err(|_| "the request could not be built: `tenant` must be a header value")?;
    let mut service = layer.layer(Upstream);
    let Ok(response) = block_on(service.call(http_request));
    if !response.body().is_refusal() {
        return Ok(json!({"result": "allow"}));
    }
    let status = response.status().as_u16();
    let mut body = std::pin::pin!(response.into_body());
    let mut reply = Vec::new();
    while let Some(Ok(frame)) = block_on(std::future::poll_fn(|cx| body.as_mut().poll_frame(cx))) {
        if let Ok(data) = frame.into_data() {
            reply.extend_from_slice(&data);
        }
    }
    let reply = String::from_utf8(reply).map_err(|_| "the refusal is not UTF-8")?;
    Ok(json!({"result": "deny", "status": status, "body": reply}))
}

fn alert(request: &Value) -> Result<Value, String> {
    let screening = Screening::of(request)?;
    let matchers = screening.matchers()?;
    let matcher = matchers.matcher_for(screening.tenant.as_deref());
    let verdict = matcher.scan(&screening.body);
    screening.check(&verdict)?;
    let Some(finding) = Finding::from_verdict(&verdict) else {
        return Ok(json!({"result": "none"}));
    };
    // Everything in `context` counts as taken from the request, so it goes
    // through the checks an enforcement point uses: with the matcher that
    // screened the body and, when that is one tenant's, with the matcher
    // for every tenant's tokens too, as the gateway does.
    let all = matchers.all();
    let others = (!std::ptr::eq(all, matcher)).then_some(all);
    let given = request.get("context");
    let member = |name: &str| given?.get(name)?.as_str();
    let mut labels = AlertLabels::new();
    let offered = given.and_then(|context| context.get("labels")?.as_object());
    // No more of a request's labels are looked at than this.
    for (key, value) in offered.into_iter().flatten().take(MAX_LABELS_OFFERED) {
        let Some(value) = value.as_str() else {
            continue;
        };
        let clean = |text: &str| !matches!(others, Some(m) if !matches!(m.scan(text.as_bytes()), Verdict::Allow));
        if clean(key) && clean(value) {
            labels.offer(matcher, key, value);
        }
    }
    let mut context = AlertContext::new()
        .actor_id(member("actor_id"))
        .source_application(member("source_application"))
        .session_id(member("session_id"))
        .model(member("model"))
        .agent_id(member("agent_id"))
        .run_id(member("run_id"))
        .task_id(member("task_id"))
        .labels(&labels)
        .screened(matcher);
    if let Some(others) = others {
        context = context.screened(others);
    }
    let outcome = match text(request, "outcome")? {
        "denied" => Outcome::Denied,
        "allowed" => Outcome::Allowed,
        "dry-run" => Outcome::DryRun,
        _ => return Err("`outcome` must be denied, allowed or dry-run".into()),
    };
    let event = Alert {
        time_ms: request
            .get("time_ms")
            .and_then(Value::as_u64)
            .ok_or("`time_ms` must be a whole number")?,
        uid: text(request, "uid")?,
        enforcement_point: text(request, "enforcement_point")?,
        request_reference: request.get("request_reference").and_then(Value::as_str),
        finding,
        outcome,
    }
    .to_ocsf_with_context(None, &context);
    Ok(json!({"result": "alert", "event": event}))
}

fn parse_trace(request: &Value) -> Result<Value, String> {
    let files = request
        .get("traces")
        .and_then(Value::as_array)
        .and_then(|files| {
            files
                .iter()
                .map(|file| BASE64.decode(file.as_str()?).ok())
                .collect::<Option<Vec<Vec<u8>>>>()
        })
        .ok_or("`traces` must be a list of files, each bytes in base64")?;
    Ok(match crate::coverage::count_traces(&files) {
        Ok(counts) => json!({
            "result": "accepted",
            "calls": counts.calls,
            "reads": counts.reads,
            "opaque": counts.opaque,
        }),
        Err((file, message)) => {
            let mut reply = json!({"result": "refused", "file": file + 1, "message": message});
            // The reader's errors start `line N: `.
            let line = message
                .strip_prefix("line ")
                .and_then(|rest| rest.split_once(':'))
                .and_then(|(number, _)| number.parse::<u64>().ok());
            if let Some(line) = line {
                reply["line"] = json!(line);
            }
            reply
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up token, and a manifest that holds it.
    const TOKEN: &str = "hk_adapter_test_0001_not_a_secret";

    fn encoded(bytes: &[u8]) -> String {
        BASE64.encode(bytes)
    }

    fn manifest() -> String {
        encoded(
            json!({"version": 1, "tokens": [{"id": "adapter-1", "token": TOKEN}]})
                .to_string()
                .as_bytes(),
        )
    }

    fn ask(request: Value) -> Value {
        answer(&request.to_string())
    }

    #[test]
    fn it_answers_one_line_for_each_request_line() {
        let input = format!(
            "{}\n\nnot json\n{}\n",
            json!({"id": 1, "op": "describe"}),
            json!({"id": 2, "op": "no-such-operation"}),
        );
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output).unwrap();
        let replies: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies.len(), 3);
        assert_eq!(replies[0]["id"], 1);
        assert_eq!(replies[0]["spec"], "1.1");
        assert_eq!(replies[1]["result"], "error");
        assert_eq!(replies[2], json!({"id": 2, "result": "unsupported"}));
    }

    #[test]
    fn a_scan_names_the_token_by_id_and_never_by_text() {
        let body = encoded(format!("KEY={TOKEN}").as_bytes());
        let whole = ask(json!({"id": 1, "op": "scan", "manifest": manifest(), "body": body}));
        assert_eq!(
            whole,
            json!({"id": 1, "result": "deny", "token_id": "adapter-1", "tenant": "default",
                   "pass": "exact", "offset": 4})
        );
        let split = ask(
            json!({"id": 1, "op": "scan", "manifest": manifest(), "body": body,
                               "split": [1, 9, 9, 20]}),
        );
        assert_eq!(split, whole);
        for request in [
            json!({"op": "scan", "manifest": manifest(), "body": body}),
            json!({"op": "load-manifest", "manifest": manifest()}),
            json!({"op": "deny-reply", "transport": "hook", "manifest": manifest(), "body": body}),
            json!({"op": "deny-reply", "transport": "http", "manifest": manifest(), "body": body}),
            json!({"op": "alert", "manifest": manifest(), "body": body, "outcome": "denied",
                   "time_ms": 1, "uid": "u", "enforcement_point": "hook-server"}),
            // A manifest that is refused because of what its token holds.
            json!({"op": "load-manifest", "manifest": encoded(
                json!({"version": 1, "tokens": [{"id": "a", "token": format!("{TOKEN} x")}]})
                    .to_string().as_bytes())}),
        ] {
            let reply = ask(request).to_string();
            assert!(!reply.contains(TOKEN), "{reply}");
            assert!(!reply.contains("\"error\""), "{reply}");
        }
    }

    #[test]
    fn the_gateway_and_the_hook_give_the_same_reply_body() {
        let body = encoded(format!("KEY={TOKEN}").as_bytes());
        for echo in [false, true] {
            let reply = |transport: &str| {
                ask(
                    json!({"op": "deny-reply", "transport": transport, "manifest": manifest(),
                           "body": body, "echo": echo}),
                )
            };
            let (hook, http) = (reply("hook"), reply("http"));
            assert_eq!(http["status"], 403);
            assert_eq!(hook["body"], http["body"]);
            assert_eq!(hook["body"].as_str().unwrap().contains(TOKEN), echo);
        }
        let clean = ask(
            json!({"op": "deny-reply", "transport": "http", "manifest": manifest(),
                               "body": encoded(b"nothing here")}),
        );
        assert_eq!(clean["result"], "allow");
    }

    #[test]
    fn a_condition_is_brought_about_and_not_assumed() {
        let escaped = encoded(br#"{"note":"caf\u00e9"}"#);
        for (transport, condition, status, reference) in [
            ("hook", "budget-exceeded", None, "budget-exceeded"),
            ("http", "budget-exceeded", Some(403), "budget-exceeded"),
            ("http", "body-too-large", Some(413), "body-too-large"),
            ("http", "body-encoded", Some(415), "body-encoded"),
        ] {
            let reply = ask(json!({"op": "deny-reply", "transport": transport,
                                   "manifest": manifest(), "body": escaped,
                                   "condition": condition}));
            assert_eq!(reply["result"], "deny", "{transport} {condition}");
            assert_eq!(reply.get("status").and_then(Value::as_u64), status);
            let body: Value = serde_json::from_str(reply["body"].as_str().unwrap()).unwrap();
            assert_eq!(body["reference_id"], reference);
        }
        // A body with nothing to decode cannot run out of budget.
        let plain = ask(
            json!({"op": "deny-reply", "transport": "hook", "manifest": manifest(),
                               "body": encoded(b"plain"), "condition": "budget-exceeded"}),
        );
        assert_eq!(plain["result"], "error");
    }

    #[test]
    fn traces_and_placements_go_through_the_cli_readers() {
        let record = |seq: u64| {
            json!({"version": 1, "run": "r", "seq": seq, "tool": "Read",
                   "reads": [{"path": "a", "kind": "file"}]})
            .to_string()
        };
        let good = encoded(format!("{}\n{}\n", record(1), record(2)).as_bytes());
        let reply = ask(json!({"op": "parse-trace", "traces": [good]}));
        assert_eq!(reply["result"], "accepted");
        assert_eq!((&reply["calls"], &reply["reads"]), (&json!(2), &json!(2)));
        // The run goes on in a second file, where its `seq` must still rise.
        let again = encoded(format!("\n{}\n", record(2)).as_bytes());
        let reply = ask(json!({"op": "parse-trace", "traces": [good, again]}));
        assert_eq!(
            (&reply["result"], &reply["file"], &reply["line"]),
            (&json!("refused"), &json!(2), &json!(2))
        );
        let placements = encoded(
            br#"{"version":1,"placements":[{"id":"a","surface":"file","location":".env"}]}"#,
        );
        let reply = ask(json!({"op": "load-placements", "placements": placements}));
        assert_eq!(reply, json!({"id": null, "result": "loaded", "count": 1}));
    }
}
