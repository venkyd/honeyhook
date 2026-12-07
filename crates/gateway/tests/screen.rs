// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Drives the middleware through its public API.
//!
//! Assertions on text that can hold a token use `assert!`, not `assert_eq!`,
//! so a failure never prints the token.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use honeyhook_alert::{Alerts, Target};
use honeyhook_core::{Limits, Matcher, Passes, Registry};
use honeyhook_gateway::{
    BudgetPolicy, MatcherHandle, MatcherSet, Screen, ScreenLayer, ScreenedBody,
};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full};
use serde_json::Value;
use tokio::sync::oneshot;
use tower::{Layer, Service, ServiceExt};

const TOKEN_A: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
const TOKEN_B: &str = "hh0a1b2c3d4e5f60718293a4b5";
/// Base64 of `export KEY=` followed by `TOKEN_A`.
const TOKEN_A_BASE64: &str = "ZXhwb3J0IEtFWT1oaDlmMmM2MWQwN2FiMzRlNWM4YTFmNmIzZA==";

// ---- A request body made of scripted steps ----

enum Step {
    Data(Bytes),
    Trailers(HeaderMap),
    /// Not ready until the sender fires or is dropped.
    Wait(oneshot::Receiver<()>),
    Fail,
}

struct TestBody(VecDeque<Step>);

#[derive(Debug)]
struct BodyFailed;

impl TestBody {
    fn of(pieces: &[&[u8]]) -> Self {
        Self(
            pieces
                .iter()
                .map(|piece| Step::Data(Bytes::copy_from_slice(piece)))
                .collect(),
        )
    }

    fn steps(steps: Vec<Step>) -> Self {
        Self(steps.into())
    }
}

impl Body for TestBody {
    type Data = Bytes;
    type Error = BodyFailed;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyFailed>>> {
        loop {
            match self.0.pop_front() {
                None => return Poll::Ready(None),
                Some(Step::Data(data)) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                Some(Step::Trailers(map)) => return Poll::Ready(Some(Ok(Frame::trailers(map)))),
                Some(Step::Fail) => return Poll::Ready(Some(Err(BodyFailed))),
                Some(Step::Wait(mut receiver)) => {
                    if Pin::new(&mut receiver).poll(cx).is_pending() {
                        self.0.push_front(Step::Wait(receiver));
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}

// ---- An inner service that records what it is given ----

/// One request as the inner service saw it.
struct Seen {
    headers: HeaderMap,
    data: Vec<Bytes>,
    trailers: Option<HeaderMap>,
    /// `Debug` of the body before it was read.
    body_debug: String,
}

impl Seen {
    fn bytes(&self) -> Vec<u8> {
        self.data.concat()
    }
}

#[derive(Clone, Default)]
struct Recorder {
    seen: Arc<Mutex<Vec<Seen>>>,
    calls: Arc<AtomicUsize>,
}

/// Not derived: the recorded bodies can hold a token.
impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Recorder({} calls)", self.calls())
    }
}

impl Recorder {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn take(&self) -> Vec<Seen> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

impl Service<Request<ScreenedBody<TestBody>>> for Recorder {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<ScreenedBody<TestBody>>) -> Self::Future {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let seen = Arc::clone(&self.seen);
        Box::pin(async move {
            let (parts, mut body) = request.into_parts();
            let mut record = Seen {
                headers: parts.headers,
                data: Vec::new(),
                trailers: None,
                body_debug: format!("{body:?}"),
            };
            while let Some(frame) = body.frame().await {
                match frame.expect("the test body does not fail here").into_data() {
                    Ok(data) => record.data.push(data),
                    Err(frame) => record.trailers = frame.into_trailers().ok(),
                }
            }
            seen.lock().unwrap().push(record);
            Ok(Response::new(Full::new(Bytes::from_static(b"upstream"))))
        })
    }
}

// ---- Helpers ----

fn set(tokens: &str, passes: Passes) -> MatcherSet {
    let registry = Registry::from_token_list(tokens).unwrap();
    MatcherSet::from_registry(&registry, passes, Limits::default()).unwrap()
}

fn layer(passes: Passes, policy: BudgetPolicy) -> ScreenLayer {
    ScreenLayer::new(MatcherHandle::new(set(TOKEN_A, passes)), policy)
}

fn post(body: TestBody) -> Request<TestBody> {
    Request::post("/v1/messages").body(body).unwrap()
}

/// Sends one request and returns the status and the response body.
async fn send(service: &Screen<Recorder>, request: Request<TestBody>) -> (StatusCode, Bytes) {
    let response = service.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

fn reference_id(reply: &Bytes) -> String {
    let reply: Value = serde_json::from_slice(reply).expect("the reply is JSON");
    assert_eq!(reply["action"], "deny");
    reply["reference_id"].as_str().unwrap().to_owned()
}

fn holds(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// An alert writer that appends to a file of its own.
fn alert_file(name: &str) -> (Arc<Alerts>, PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "honeyhook-gateway-test-{}-{name}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let alerts = Alerts::start(vec![Target::File(path.clone())], |problem| {
        panic!("{problem}")
    })
    .unwrap();
    (Arc::new(alerts), path)
}

/// Waits for every queued alert to be written, then returns the file's text.
/// Every other holder of `alerts` must have been dropped.
fn written(alerts: Arc<Alerts>, path: PathBuf) -> String {
    let Ok(alerts) = Arc::try_unwrap(alerts) else {
        panic!("the alert writer is still shared");
    };
    alerts.close();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    text
}

fn events(text: &str) -> Vec<Value> {
    text.lines()
        .map(|line| serde_json::from_str(line).expect("each alert is one line of JSON"))
        .collect()
}

// ---- Tests ----

#[tokio::test]
async fn a_token_in_one_frame_is_denied_and_the_inner_service_is_not_called() {
    let recorder = Recorder::default();
    let service = layer(Passes::EXACT, BudgetPolicy::Deny).layer(recorder.clone());
    let body = format!("{{\"prompt\":\"KEY={TOKEN_A}\"}}");

    let response = service
        .clone()
        .oneshot(post(TestBody::of(&[body.as_bytes()])))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert!(response.body().is_refusal());
    let reply = response.into_body().collect().await.unwrap().to_bytes();

    assert_eq!(reference_id(&reply), "canary-1");
    assert!(!holds(&reply, TOKEN_A), "the reply holds the token");
    assert_eq!(recorder.calls(), 0);
}

#[tokio::test]
async fn a_token_split_across_frames_is_denied_wherever_the_split_falls() {
    let recorder = Recorder::default();
    let service = layer(Passes::EXACT, BudgetPolicy::Deny).layer(recorder.clone());
    let body = format!("export KEY={TOKEN_A} # and more");
    let bytes = body.as_bytes();

    for split in 0..=bytes.len() {
        let request = post(TestBody::of(&[&bytes[..split], &bytes[split..]]));
        let (status, reply) = send(&service, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "split at {split}");
        assert_eq!(reference_id(&reply), "canary-1");
    }
    // One byte per frame.
    let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
    let (status, _) = send(&service, post(TestBody::of(&pieces))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(recorder.calls(), 0);
}

#[tokio::test]
async fn a_clean_body_reaches_the_inner_service_byte_for_byte() {
    let recorder = Recorder::default();
    let service = layer(Passes::ALL, BudgetPolicy::Deny).layer(recorder.clone());
    let frames: [&[u8]; 4] = [b"{\"model\":\"m\",", b"", b"\"prompt\":\"hello\"", b"}\n"];
    let mut trailers = HeaderMap::new();
    trailers.insert("x-checksum", HeaderValue::from_static("abc"));
    let mut steps: Vec<Step> = frames
        .iter()
        .map(|frame| Step::Data(Bytes::from_static(frame)))
        .collect();
    steps.push(Step::Trailers(trailers.clone()));
    let mut request = post(TestBody::steps(steps));
    request
        .headers_mut()
        .insert("authorization", HeaderValue::from_static("Bearer k"));

    let (status, reply) = send(&service, request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&reply[..], b"upstream");

    let seen = recorder.take();
    assert_eq!(seen.len(), 1);
    // The same frames, not only the same bytes.
    assert_eq!(seen[0].data, frames);
    assert_eq!(seen[0].trailers.as_ref(), Some(&trailers));
    assert_eq!(seen[0].headers["authorization"], "Bearer k");
}

#[tokio::test]
async fn an_empty_body_is_allowed() {
    let recorder = Recorder::default();
    let service = layer(Passes::ALL, BudgetPolicy::Deny).layer(recorder.clone());
    let (status, _) = send(&service, post(TestBody::of(&[]))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(recorder.take()[0].data.is_empty());
}

#[tokio::test]
async fn an_encoded_token_is_denied_when_the_decoding_passes_are_on() {
    let body = format!("{{\"file\":\"{TOKEN_A_BASE64}\"}}");
    let bytes = body.as_bytes();
    let middle = bytes.len() / 2;
    let bodies = || {
        [
            TestBody::of(&[bytes]),
            TestBody::of(&[&bytes[..middle], &bytes[middle..]]),
        ]
    };

    let recorder = Recorder::default();
    let decoding = layer(Passes::ALL, BudgetPolicy::Deny).layer(recorder.clone());
    for body in bodies() {
        let (status, reply) = send(&decoding, post(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(reference_id(&reply), "canary-1");
    }
    assert_eq!(recorder.calls(), 0);

    // The exact pass alone does not see through base64.
    let exact = layer(Passes::EXACT, BudgetPolicy::Deny).layer(recorder.clone());
    for body in bodies() {
        let (status, _) = send(&exact, post(body)).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(recorder.calls(), 2);
}

#[tokio::test]
async fn a_token_in_a_large_single_frame_is_found_across_scan_pieces() {
    let recorder = Recorder::default();
    let service = layer(Passes::EXACT, BudgetPolicy::Deny).layer(recorder.clone());
    // The frame is scanned in 64 KiB pieces; put the token across the first
    // boundary, and in a second body far beyond it.
    let piece = 64 * 1024;
    for start in [piece - 10, 5 * piece + 123] {
        let mut body = vec![b'x'; 6 * piece];
        body[start..start + TOKEN_A.len()].copy_from_slice(TOKEN_A.as_bytes());
        let (status, _) = send(&service, post(TestBody::of(&[&body]))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "token at {start}");
    }
    let clean = vec![b'x'; 6 * piece];
    let (status, _) = send(&service, post(TestBody::of(&[&clean]))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(recorder.take()[0].bytes() == clean);
}

#[tokio::test]
async fn an_oversized_body_is_refused_when_failing_closed() {
    let (alerts, path) = alert_file("oversized-closed");
    let recorder = Recorder::default();
    let service = layer(Passes::EXACT, BudgetPolicy::Deny)
        .max_body_bytes(100)
        .alerts(Arc::clone(&alerts))
        .layer(recorder.clone());

    // Exactly at the limit is not oversized.
    let (status, _) = send(&service, post(TestBody::of(&[&[b'a'; 60], &[b'b'; 40]]))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorder.calls(), 1);

    let (status, reply) = send(&service, post(TestBody::of(&[&[b'a'; 60], &[b'b'; 41]]))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(reference_id(&reply), "body-too-large");
    assert_eq!(recorder.calls(), 1);

    // A token inside the limit is still reported as a token.
    let body = format!("{TOKEN_A}{}", "c".repeat(200));
    let (status, reply) = send(&service, post(TestBody::of(&[body.as_bytes()]))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(reference_id(&reply), "canary-1");
    assert_eq!(recorder.calls(), 1);

    drop(service);
    let events = events(&written(alerts, path));
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["disposition"], "Blocked");
    assert_eq!(events[0]["severity"], "Medium");
    assert!(events[0]["unmapped"].get("token_id").is_none());
    assert_eq!(events[1]["unmapped"]["token_id"], "canary-1");
}

#[tokio::test]
async fn an_oversized_body_goes_through_whole_when_failing_open() {
    let (alerts, path) = alert_file("oversized-open");
    let recorder = Recorder::default();
    let service = layer(Passes::EXACT, BudgetPolicy::Allow)
        .max_body_bytes(100)
        .alerts(Arc::clone(&alerts))
        .layer(recorder.clone());

    let frames: [&[u8]; 4] = [&[b'a'; 60], &[b'b'; 41], &[b'c'; 500], b"the end"];
    let (status, _) = send(&service, post(TestBody::of(&frames))).await;
    assert_eq!(status, StatusCode::OK);
    let seen = recorder.take();
    assert_eq!(seen[0].data, frames);

    // Only what is within the limit is screened: a token there is denied,
    // one beyond it is not seen.
    let within = format!("{TOKEN_A}{}", "c".repeat(200));
    let (status, _) = send(&service, post(TestBody::of(&[within.as_bytes()]))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let beyond = format!("{}{TOKEN_A}", "c".repeat(200));
    let (status, _) = send(&service, post(TestBody::of(&[beyond.as_bytes()]))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(recorder.take()[0].bytes() == beyond.as_bytes());

    drop(service);
    let events = events(&written(alerts, path));
    assert_eq!(events.len(), 3);
    for index in [0, 2] {
        assert_eq!(events[index]["disposition"], "Allowed");
        assert_eq!(events[index]["unmapped"]["dry_run"], false);
        assert!(events[index]["unmapped"].get("token_id").is_none());
    }
    assert_eq!(events[1]["disposition"], "Blocked");
}

#[tokio::test]
async fn an_exceeded_decode_budget_follows_the_policy() {
    let tight = || {
        let registry = Registry::from_token_list(TOKEN_A).unwrap();
        let limits = Limits {
            max_depth: 2,
            max_decoded_bytes: 16,
            max_time: None,
        };
        MatcherHandle::new(MatcherSet::from_registry(&registry, Passes::ALL, limits).unwrap())
    };
    // A long base64 run: decoding it would go past 16 bytes.
    let body = "BwcH".repeat(100);

    let (alerts, path) = alert_file("budget");
    let recorder = Recorder::default();
    let closed = ScreenLayer::new(tight(), BudgetPolicy::Deny)
        .alerts(Arc::clone(&alerts))
        .layer(recorder.clone());
    let (status, reply) = send(&closed, post(TestBody::of(&[body.as_bytes()]))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(reference_id(&reply), "budget-exceeded");
    assert_eq!(recorder.calls(), 0);

    let open = ScreenLayer::new(tight(), BudgetPolicy::Allow)
        .alerts(Arc::clone(&alerts))
        .layer(recorder.clone());
    let (status, _) = send(&open, post(TestBody::of(&[body.as_bytes()]))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorder.take()[0].bytes(), body.as_bytes());

    // A token after the budget ran out is still a deny, under either policy.
    let request = post(TestBody::of(&[body.as_bytes(), b" ", TOKEN_A.as_bytes()]));
    let (status, reply) = send(&open, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(reference_id(&reply), "canary-1");

    drop((closed, open));
    let events = events(&written(alerts, path));
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["disposition"], "Blocked");
    assert_eq!(
        events[0]["finding_info"]["analytic"]["uid"],
        "decode-budget"
    );
    assert_eq!(events[1]["disposition"], "Allowed");
    assert_eq!(events[2]["unmapped"]["token_id"], "canary-1");
}

#[tokio::test]
async fn dry_run_lets_every_request_through_and_marks_its_alerts() {
    let (alerts, path) = alert_file("dry-run");
    let recorder = Recorder::default();
    let service = layer(Passes::EXACT, BudgetPolicy::Deny)
        .dry_run(true)
        .max_body_bytes(1000)
        .alerts(Arc::clone(&alerts))
        .layer(recorder.clone());

    // A token: the frames after it are passed on too.
    let first = format!("KEY={TOKEN_A}");
    let frames: [&[u8]; 3] = [b"before ", first.as_bytes(), b" after"];
    let (status, reply) = send(&service, post(TestBody::of(&frames))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&reply[..], b"upstream");
    assert!(recorder.take()[0].data == frames);

    // An oversized body under the fail-closed policy.
    let large = vec![b'z'; 1001];
    let (status, _) = send(&service, post(TestBody::of(&[&large]))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorder.take()[0].bytes(), large);

    // A clean request raises nothing.
    let (status, _) = send(&service, post(TestBody::of(&[b"clean"]))).await;
    assert_eq!(status, StatusCode::OK);

    drop(service);
    let events = events(&written(alerts, path));
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event["unmapped"]["dry_run"], true);
        assert_eq!(event["action"], "Allowed");
        assert_eq!(event["disposition"], "Logged");
    }
    assert_eq!(events[0]["unmapped"]["token_id"], "canary-1");
    assert!(events[1]["unmapped"].get("token_id").is_none());
}

#[tokio::test]
async fn an_alert_names_the_token_by_id_and_carries_the_request_reference() {
    let (alerts, path) = alert_file("contents");
    let recorder = Recorder::default();
    let base = layer(Passes::ALL, BudgetPolicy::Deny).alerts(Arc::clone(&alerts));
    let default_header = base.clone().layer(recorder.clone());
    let custom_header = base
        .request_id_header(HeaderName::from_static("x-trace"))
        .layer(recorder.clone());

    let denied = |header: &'static str, value: &str, body: &str| {
        let mut request = post(TestBody::of(&[body.as_bytes()]));
        request
            .headers_mut()
            .insert(header, HeaderValue::from_str(value).unwrap());
        request
    };
    let plain = format!("KEY={TOKEN_A}");
    let encoded = format!("\"{TOKEN_A_BASE64}\"");

    // 1: the default header. 2: a configured header, and an encoded token.
    // 3: no reference. 4: a reference that is itself the token.
    let (status, _) = send(&default_header, denied("x-request-id", "req-42", &plain)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    send(&custom_header, denied("x-trace", "trace-7", &encoded)).await;
    send(&custom_header, denied("x-request-id", "req-43", &plain)).await;
    send(&default_header, denied("x-request-id", TOKEN_A, &plain)).await;

    drop((default_header, custom_header));
    let text = written(alerts, path);
    assert!(!text.contains(TOKEN_A), "an alert holds the token");
    assert!(
        !text.contains(TOKEN_A_BASE64),
        "an alert holds the encoded token"
    );

    let events = events(&text);
    assert_eq!(events.len(), 4);
    assert_eq!(events[0]["metadata"]["correlation_uid"], "req-42");
    assert_eq!(events[0]["class_uid"], 2004);
    assert_eq!(events[0]["action"], "Denied");
    assert_eq!(
        events[0]["unmapped"],
        serde_json::json!({
            "enforcement_point": "gateway",
            "dry_run": false,
            "token_id": "canary-1",
            "tenant": "default",
            "pass": "exact",
        })
    );
    assert_eq!(events[1]["metadata"]["correlation_uid"], "trace-7");
    assert_eq!(events[1]["unmapped"]["pass"], "base64");
    assert!(events[2]["metadata"].get("correlation_uid").is_none());
    assert!(events[3]["metadata"].get("correlation_uid").is_none());

    // Each alert has its own id.
    let mut uids: Vec<&str> = events
        .iter()
        .map(|event| event["metadata"]["uid"].as_str().unwrap())
        .collect();
    assert!(uids.iter().all(|uid| uid.starts_with("gateway-")));
    uids.sort_unstable();
    uids.dedup();
    assert_eq!(uids.len(), 4);
}

#[tokio::test]
async fn the_tenant_header_chooses_whose_tokens_are_checked() {
    let manifest = format!(
        r#"{{"version":1,"tokens":[
            {{"id":"pay-1","tenant":"payments","token":"{TOKEN_A}"}},
            {{"id":"search-1","tenant":"search","token":"{TOKEN_B}"}}
        ]}}"#
    );
    let registry = Registry::from_manifest(manifest.as_bytes()).unwrap();
    let set = MatcherSet::from_registry(&registry, Passes::EXACT, Limits::default()).unwrap();
    assert!(set.has_tenant("payments") && set.has_tenant("search"));
    assert!(!set.has_tenant("nobody"));

    let recorder = Recorder::default();
    let layer = ScreenLayer::new(MatcherHandle::new(set), BudgetPolicy::Deny);
    let routed = layer
        .clone()
        .tenant_header(HeaderName::from_static("x-tenant"))
        .layer(recorder.clone());
    let unrouted = layer.layer(recorder.clone());

    let request = |tenant: Option<&'static str>, token: &str| {
        let mut request = post(TestBody::of(&[b"KEY=", token.as_bytes()]));
        if let Some(tenant) = tenant {
            request
                .headers_mut()
                .insert("x-tenant", HeaderValue::from_static(tenant));
        }
        request
    };
    // (tenant header, token in the body, id of the token expected to deny)
    let cases = [
        (Some("payments"), TOKEN_A, Some("pay-1")),
        (Some("payments"), TOKEN_B, None),
        (Some("search"), TOKEN_B, Some("search-1")),
        (Some("search"), TOKEN_A, None),
        // No tenant, or one the set does not know: every tenant's tokens.
        (None, TOKEN_A, Some("pay-1")),
        (None, TOKEN_B, Some("search-1")),
        (Some("nobody"), TOKEN_B, Some("search-1")),
    ];
    for (index, (tenant, token, expected)) in cases.into_iter().enumerate() {
        let (status, reply) = send(&routed, request(tenant, token)).await;
        match expected {
            Some(id) => {
                assert_eq!(status, StatusCode::FORBIDDEN, "case {index}");
                assert_eq!(reference_id(&reply), id, "case {index}");
            }
            None => assert_eq!(status, StatusCode::OK, "case {index}"),
        }
    }

    // Without a configured tenant header, the header means nothing.
    let (status, _) = send(&unrouted, request(Some("payments"), TOKEN_B)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_replaced_matcher_serves_new_requests_while_one_in_flight_keeps_the_old() {
    let handle = MatcherHandle::new(set(TOKEN_A, Passes::EXACT));
    let recorder = Recorder::default();
    let service = ScreenLayer::new(handle.clone(), BudgetPolicy::Deny).layer(recorder.clone());

    // A request whose body stops half-way through the old token.
    let (release, gate) = oneshot::channel();
    let (first, second) = TOKEN_A.split_at(10);
    let slow = TestBody::steps(vec![
        Step::Data(Bytes::copy_from_slice(first.as_bytes())),
        Step::Wait(gate),
        Step::Data(Bytes::copy_from_slice(second.as_bytes())),
    ]);
    let in_flight = tokio::spawn(service.clone().oneshot(post(slow)));
    // Let it start and reach the gate.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!in_flight.is_finished());

    // The old token is retired and a new one loaded.
    handle.replace(set(TOKEN_B, Passes::EXACT));

    // New requests are checked against the new token only.
    let (status, _) = send(&service, post(TestBody::of(&[TOKEN_A.as_bytes()]))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, reply) = send(&service, post(TestBody::of(&[TOKEN_B.as_bytes()]))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(reference_id(&reply), "canary-1");

    // The request in flight finishes on the matcher it started with.
    release.send(()).unwrap();
    let response = in_flight.await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(recorder.calls(), 1);
}

#[tokio::test]
async fn a_body_that_fails_is_answered_with_400_and_not_forwarded() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let recorder = Recorder::default();
    let service = layer(Passes::EXACT, BudgetPolicy::Allow)
        .report(move |line| sink.lock().unwrap().push(line.to_owned()))
        .layer(recorder.clone());

    let body = TestBody::steps(vec![Step::Data(Bytes::from_static(b"start")), Step::Fail]);
    let (status, reply) = send(&service, post(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reference_id(&reply), "body-unreadable");
    assert_eq!(recorder.calls(), 0);
    assert_eq!(
        *lines.lock().unwrap(),
        ["refused: the request body could not be read"]
    );
}

#[tokio::test]
async fn the_token_is_in_the_reply_only_when_echo_is_on() {
    let recorder = Recorder::default();
    let quiet = layer(Passes::ALL, BudgetPolicy::Deny).layer(recorder.clone());
    let echoing = layer(Passes::ALL, BudgetPolicy::Deny)
        .echo_token(true)
        .layer(recorder.clone());
    let body = format!("\"{TOKEN_A_BASE64}\"");

    let (_, reply) = send(&quiet, post(TestBody::of(&[body.as_bytes()]))).await;
    assert!(!holds(&reply, TOKEN_A) && !holds(&reply, TOKEN_A_BASE64));

    // Echoed as planted, not as it was encoded in the request.
    let (status, reply) = send(&echoing, post(TestBody::of(&[body.as_bytes()]))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(holds(&reply, TOKEN_A));
    assert_eq!(reference_id(&reply), "canary-1");
}

#[tokio::test]
async fn no_token_text_in_debug_output_or_log_lines() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let handle = MatcherHandle::new(
        MatcherSet::new(
            Matcher::for_registry(&Registry::from_token_list(TOKEN_A).unwrap()).unwrap(),
        )
        .with_tenant(
            "team",
            Matcher::for_registry(&Registry::from_token_list(TOKEN_B).unwrap()).unwrap(),
        ),
    );
    let recorder = Recorder::default();
    let layer = ScreenLayer::new(handle.clone(), BudgetPolicy::Deny)
        .echo_token(true)
        .report(move |line| sink.lock().unwrap().push(line.to_owned()));
    let denying = layer.clone().layer(recorder.clone());
    let dry = layer.clone().dry_run(true).layer(recorder.clone());
    let body = format!("KEY={TOKEN_A}");

    let mut shown = vec![
        format!("{layer:?}"),
        format!("{denying:?}"),
        format!("{handle:?}"),
        format!("{:?}", handle.current()),
    ];

    // A refusal that echoes the token: the response and its body.
    let response = denying
        .clone()
        .oneshot(post(TestBody::of(&[body.as_bytes()])))
        .await
        .unwrap();
    shown.push(format!("{response:?}"));
    shown.push(format!("{:?}", response.body()));

    // A dry run hands the inner service a body that holds the token.
    let (status, _) = send(&dry, post(TestBody::of(&[body.as_bytes()]))).await;
    assert_eq!(status, StatusCode::OK);
    let seen = recorder.take();
    assert!(seen[0].bytes() == body.as_bytes());
    assert!(seen[0].body_debug.contains("held_bytes"));
    shown.push(seen[0].body_debug.clone());

    let lines = lines.lock().unwrap();
    assert_eq!(
        *lines,
        [
            "refused: token canary-1",
            "dry-run, would have refused: token canary-1"
        ]
    );
    shown.extend(lines.iter().cloned());

    for (index, text) in shown.iter().enumerate() {
        assert!(!text.is_empty());
        assert!(
            !text.contains(TOKEN_A) && !text.contains(TOKEN_B),
            "output {index} holds a token"
        );
        // Not even part of one.
        assert!(
            !text.contains(&TOKEN_A[..8]),
            "output {index} holds part of a token"
        );
    }
}
