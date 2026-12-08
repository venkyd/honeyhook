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
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use honeyhook_alert::{Alerts, Target};
use honeyhook_core::{Limits, Matcher, Passes, Registry};
use honeyhook_gateway::{
    AlertLabelError, BudgetPolicy, MatcherHandle, MatcherSet, Screen, ScreenLayer, ScreenedBody,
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
    /// The same data frame, this many times.
    Repeat(usize, Bytes),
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
                Some(Step::Repeat(0, _)) => {}
                Some(Step::Repeat(times, data)) => {
                    self.0.push_front(Step::Repeat(times - 1, data.clone()));
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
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

    /// How many frames the body held when the inner service was given it.
    fn held_frames(&self) -> usize {
        let (_, rest) = self.body_debug.split_once("held_frames: ").unwrap();
        let digits = rest.split(|c: char| !c.is_ascii_digit()).next().unwrap();
        digits.parse().unwrap()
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
    // The same frames, not only the same bytes; but an empty frame carries
    // nothing and is not passed on.
    let kept: [&[u8]; 3] = [frames[0], frames[2], frames[3]];
    assert_eq!(seen[0].data, kept);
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
async fn an_alert_says_who_made_the_request_when_headers_are_named_for_it() {
    let (alerts, path) = alert_file("context");
    let recorder = Recorder::default();
    let name = HeaderName::from_static;
    let service = layer(Passes::ALL, BudgetPolicy::Deny)
        .alerts(Arc::clone(&alerts))
        .actor_header(name("x-actor"))
        .source_application_header(name("x-app"))
        .session_header(name("x-session"))
        .model_header(name("x-model"))
        .agent_header(name("x-agent"))
        .run_header(name("x-run"))
        .task_header(name("x-task"))
        .alert_label("env", "prod")
        .unwrap()
        .alert_label("team", "payments")
        .unwrap()
        .alert_label_header("ticket", name("x-ticket"))
        .unwrap()
        .alert_label_header("team", name("x-team"))
        .unwrap()
        .layer(recorder.clone());

    let request = |headers: &[(&'static str, &[u8])], body: &str| {
        let mut request = post(TestBody::of(&[body.as_bytes()]));
        for (header, value) in headers {
            request
                .headers_mut()
                .append(*header, HeaderValue::from_bytes(value).unwrap());
        }
        request
    };
    let plain = format!("KEY={TOKEN_A}");
    let long = "s".repeat(257);
    let holds_token = format!("session-{TOKEN_A}");

    // 1: every header, once.
    send(
        &service,
        request(
            &[
                ("x-actor", b"user_made_up_01"),
                ("x-app", b"claude-code"),
                ("x-agent", b"build-fixer"),
                ("x-run", b"run-0007"),
                ("x-session", b"session-41"),
                ("x-task", b"nightly-triage"),
                ("x-model", b"example-model"),
                ("x-ticket", b"made-up-41"),
                ("x-team", b"from-the-request"),
            ],
            &plain,
        ),
    )
    .await;
    // 2: values that may not be used: a token, plain and encoded; too long;
    // repeated; not UTF-8; empty; a control character. The model is fine.
    send(
        &service,
        request(
            &[
                ("x-actor", holds_token.as_bytes()),
                ("x-agent", TOKEN_A_BASE64.as_bytes()),
                ("x-session", long.as_bytes()),
                ("x-task", b"one"),
                ("x-task", b"two"),
                ("x-model", "mod\u{e8}le-7".as_bytes()),
                ("x-ticket", &[0xff, 0xfe]),
            ],
            &plain,
        ),
    )
    .await;
    send(
        &service,
        request(
            &[
                ("x-actor", b""),
                ("x-app", b"a\tb"),
                ("x-run", TOKEN_A.as_bytes()),
                ("x-ticket", TOKEN_A.as_bytes()),
            ],
            &plain,
        ),
    )
    .await;
    // 4: a clean request with the headers raises no alert.
    let (status, _) = send(
        &service,
        request(&[("x-actor", b"user_made_up_01")], "clean"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    drop(service);
    let text = written(alerts, path);
    assert!(!text.contains(TOKEN_A), "an alert holds the token");
    assert!(
        !text.contains(TOKEN_A_BASE64),
        "an alert holds the encoded token"
    );
    let events = events(&text);
    assert_eq!(events.len(), 3);
    assert_eq!(
        events[0]["unmapped"],
        serde_json::json!({
            "enforcement_point": "gateway",
            "dry_run": false,
            "token_id": "canary-1",
            "tenant": "default",
            "pass": "exact",
            "actor_id": "user_made_up_01",
            "source_application": "claude-code",
            "session_id": "session-41",
            "model": "example-model",
            "agent_id": "build-fixer",
            "run_id": "run-0007",
            "task_id": "nightly-triage",
            // The label set in code wins over the header's.
            "labels": {"env": "prod", "team": "payments", "ticket": "made-up-41"},
        })
    );
    let fixed = serde_json::json!({"env": "prod", "team": "payments"});
    let unmapped = events[1]["unmapped"].as_object().unwrap();
    assert_eq!(unmapped["model"], "mod\u{e8}le-7");
    assert_eq!(unmapped["labels"], fixed);
    assert_eq!(unmapped.len(), 7, "five members, the model and the labels");
    let unmapped = events[2]["unmapped"].as_object().unwrap();
    assert_eq!(unmapped["labels"], fixed);
    assert_eq!(unmapped.len(), 6);
}

#[tokio::test]
async fn caller_context_is_in_dry_run_and_unscreened_alerts_and_bad_labels_are_refused() {
    let (alerts, path) = alert_file("context-dry");
    let recorder = Recorder::default();
    let name = HeaderName::from_static;
    let service = layer(Passes::EXACT, BudgetPolicy::Allow)
        .alerts(Arc::clone(&alerts))
        .dry_run(true)
        .session_header(name("x-session"))
        .layer(recorder.clone());
    let mut found = post(TestBody::of(&[TOKEN_A.as_bytes()]));
    found
        .headers_mut()
        .insert("x-session", HeaderValue::from_static("session-41"));
    let mut encoded = post(TestBody::of(&[b"compressed"]));
    encoded
        .headers_mut()
        .insert("x-session", HeaderValue::from_static("session-42"));
    encoded
        .headers_mut()
        .insert("content-encoding", HeaderValue::from_static("gzip"));
    send(&service, found).await;
    send(&service, encoded).await;
    drop(service);
    let events = events(&written(alerts, path));
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["unmapped"]["dry_run"], true);
    assert_eq!(events[0]["unmapped"]["session_id"], "session-41");
    assert_eq!(events[1]["severity"], "Medium");
    assert_eq!(events[1]["unmapped"]["session_id"], "session-42");

    let base = || layer(Passes::EXACT, BudgetPolicy::Deny);
    assert_eq!(
        base().alert_label("Env", "prod").unwrap_err(),
        AlertLabelError::Key
    );
    assert_eq!(
        base().alert_label("env", "").unwrap_err(),
        AlertLabelError::Value
    );
    assert_eq!(
        base()
            .alert_label("env", "a")
            .unwrap()
            .alert_label("env", "b")
            .unwrap_err(),
        AlertLabelError::Duplicate
    );
    assert_eq!(
        base()
            .alert_label_header("no spaces", name("x-a"))
            .unwrap_err(),
        AlertLabelError::Key
    );
    assert_eq!(
        base()
            .alert_label_header("a", name("x-a"))
            .unwrap()
            .alert_label_header("a", name("x-b"))
            .unwrap_err(),
        AlertLabelError::Duplicate
    );
    let mut many = base();
    for n in 0..16 {
        many = many.alert_label(&format!("k{n}"), "v").unwrap();
        many = many
            .alert_label_header(&format!("h{n}"), name("x-a"))
            .unwrap();
    }
    assert_eq!(
        many.clone().alert_label("more", "v").unwrap_err(),
        AlertLabelError::TooMany
    );
    assert_eq!(
        many.alert_label_header("more", name("x-a")).unwrap_err(),
        AlertLabelError::TooMany
    );
}

/// The caller-context members an alert's `unmapped` object has.
fn members_in(unmapped: &Value) -> Vec<&'static str> {
    [
        "actor_id",
        "source_application",
        "session_id",
        "model",
        "agent_id",
        "run_id",
        "task_id",
    ]
    .into_iter()
    .filter(|name| unmapped.get(name).is_some())
    .collect()
}

#[tokio::test]
async fn what_an_alert_takes_from_headers_is_screened_with_the_request_s_own_matcher_too() {
    let name = HeaderName::from_static;
    let matcher = |tokens: &str, passes: Passes| {
        let registry = Registry::from_token_list(tokens).unwrap();
        Matcher::for_registry(&registry)
            .unwrap()
            .with_passes(passes)
    };
    // Nothing makes the matcher for every tenant cover a tenant's own:
    // 1. it searches exactly, the tenant's matcher decodes too;
    // 2. it does not have the tenant's token at all.
    // In both the request holds the token in the form its own matcher
    // finds, in the body and in every header the alert reads.
    let cases = [
        (
            "passes",
            matcher(TOKEN_A, Passes::EXACT),
            matcher(TOKEN_A, Passes::ALL),
            TOKEN_A_BASE64,
        ),
        (
            "tokens",
            matcher(TOKEN_B, Passes::EXACT),
            matcher(TOKEN_A, Passes::EXACT),
            TOKEN_A,
        ),
    ];
    for (case, all, own, carried) in cases {
        let (alerts, path) = alert_file(&format!("own-matcher-{case}"));
        let set = MatcherSet::new(all).with_tenant("payments", own);
        let service = ScreenLayer::new(MatcherHandle::new(set), BudgetPolicy::Deny)
            .alerts(Arc::clone(&alerts))
            .tenant_header(name("x-tenant"))
            .actor_header(name("x-actor"))
            .session_header(name("x-session"))
            .alert_label_header("note", name("x-note"))
            .unwrap()
            .alert_label_header("team", name("x-team"))
            .unwrap()
            .layer(Recorder::default());
        let mut request = post(TestBody::of(&[carried.as_bytes()]));
        for (header, value) in [
            ("x-tenant", "payments"),
            ("x-actor", carried),
            ("x-session", "session-41"),
            ("x-note", carried),
            ("x-team", "payments"),
            ("x-request-id", carried),
        ] {
            request
                .headers_mut()
                .insert(header, HeaderValue::from_str(value).unwrap());
        }
        let (status, _) = send(&service, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{case}");
        drop(service);
        let text = written(alerts, path);
        // Booleans, so that a failure prints no token text.
        assert!(!text.contains(carried), "{case}: the alert holds the token");
        let events = events(&text);
        assert!(events.len() == 1, "{case}");
        let unmapped = &events[0]["unmapped"];
        assert!(members_in(unmapped) == ["session_id"], "{case}: the member");
        assert!(
            unmapped["labels"] == serde_json::json!({"team": "payments"}),
            "{case}: the label"
        );
        assert!(
            events[0]["metadata"].get("correlation_uid").is_none(),
            "{case}: the reference"
        );
    }
}

#[tokio::test]
async fn a_header_with_another_tenant_s_token_or_a_piece_of_one_is_left_out() {
    let name = HeaderName::from_static;
    let manifest = format!(
        r#"{{"version":1,"tokens":[
            {{"id":"pay-1","tenant":"payments","token":"{TOKEN_A}"}},
            {{"id":"search-1","tenant":"search","token":"{TOKEN_B}"}}
        ]}}"#
    );
    let registry = Registry::from_manifest(manifest.as_bytes()).unwrap();
    let set = MatcherSet::from_registry(&registry, Passes::EXACT, Limits::default()).unwrap();
    let (alerts, path) = alert_file("other-tenant");
    let service = ScreenLayer::new(MatcherHandle::new(set), BudgetPolicy::Deny)
        .alerts(Arc::clone(&alerts))
        .tenant_header(name("x-tenant"))
        .actor_header(name("x-actor"))
        .session_header(name("x-session"))
        .model_header(name("x-model"))
        .agent_header(name("x-agent"))
        .alert_label("env", "prod")
        .unwrap()
        .alert_label_header("note", name("x-note"))
        .unwrap()
        .layer(Recorder::default());
    let (first, second) = TOKEN_B.split_at(TOKEN_B.len() / 2);
    let requests = [
        // The other tenant's whole token in one header.
        vec![("x-actor", TOKEN_B), ("x-session", "session-41")],
        // That token cut in two, in headers written one after the other.
        vec![
            ("x-actor", "user_made_up_01"),
            ("x-session", first),
            ("x-model", second),
        ],
        // The same two pieces with another value between them.
        vec![
            ("x-session", first),
            ("x-model", "example-model"),
            ("x-agent", second),
        ],
        // The second piece in a label: `note` is written before its value.
        vec![("x-session", first), ("x-note", second)],
    ];
    for headers in requests {
        let mut request = post(TestBody::of(&[TOKEN_A.as_bytes()]));
        request
            .headers_mut()
            .insert("x-tenant", HeaderValue::from_static("payments"));
        for (header, value) in headers {
            request
                .headers_mut()
                .insert(header, HeaderValue::from_str(value).unwrap());
        }
        let (status, reply) = send(&service, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(reference_id(&reply), "pay-1");
    }
    drop(service);
    let text = written(alerts, path);
    assert!(!text.contains(TOKEN_B) && !text.contains(TOKEN_A));
    let events = events(&text);
    assert!(events.len() == 4);
    let unmapped = |index: usize| &events[index]["unmapped"];
    assert!(
        members_in(unmapped(0)) == ["session_id"],
        "another tenant's token"
    );
    // Joined, the values hold the token: everything from the request goes,
    // and the label the operator set stays.
    assert!(members_in(unmapped(1)).is_empty(), "a token in two headers");
    assert!(unmapped(1)["labels"] == serde_json::json!({"env": "prod"}));
    assert!(
        members_in(unmapped(2)) == ["session_id", "model", "agent_id"],
        "pieces that do not meet"
    );
    assert!(
        members_in(unmapped(3)) == ["session_id"],
        "a piece in a label"
    );
    assert!(unmapped(3)["labels"].as_object().unwrap().len() == 2);
}

#[tokio::test]
async fn caller_context_is_in_budget_oversized_and_unreadable_alerts() {
    let name = HeaderName::from_static;
    let registry = Registry::from_token_list(TOKEN_A).unwrap();
    let limits = Limits {
        max_depth: 2,
        max_decoded_bytes: 1024,
        max_time: None,
    };
    let set = MatcherSet::from_registry(&registry, Passes::ALL, limits).unwrap();
    let (alerts, path) = alert_file("context-unscreened");
    let service = ScreenLayer::new(MatcherHandle::new(set), BudgetPolicy::Deny)
        .max_body_bytes(8192)
        .alerts(Arc::clone(&alerts))
        .session_header(name("x-session"))
        .alert_label_header("ticket", name("x-ticket"))
        .unwrap()
        .layer(Recorder::default());
    let with_context = |body: TestBody| {
        let mut request = post(body);
        let headers = request.headers_mut();
        headers.insert("x-session", HeaderValue::from_static("session-41"));
        headers.insert("x-ticket", HeaderValue::from_static("made-up-41"));
        request
    };
    // Over the decode budget, over the size limit, and a body that fails.
    let over_budget = "BwcH".repeat(1000);
    let oversized = vec![b'a'; 9000];
    let bodies = [
        (TestBody::of(&[over_budget.as_bytes()]), "budget-exceeded"),
        (TestBody::of(&[&oversized]), "body-too-large"),
        (
            TestBody::steps(vec![Step::Data(Bytes::from_static(b"start")), Step::Fail]),
            "body-unreadable",
        ),
    ];
    for (body, expected) in bodies {
        let (_, reply) = send(&service, with_context(body)).await;
        assert_eq!(reference_id(&reply), expected);
    }
    drop(service);
    let events = events(&written(alerts, path));
    assert_eq!(events.len(), 3);
    for event in &events {
        assert_eq!(event["severity"], "Medium");
        assert_eq!(event["unmapped"]["session_id"], "session-41");
        assert_eq!(event["unmapped"]["labels"]["ticket"], "made-up-41");
    }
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

    // A tenant header sent more than once names no tenant: every tenant's
    // tokens are checked, whichever value comes first.
    for values in [["payments", "payments"], ["payments", "search"]] {
        let mut twice = request(None, TOKEN_B);
        for value in values {
            twice
                .headers_mut()
                .append("x-tenant", HeaderValue::from_static(value));
        }
        let (status, reply) = send(&routed, twice).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{values:?}");
        assert_eq!(reference_id(&reply), "search-1");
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
    let (alerts, path) = alert_file("unreadable");
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let recorder = Recorder::default();
    let base = layer(Passes::EXACT, BudgetPolicy::Allow)
        .alerts(Arc::clone(&alerts))
        .report(move |line| sink.lock().unwrap().push(line.to_owned()));
    // Neither the fail-open policy nor dry-run mode lets it through: there
    // is no complete body to pass on.
    for service in [base.clone(), base.dry_run(true)] {
        let service = service.layer(recorder.clone());
        let body = TestBody::steps(vec![Step::Data(Bytes::from_static(b"start")), Step::Fail]);
        let (status, reply) = send(&service, post(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(reference_id(&reply), "body-unreadable");
    }
    assert_eq!(recorder.calls(), 0);
    assert_eq!(
        *lines.lock().unwrap(),
        ["refused: the request body could not be read"; 2]
    );

    let events = events(&written(alerts, path));
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event["disposition"], "Blocked");
        assert_eq!(event["unmapped"]["dry_run"], false);
        assert!(event["unmapped"].get("token_id").is_none());
    }
}

#[tokio::test]
async fn a_body_with_a_content_encoding_is_not_screened_and_follows_the_policy() {
    let (alerts, path) = alert_file("encoded");
    let lines = Arc::new(Mutex::new(Vec::new()));
    let base = |policy| {
        let sink = Arc::clone(&lines);
        layer(Passes::ALL, policy)
            .alerts(Arc::clone(&alerts))
            .report(move |line| sink.lock().unwrap().push(line.to_owned()))
    };
    let recorder = Recorder::default();
    let closed = base(BudgetPolicy::Deny).layer(recorder.clone());
    let open = base(BudgetPolicy::Allow).layer(recorder.clone());
    let dry = base(BudgetPolicy::Deny)
        .dry_run(true)
        .layer(recorder.clone());

    // Stands in for a compressed body: the token is not in these bytes.
    let packed: &[u8] = &[31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 42, 40];
    let request = |codings: &[&'static str], body: &[u8]| {
        let mut request = post(TestBody::of(&[body]));
        for coding in codings {
            request
                .headers_mut()
                .append("content-encoding", HeaderValue::from_static(coding));
        }
        request
    };

    // Any coding but `identity`, in any header value, in any case.
    let encoded: [&[&str]; 6] = [
        &["gzip"],
        &["GZip"],
        &["identity, br"],
        &["identity", "deflate"],
        &[" zstd "],
        // A coding is never repeated in a log line or an alert.
        &[TOKEN_A],
    ];
    for codings in encoded {
        let (status, reply) = send(&closed, request(codings, packed)).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(reference_id(&reply), "body-encoded");
        assert!(!holds(&reply, TOKEN_A));
    }
    assert_eq!(recorder.calls(), 0);

    // No coding at all is screened as usual.
    let plain: [&[&str]; 4] = [&[], &[""], &["identity"], &["Identity", " , identity"]];
    for codings in plain {
        let (status, _) = send(&closed, request(codings, b"clean")).await;
        assert_eq!(status, StatusCode::OK, "{codings:?}");
        let (status, _) = send(&closed, request(codings, TOKEN_A.as_bytes())).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{codings:?}");
    }
    assert_eq!(recorder.calls(), 4);
    recorder.take();

    // Failing open and dry-run both pass it on as it came.
    for service in [&open, &dry] {
        let (status, _) = send(service, request(&["gzip"], packed)).await;
        assert_eq!(status, StatusCode::OK);
        let seen = recorder.take();
        assert_eq!(seen[0].bytes(), packed);
        assert_eq!(seen[0].headers["content-encoding"], "gzip");
    }

    let logged = lines.lock().unwrap().join("\n");
    assert!(!logged.contains(TOKEN_A), "a log line holds the coding");
    assert!(logged.contains("refused: ") && logged.contains("allowed: "));
    assert!(logged.contains("dry-run, would have refused: "));

    drop((closed, open, dry));
    let text = written(alerts, path);
    assert!(!text.contains(TOKEN_A), "an alert holds the coding");
    let events = events(&text);
    // Six refused, four tokens, one allowed, one dry run.
    assert_eq!(events.len(), 12);
    for event in &events[..6] {
        assert_eq!(event["disposition"], "Blocked");
        assert_eq!(event["severity"], "Medium");
        assert!(event["unmapped"].get("token_id").is_none());
    }
    assert_eq!(events[10]["disposition"], "Allowed");
    assert_eq!(events[10]["unmapped"]["dry_run"], false);
    assert_eq!(events[11]["unmapped"]["dry_run"], true);
    assert!(events[11]["unmapped"].get("token_id").is_none());
}

#[tokio::test]
async fn many_small_frames_cannot_hold_more_memory_than_the_limit_allows() {
    let frame_size = std::mem::size_of::<Frame<Bytes>>();
    let limit = 100_000;
    let recorder = Recorder::default();
    let closed = layer(Passes::EXACT, BudgetPolicy::Deny)
        .max_body_bytes(limit)
        .layer(recorder.clone());
    let open = layer(Passes::EXACT, BudgetPolicy::Allow)
        .max_body_bytes(limit)
        .layer(recorder.clone());
    // No more bytes than the limit, but one frame for each byte.
    let small = || TestBody::steps(vec![Step::Repeat(limit, Bytes::from_static(b"x"))]);

    let (status, reply) = send(&closed, post(small())).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(reference_id(&reply), "body-too-large");
    assert_eq!(recorder.calls(), 0);

    // Failing open, the frames beyond the bound are passed on as they
    // arrive, not held.
    let (status, _) = send(&open, post(small())).await;
    assert_eq!(status, StatusCode::OK);
    let seen = recorder.take();
    assert_eq!(seen[0].bytes().len(), limit);
    let held = seen[0].held_frames();
    assert!(held > 0 && (held - 1) * frame_size <= limit, "held {held}");

    // A body in frames of a sensible size is not affected.
    let halves: [&[u8]; 2] = [&[b'a'; 50_000], &[b'b'; 50_000]];
    let (status, _) = send(&closed, post(TestBody::of(&halves))).await;
    assert_eq!(status, StatusCode::OK);
    recorder.take();

    // Empty frames carry nothing, are not held, and count for nothing.
    let tiny = layer(Passes::EXACT, BudgetPolicy::Deny)
        .max_body_bytes(16)
        .layer(recorder.clone());
    let body = TestBody::steps(vec![
        Step::Repeat(50_000, Bytes::new()),
        Step::Data(Bytes::from_static(b"sixteen bytes ok")),
        Step::Repeat(50_000, Bytes::new()),
    ]);
    let (status, _) = send(&tiny, post(body)).await;
    assert_eq!(status, StatusCode::OK);
    let seen = recorder.take();
    assert_eq!(seen[0].held_frames(), 1);
    assert_eq!(seen[0].data, [&b"sixteen bytes ok"[..]]);
}

#[test]
fn a_body_of_frames_that_are_always_ready_still_yields_to_the_executor() {
    // No runtime: the future is polled by hand, and each `Pending` is one
    // yield, because the test body is never pending itself.
    let polls = |body: TestBody| {
        let recorder = Recorder::default();
        let mut service = layer(Passes::EXACT, BudgetPolicy::Deny).layer(recorder.clone());
        let mut future = service.call(post(body));
        let mut context = Context::from_waker(Waker::noop());
        let mut polls = 0;
        loop {
            polls += 1;
            if let Poll::Ready(response) = future.as_mut().poll(&mut context) {
                assert_eq!(response.unwrap().status(), StatusCode::OK);
                assert_eq!(recorder.calls(), 1);
                return polls;
            }
        }
    };
    let empty = polls(TestBody::steps(vec![Step::Repeat(100_000, Bytes::new())]));
    assert!(empty > 100, "{empty} polls for 100000 empty frames");
    let small = polls(TestBody::steps(vec![Step::Repeat(
        20_000,
        Bytes::from_static(b"x"),
    )]));
    assert!(small > 20, "{small} polls for 20000 one-byte frames");
    assert_eq!(polls(TestBody::of(&[b"one frame"])), 1);
}

#[tokio::test]
async fn a_token_in_the_trailers_is_denied() {
    let (alerts, path) = alert_file("trailers");
    let recorder = Recorder::default();
    let base = layer(Passes::ALL, BudgetPolicy::Deny).alerts(Arc::clone(&alerts));
    let service = base.clone().layer(recorder.clone());
    let dry = base.dry_run(true).layer(recorder.clone());

    let with_trailer = |name: &'static str, value: &'static str| {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-first", HeaderValue::from_static("fine"));
        trailers.insert(name, HeaderValue::from_static(value));
        let request = post(TestBody::steps(vec![
            Step::Data(Bytes::from_static(b"clean")),
            Step::Trailers(trailers.clone()),
        ]));
        (request, trailers)
    };

    // In a value, in a name, and encoded in a value.
    let cases = [
        ("x-note", TOKEN_A),
        (TOKEN_A, "v"),
        ("x-note", TOKEN_A_BASE64),
    ];
    for (name, value) in cases {
        let (status, reply) = send(&service, with_trailer(name, value).0).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(reference_id(&reply), "canary-1");
        assert!(!holds(&reply, TOKEN_A));
    }
    assert_eq!(recorder.calls(), 0);

    // Clean trailers are passed on.
    let (request, trailers) = with_trailer("x-note", "nothing here");
    let (status, _) = send(&service, request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorder.take()[0].trailers.as_ref(), Some(&trailers));

    // Dry-run passes the request on whole, trailers included.
    let (request, trailers) = with_trailer("x-note", TOKEN_A);
    let (status, _) = send(&dry, request).await;
    assert_eq!(status, StatusCode::OK);
    let seen = recorder.take();
    assert_eq!(seen[0].bytes(), b"clean");
    assert!(seen[0].trailers.as_ref() == Some(&trailers));

    drop((service, dry));
    let text = written(alerts, path);
    assert!(!text.contains(TOKEN_A), "an alert holds the token");
    let events = events(&text);
    assert_eq!(events.len(), 4);
    for event in &events {
        assert_eq!(event["unmapped"]["token_id"], "canary-1");
    }
    assert_eq!(events[2]["unmapped"]["pass"], "base64");
    assert_eq!(events[3]["unmapped"]["dry_run"], true);
}

#[tokio::test]
async fn a_trailer_that_exceeds_the_decode_budget_follows_the_policy() {
    let registry = Registry::from_token_list(TOKEN_A).unwrap();
    let limits = Limits {
        max_depth: 2,
        max_decoded_bytes: 16,
        max_time: None,
    };
    let tight = MatcherSet::from_registry(&registry, Passes::ALL, limits).unwrap();
    let recorder = Recorder::default();
    let service =
        ScreenLayer::new(MatcherHandle::new(tight), BudgetPolicy::Deny).layer(recorder.clone());

    // A long base64 run in a trailer: decoding it would go past 16 bytes.
    let long = "BwcH".repeat(100);
    let request = |after: &'static str| {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-long", HeaderValue::from_str(&long).unwrap());
        trailers.insert("x-after", HeaderValue::from_static(after));
        post(TestBody::steps(vec![
            Step::Data(Bytes::from_static(b"clean")),
            Step::Trailers(trailers),
        ]))
    };
    let (status, reply) = send(&service, request("fine")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(reference_id(&reply), "budget-exceeded");

    // A token in another trailer is still reported as a token.
    let (status, reply) = send(&service, request(TOKEN_A)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(reference_id(&reply), "canary-1");
    assert_eq!(recorder.calls(), 0);
}

#[tokio::test]
async fn dry_run_with_the_fail_open_policy_reports_an_unscreened_request_as_allowed() {
    let (alerts, path) = alert_file("dry-run-open");
    let recorder = Recorder::default();
    let service = layer(Passes::EXACT, BudgetPolicy::Allow)
        .dry_run(true)
        .max_body_bytes(100)
        .alerts(Arc::clone(&alerts))
        .layer(recorder.clone());

    // Oversized: the policy lets it through, so there is nothing that dry
    // run "would have refused".
    let large = vec![b'z'; 101];
    let (status, _) = send(&service, post(TestBody::of(&[&large]))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorder.take()[0].bytes(), large);
    // A token would have been refused.
    let (status, _) = send(&service, post(TestBody::of(&[TOKEN_A.as_bytes()]))).await;
    assert_eq!(status, StatusCode::OK);

    drop(service);
    let events = events(&written(alerts, path));
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["disposition"], "Allowed");
    assert_eq!(events[0]["unmapped"]["dry_run"], false);
    assert!(events[0]["unmapped"].get("token_id").is_none());
    assert_eq!(events[1]["disposition"], "Logged");
    assert_eq!(events[1]["unmapped"]["dry_run"], true);
    assert_eq!(events[1]["unmapped"]["token_id"], "canary-1");
}

#[tokio::test]
async fn an_encoded_token_in_a_large_single_frame_is_found_across_scan_pieces() {
    let recorder = Recorder::default();
    let service = layer(Passes::ALL, BudgetPolicy::Deny).layer(recorder.clone());
    let piece = 64 * 1024;
    let encoded = TOKEN_A_BASE64.as_bytes();
    // Every position at which the encoded token lies across the first
    // boundary between scan pieces, and one across a later boundary.
    let starts = (piece - encoded.len() + 1..piece).chain([3 * piece - 20]);
    for start in starts {
        let mut body = vec![b' '; 4 * piece];
        body[start..start + encoded.len()].copy_from_slice(encoded);
        let (status, reply) = send(&service, post(TestBody::of(&[&body]))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "encoded token at {start}");
        assert_eq!(reference_id(&reply), "canary-1");
    }
    assert_eq!(recorder.calls(), 0);
}

#[tokio::test]
async fn a_replaced_matcher_set_is_freed_before_the_inner_service_is_called() {
    let handle = MatcherHandle::new(set(TOKEN_A, Passes::EXACT));
    let old = Arc::downgrade(&handle.current());
    let freed = Arc::new(Mutex::new(Vec::new()));

    let (probe, record) = (old.clone(), Arc::clone(&freed));
    let inner = tower::service_fn(move |_: Request<ScreenedBody<TestBody>>| {
        record.lock().unwrap().push(probe.upgrade().is_none());
        std::future::ready(Ok::<_, Infallible>(Response::new(Full::new(Bytes::new()))))
    });
    let service = ScreenLayer::new(handle.clone(), BudgetPolicy::Deny).layer(inner);

    // A request that is still being read when the set is replaced.
    let (release, gate) = oneshot::channel();
    let slow = TestBody::steps(vec![
        Step::Data(Bytes::from_static(b"clean")),
        Step::Wait(gate),
        Step::Data(Bytes::from_static(b" to the end")),
    ]);
    let in_flight = tokio::spawn(service.clone().oneshot(post(slow)));
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    handle.replace(set(TOKEN_B, Passes::EXACT));
    // The request in flight is all that keeps the old set.
    assert!(old.upgrade().is_some());
    assert!(freed.lock().unwrap().is_empty());

    release.send(()).unwrap();
    let response = in_flight.await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(*freed.lock().unwrap(), [true]);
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
