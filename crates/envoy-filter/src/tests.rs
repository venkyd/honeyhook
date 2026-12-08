// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Tests that drive the filter the way Envoy does: a gRPC client opens an
//! ext_proc stream over a real HTTP/2 connection and sends the messages Envoy
//! sends for one HTTP request.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use hyper::client::conn::http2::SendRequest;
use tonic::codegen::http;

use super::envoy::config::core::v3::HeaderMap;
use super::envoy::service::ext_proc::v3::HttpTrailers;
use super::envoy::service::ext_proc::v3::ProtocolConfiguration;
use super::envoy::service::ext_proc::v3::common_response::ResponseStatus;
use super::envoy::service::ext_proc::v3::external_processor_client::ExternalProcessorClient;
use honeyhook_core::signature::SecretKey;
use honeyhook_enforce::Digest;
use honeyhook_enforce::TokenSource;
use honeyhook_enforce::registry_from;

use super::*;

const TOKEN: &str = "8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e61";
const TOKENS: &str = "8f3a2c9e1b7d4a6f0e5c3b2a9d8f7e61\nsecond-canary.txt\n";
const OTHER_TOKEN: &str = "c41d7e90a2b85f36d1e04c7a9b3f6e25";

/// A request body with `content` as the output of one tool.
fn frame(content: &str) -> Vec<u8> {
    format!(r#"{{"model":"any","messages":[{{"role":"tool","content":"{content}"}}]}}"#)
        .into_bytes()
}

fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    data.iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 15)],
            ]
        })
        .map(char::from)
        .collect()
}

fn screener() -> Screener {
    Screener::new(TOKENS.as_bytes(), false).unwrap()
}

fn decoding(max_decoded_bytes: usize) -> Screener {
    screener().decoding(
        Passes::ALL,
        Limits {
            max_decoded_bytes,
            ..Limits::default()
        },
    )
}

fn args(line: &str) -> Result<Config, String> {
    Config::parse(line.split_whitespace().map(str::to_string).collect())
}

// The messages Envoy sends.

/// Request headers, with an `x-request-id` as Envoy sends it (in `raw_value`).
fn headers(request_id: &str) -> ProcessingRequest {
    let header = |key: &str, value: &str| HeaderValue {
        key: key.to_string(),
        raw_value: value.as_bytes().to_vec(),
        ..HeaderValue::default()
    };
    let headers = HttpHeaders {
        headers: Some(HeaderMap {
            headers: vec![
                header(":method", "POST"),
                header(":path", "/v1/chat/completions"),
                header("x-request-id", request_id),
            ],
        }),
        ..HttpHeaders::default()
    };
    ProcessingRequest {
        request: Some(Request::RequestHeaders(headers)),
        ..ProcessingRequest::default()
    }
}

/// One request body message; `end` says it is the last.
fn body(bytes: &[u8], end: bool) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(Request::RequestBody(HttpBody {
            body: bytes.to_vec(),
            end_of_stream: end,
            ..HttpBody::default()
        })),
        ..ProcessingRequest::default()
    }
}

/// `message` as the first on its stream from an Envoy that says how it sends bodies.
fn in_mode(mut message: ProcessingRequest, mode: BodySendMode) -> ProcessingRequest {
    message.protocol_config = Some(ProtocolConfiguration {
        request_body_mode: mode as i32,
        ..ProtocolConfiguration::default()
    });
    message
}

/// Headers, then the whole body in one message: BUFFERED mode.
fn buffered(request_id: &str, bytes: &[u8]) -> Vec<ProcessingRequest> {
    vec![headers(request_id), body(bytes, true)]
}

/// Headers, then the body in pieces of `size` bytes: STREAMED mode.
fn streamed(request_id: &str, bytes: &[u8], size: usize) -> Vec<ProcessingRequest> {
    let chunks = bytes.chunks(size).count();
    let pieces = bytes
        .chunks(size)
        .enumerate()
        .map(|(i, chunk)| body(chunk, i + 1 == chunks));
    std::iter::once(headers(request_id)).chain(pieces).collect()
}

// What the filter answers.

type Answer = Result<ProcessingResponse, tonic::Code>;

/// Whether `answer` tells Envoy to carry on with nothing changed.
fn continues(answer: &Answer) -> bool {
    let untouched = |common: &Option<CommonResponse>| {
        common.as_ref().is_none_or(|common| {
            common.status == ResponseStatus::Continue as i32
                && common.header_mutation.is_none()
                && common.body_mutation.is_none()
        })
    };
    match answer.as_ref().ok().and_then(|a| a.response.as_ref()) {
        Some(Response::RequestHeaders(headers) | Response::ResponseHeaders(headers)) => {
            untouched(&headers.response)
        }
        Some(Response::RequestBody(body) | Response::ResponseBody(body)) => {
            untouched(&body.response)
        }
        Some(Response::RequestTrailers(trailers) | Response::ResponseTrailers(trailers)) => {
            trailers.header_mutation.is_none()
        }
        _ => false,
    }
}

/// The immediate response in `answer`, if that is what it is.
fn immediate(answer: &Answer) -> Option<&ImmediateResponse> {
    match answer.as_ref().ok()?.response.as_ref()? {
        Response::ImmediateResponse(immediate) => Some(immediate),
        _ => None,
    }
}

/// The JSON body of the 403 in `answer`. Panics if `answer` is anything else.
fn denial(answer: &Answer) -> serde_json::Value {
    let denied = immediate(answer).expect("an immediate response");
    assert_eq!(denied.status.unwrap().code, 403);
    let headers = &denied.headers.as_ref().unwrap().set_headers;
    assert_eq!(headers.len(), 1);
    let header = headers[0].header.as_ref().unwrap();
    assert_eq!(header.key, "content-type");
    assert_eq!(header.raw_value, b"application/json");
    assert!(
        header.value.is_empty(),
        "Envoy refuses a header with both values set"
    );
    let json: serde_json::Value = serde_json::from_slice(&denied.body).unwrap();
    assert_eq!(json["action"], "deny");
    json
}

// A running filter and a client for it.

/// A file in a directory of its own, removed when dropped.
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn new(contents: &str) -> TempFile {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "honeyhook-envoy-filter-test-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = TempFile(dir.join("file"));
        file.write(contents);
        file
    }

    fn write(&self, contents: &str) {
        std::fs::write(&self.0, contents).unwrap();
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// An HTTP/2 connection as the transport of a gRPC client.
struct Connection(SendRequest<tonic::body::Body>);

impl Service<http::Request<tonic::body::Body>> for Connection {
    type Response = http::Response<hyper::body::Incoming>;
    type Error = hyper::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, hyper::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), hyper::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        Box::pin(self.0.send_request(request))
    }
}

/// A filter listening on a port of its own, with its log lines and alerts collected.
struct Harness {
    runtime: tokio::runtime::Runtime,
    addr: SocketAddr,
    screener: Arc<Screener>,
    logs: Arc<Mutex<Vec<String>>>,
    alerts: TempFile,
}

fn start(screener: Screener) -> Harness {
    start_with(screener, MAX_MESSAGE_MIB << 20)
}

fn start_with(mut screener: Screener, max_message: usize) -> Harness {
    let alerts = TempFile::new("");
    let target = Target::File(alerts.0.clone());
    screener.alerts = Some(Alerts::start(vec![target], |_| {}).unwrap());
    let logs = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&logs);
    screener.log = Box::new(move |line| sink.lock().unwrap().push(line.to_string()));
    let screener = Arc::new(screener);
    // `block_in_place` needs the multi-threaded runtime, as in `main`.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    runtime.spawn(serve(listener, Arc::clone(&screener), max_message));
    Harness {
        runtime,
        addr,
        screener,
        logs,
        alerts,
    }
}

impl Harness {
    /// Runs `future` to its end, or panics if that takes too long.
    fn wait<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(20), future).await })
            .expect("the filter did not answer in time")
    }

    /// Opens an ext_proc stream: one HTTP request, as Envoy sees it.
    fn open(&self) -> Session<'_> {
        let (sender, receiver) = mpsc::channel(64);
        let answers = self.wait(async {
            let stream = tokio::net::TcpStream::connect(self.addr).await.unwrap();
            let (send, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let origin = http::Uri::from_static("http://127.0.0.1");
            ExternalProcessorClient::with_origin(Connection(send), origin)
                .process(Queue(receiver))
                .await
                .unwrap()
                .into_inner()
        });
        Session {
            harness: self,
            sender: Some(sender),
            answers,
        }
    }

    /// Sends `messages` on one stream, closes the sending side as Envoy does
    /// when the HTTP request is over, and returns every answer.
    fn run(&self, messages: Vec<ProcessingRequest>) -> Vec<Answer> {
        let session = self.open();
        for message in messages {
            session.send(message);
        }
        session.close()
    }

    /// Stops the filter and returns its log lines and the alerts it wrote.
    /// Checks that neither holds token text.
    fn finish(self) -> (Vec<String>, Vec<serde_json::Value>) {
        // Dropping the runtime drops every task, and with them their hold on the screener.
        drop(self.runtime);
        let mut screener = Arc::try_unwrap(self.screener).expect("the filter has stopped");
        // Closing writes everything queued.
        screener.alerts.take().unwrap().close();
        let written = std::fs::read_to_string(&self.alerts.0).unwrap();
        let logs = self.logs.lock().unwrap().clone();
        for token in [TOKEN, OTHER_TOKEN] {
            assert!(!written.contains(token), "an alert never holds token text");
            assert!(
                !logs.iter().any(|line| line.contains(token)),
                "a log line never holds token text"
            );
        }
        let alerts = written
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (logs, alerts)
    }
}

/// One open ext_proc stream.
struct Session<'h> {
    harness: &'h Harness,
    sender: Option<mpsc::Sender<ProcessingRequest>>,
    answers: Streaming<ProcessingResponse>,
}

impl Session<'_> {
    fn send(&self, message: ProcessingRequest) {
        let sender = self.sender.as_ref().unwrap();
        // A filter that has closed the stream no longer takes messages; Envoy
        // would not send it any.
        let _ = self.harness.wait(sender.send(message));
    }

    /// The next answer; `None` when the filter has closed the stream cleanly.
    fn next(&mut self) -> Option<Answer> {
        match self.harness.wait(self.answers.message()) {
            Ok(answer) => answer.map(Ok),
            Err(status) => Some(Err(status.code())),
        }
    }

    /// Closes the sending side and returns the answers not yet read.
    fn close(mut self) -> Vec<Answer> {
        self.sender = None;
        let mut answers = Vec::new();
        while let Some(answer) = self.next() {
            let failed = answer.is_err();
            answers.push(answer);
            if failed {
                break;
            }
        }
        answers
    }
}

// Clean requests and denies.

#[test]
fn a_clean_request_continues() {
    let filter = start(screener());
    let clean = frame("nothing here");
    let answers = filter.run(buffered("req-clean", &clean));
    assert_eq!(answers.len(), 2);
    assert!(matches!(
        answers[0].as_ref().unwrap().response,
        Some(Response::RequestHeaders(_))
    ));
    assert!(matches!(
        answers[1].as_ref().unwrap().response,
        Some(Response::RequestBody(_))
    ));
    assert!(answers.iter().all(continues));

    let (logs, alerts) = filter.finish();
    assert_eq!(logs.len(), 1);
    assert!(logs[0].starts_with(&format!("continue {}B ", clean.len())));
    assert!(alerts.is_empty());
}

#[test]
fn a_request_without_a_body_continues() {
    let filter = start(screener());
    let mut only = headers("req-get");
    if let Some(Request::RequestHeaders(headers)) = &mut only.request {
        headers.end_of_stream = true;
    }
    let answers = filter.run(vec![only]);
    assert_eq!(answers.len(), 1);
    assert!(continues(&answers[0]));
    let (logs, _) = filter.finish();
    assert_eq!(logs.len(), 1);
    assert!(logs[0].starts_with("continue 0B "));
}

#[test]
fn a_token_in_a_buffered_body_is_denied_with_an_immediate_response() {
    let filter = start(screener());
    let answers = filter.run(buffered("req-found", &frame(TOKEN)));
    assert_eq!(answers.len(), 2, "the stream ends with the deny");
    assert!(continues(&answers[0]));
    let json = denial(&answers[1]);
    assert_eq!(json["reference_id"], "canary-1");
    assert_eq!(
        json["deny_reason"],
        "This request contains a string your organization has blocked."
    );
    let denied = immediate(&answers[1]).unwrap();
    assert_eq!(denied.details, "honeyhook_token_found");
    assert!(!String::from_utf8_lossy(&denied.body).contains(TOKEN));
    // Without --echo-token nothing the filter sends holds the token.
    assert!(!format!("{answers:?}").contains(TOKEN));

    let (logs, _) = filter.finish();
    assert_eq!(logs.len(), 1);
    assert!(logs[0].starts_with("403 "));
    assert!(logs[0].ends_with(r#""reference_id":"canary-1"}"#));
}

#[test]
fn the_second_token_in_the_file_is_named_by_its_own_id() {
    let filter = start(screener());
    let answers = filter.run(buffered("req", &frame("cat second-canary.txt")));
    assert_eq!(denial(&answers[1])["reference_id"], "canary-2");
}

#[test]
fn echo_token_names_the_token_to_the_client_and_never_in_the_log() {
    let mut echoing = screener();
    echoing.echo = true;
    let filter = start(echoing);
    let answers = filter.run(buffered("req", &frame(TOKEN)));
    assert_eq!(
        denial(&answers[1])["deny_reason"],
        format!("This request contains a string your organization has blocked: {TOKEN}")
    );
    // `finish` checks the log and the alert.
    let (logs, alerts) = filter.finish();
    assert_eq!((logs.len(), alerts.len()), (1, 1));
}

// Streamed bodies.

#[test]
fn a_token_split_across_streamed_chunks_is_found() {
    let found = frame(TOKEN);
    // Ten bytes of the token in the first chunk, the rest in the second.
    let token = TOKEN.as_bytes();
    let at = found.windows(token.len()).position(|w| w == token).unwrap() + 10;

    let filter = start(screener());
    let mut session = filter.open();
    session.send(headers("req-split"));
    assert!(continues(&session.next().unwrap()));
    // The first chunk holds half the token. It is answered before the second
    // arrives, and Envoy forwards it on that answer.
    session.send(body(&found[..at], false));
    assert!(continues(&session.next().unwrap()));
    session.send(body(&found[at..], true));
    let json = denial(&session.next().unwrap());
    assert_eq!(json["reference_id"], "canary-1");
    assert!(session.next().is_none(), "the stream ends with the deny");

    let (logs, alerts) = filter.finish();
    assert_eq!(logs.len(), 1);
    assert!(logs[0].starts_with(&format!("403 {}B ", found.len())));
    assert!(logs[0].ends_with("chunk=2"));
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_token_is_found_however_the_body_is_chunked() {
    let found = frame(TOKEN);
    let filter = start(screener());
    for size in [1, 7, 31, 32, 33, 64] {
        let answers = filter.run(streamed("req", &found, size));
        let last = answers.last().unwrap();
        assert_eq!(denial(last)["reference_id"], "canary-1", "chunks of {size}");
        assert!(answers[..answers.len() - 1].iter().all(continues));
    }
    let clean = frame("nothing here");
    let answers = filter.run(streamed("req", &clean, 5));
    assert_eq!(answers.len(), 1 + clean.len().div_ceil(5));
    assert!(answers.iter().all(continues));
}

#[test]
fn request_trailers_end_a_streamed_body() {
    let filter = start(screener());
    let trailers = ProcessingRequest {
        request: Some(Request::RequestTrailers(HttpTrailers::default())),
        ..ProcessingRequest::default()
    };
    let answers = filter.run(vec![
        headers("req"),
        body(b"first ", false),
        body(b"second", false),
        trailers,
    ]);
    assert_eq!(answers.len(), 4);
    assert!(answers.iter().all(continues));
    assert!(matches!(
        answers[3].as_ref().unwrap().response,
        Some(Response::RequestTrailers(_))
    ));
    let (logs, _) = filter.finish();
    assert!(logs[0].starts_with("continue 12B "));
}

// Decoding.

#[test]
fn an_encoded_token_continues_by_default_and_is_denied_with_decoding_on() {
    let encoded = frame(&hex(format!("API_KEY={TOKEN}\n").as_bytes()));

    let exact = start(screener());
    assert!(exact.run(buffered("req", &encoded)).iter().all(continues));

    let filter = start(decoding(usize::MAX));
    let answers = filter.run(buffered("req", &encoded));
    assert_eq!(denial(&answers[1])["reference_id"], "canary-1");
    let (logs, alerts) = filter.finish();
    assert!(logs[0].ends_with("pass=hex"));
    assert_eq!(alerts[0]["unmapped"]["pass"], "hex");
}

#[test]
fn an_encoded_token_split_across_chunks_is_found() {
    let encoded = frame(&hex(format!("API_KEY={TOKEN}\n").as_bytes()));
    let filter = start(decoding(usize::MAX));
    let answers = filter.run(streamed("req", &encoded, 40));
    assert_eq!(denial(answers.last().unwrap())["reference_id"], "canary-1");
}

// A request that is not fully screened.

#[test]
fn an_exceeded_budget_is_denied_or_continued_as_configured() {
    let padded = frame(&hex("padding ".repeat(200).as_bytes()));

    let filter = start(decoding(64));
    let answers = filter.run(buffered("req-budget", &padded));
    let json = denial(&answers[1]);
    assert_eq!(json["reference_id"], "budget-exceeded");
    assert_eq!(
        immediate(&answers[1]).unwrap().details,
        "honeyhook_not_fully_screened"
    );
    let (logs, alerts) = filter.finish();
    assert!(logs[0].starts_with("403 "));
    assert!(logs[0].ends_with("decode budget exceeded"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["severity"], "Medium");
    assert_eq!(alerts[0]["disposition"], "Blocked");
    assert_eq!(alerts[0]["metadata"]["correlation_uid"], "req-budget");
    assert!(alerts[0]["unmapped"].get("token_id").is_none());

    let mut open = decoding(64);
    open.on_budget = BudgetPolicy::Allow;
    let filter = start(open);
    assert!(
        filter
            .run(buffered("req-budget", &padded))
            .iter()
            .all(continues)
    );
    let (logs, alerts) = filter.finish();
    assert!(logs[0].starts_with("continue "));
    assert!(logs[0].ends_with("decode budget exceeded, not fully screened"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["disposition"], "Allowed");
}

#[test]
fn a_token_is_still_denied_when_the_budget_ran_out_and_the_policy_is_allow() {
    let padded = hex("padding ".repeat(200).as_bytes());
    let mut open = decoding(64);
    open.on_budget = BudgetPolicy::Allow;
    let filter = start(open);
    let answers = filter.run(vec![
        headers("req"),
        body(padded.as_bytes(), false),
        body(TOKEN.as_bytes(), true),
    ]);
    assert!(continues(&answers[1]));
    assert_eq!(denial(&answers[2])["reference_id"], "canary-1");
    let (_, alerts) = filter.finish();
    assert_eq!(alerts.len(), 2, "one for the budget, one for the token");
}

#[test]
fn a_body_envoy_sends_only_part_of_follows_the_budget_policy() {
    // BUFFERED_PARTIAL, and the body was over Envoy's buffer limit: one body
    // message that is not the end of the body, and no more will come.
    let partial = || {
        vec![
            in_mode(headers("req-partial"), BodySendMode::BufferedPartial),
            body(&frame("the start of a long body"), false),
        ]
    };

    let filter = start(screener());
    let answers = filter.run(partial());
    assert_eq!(denial(&answers[1])["reference_id"], "body-not-fully-seen");
    let (logs, alerts) = filter.finish();
    assert!(logs[0].contains("Envoy sent only part of the body"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["disposition"], "Blocked");

    let mut open = screener();
    open.on_budget = BudgetPolicy::Allow;
    let filter = start(open);
    assert!(filter.run(partial()).iter().all(continues));
    let (logs, alerts) = filter.finish();
    assert!(logs[0].starts_with("continue "));
    assert!(logs[0].ends_with("not fully screened"));
    assert_eq!(alerts[0]["disposition"], "Allowed");

    // A token in the part that was sent is denied whatever the policy.
    let mut open = screener();
    open.on_budget = BudgetPolicy::Allow;
    let filter = start(open);
    let answers = filter.run(vec![
        in_mode(headers("req"), BodySendMode::BufferedPartial),
        body(&frame(TOKEN), false),
    ]);
    assert_eq!(denial(&answers[1])["reference_id"], "canary-1");

    // The whole body in BUFFERED_PARTIAL mode is an ordinary request.
    let filter = start(screener());
    let answers = filter.run(vec![
        in_mode(headers("req"), BodySendMode::BufferedPartial),
        body(&frame("short"), true),
    ]);
    assert!(answers.iter().all(continues));
    assert!(filter.finish().1.is_empty());
}

#[test]
fn a_body_envoy_is_set_not_to_send_follows_the_budget_policy() {
    // request_body_mode NONE is Envoy's default: the filter is shown the
    // headers and nothing else.
    let unsent = || vec![in_mode(headers("req-unsent"), BodySendMode::None)];

    let filter = start(screener());
    let answers = filter.run(unsent());
    assert_eq!(answers.len(), 1);
    assert_eq!(denial(&answers[0])["reference_id"], "body-not-fully-seen");
    let (logs, alerts) = filter.finish();
    assert!(logs[0].ends_with("Envoy is set not to send request bodies (request_body_mode NONE)"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["metadata"]["correlation_uid"], "req-unsent");

    let mut open = screener();
    open.on_budget = BudgetPolicy::Allow;
    let filter = start(open);
    assert!(filter.run(unsent()).iter().all(continues));
    let (logs, alerts) = filter.finish();
    assert!(logs[0].starts_with("continue 0B "));
    assert!(logs[0].ends_with("not fully screened"));
    assert_eq!(alerts[0]["disposition"], "Allowed");

    // A request with no body has nothing to screen.
    let filter = start(screener());
    let mut bodiless = in_mode(headers("req-get"), BodySendMode::None);
    if let Some(Request::RequestHeaders(headers)) = &mut bodiless.request {
        headers.end_of_stream = true;
    }
    assert!(filter.run(vec![bodiless]).iter().all(continues));
    assert!(filter.finish().1.is_empty());
}

#[test]
fn a_streamed_chunk_is_not_taken_for_a_truncated_body() {
    let filter = start(screener());
    let answers = filter.run(vec![
        in_mode(headers("req"), BodySendMode::Streamed),
        body(b"one", false),
        body(b"two", true),
    ]);
    assert_eq!(answers.len(), 3);
    assert!(answers.iter().all(continues));
    assert!(filter.finish().1.is_empty());
}

#[test]
fn a_message_over_the_size_limit_follows_the_budget_policy() {
    let large = frame(&"x".repeat(8192));

    let filter = start_with(screener(), 4096);
    let answers = filter.run(buffered("req-large", &large));
    assert!(continues(&answers[0]));
    assert_eq!(denial(&answers[1])["reference_id"], "body-not-fully-seen");
    let (logs, alerts) = filter.finish();
    assert!(logs[0].starts_with("403 0B "));
    assert!(logs[0].ends_with("message over --max-message-mib, body not read"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["metadata"]["correlation_uid"], "req-large");

    let mut open = screener();
    open.on_budget = BudgetPolicy::Allow;
    let filter = start_with(open, 4096);
    let answers = filter.run(buffered("req-large", &large));
    assert_eq!(answers.len(), 2);
    assert!(answers.iter().all(continues));
    assert!(matches!(
        answers[1].as_ref().unwrap().response,
        Some(Response::RequestBody(_))
    ));
    let (logs, alerts) = filter.finish();
    assert!(logs[0].starts_with("continue 0B "));
    assert_eq!(alerts[0]["disposition"], "Allowed");
}

#[test]
fn full_duplex_streaming_is_refused_not_mishandled() {
    let filter = start(screener());
    let answers = filter.run(vec![
        in_mode(headers("req"), BodySendMode::FullDuplexStreamed),
        body(&frame(TOKEN), true),
    ]);
    assert_eq!(answers, [Err(tonic::Code::Unimplemented)]);
    let (logs, _) = filter.finish();
    assert!(logs[0].starts_with("error 0B "));
}

// Dry-run and observability mode.

#[test]
fn dry_run_continues_everything_and_raises_one_alert_marked_dry_run() {
    let mut dry = screener();
    dry.dry_run = true;
    let filter = start(dry);
    let found = frame(TOKEN);
    let answers = filter.run(streamed("req-dry", &found, 20));
    assert!(answers.len() > 3);
    assert!(answers.iter().all(continues));

    let (logs, alerts) = filter.finish();
    assert_eq!(logs.len(), 1);
    assert!(logs[0].starts_with(&format!("continue {}B ", found.len())));
    assert!(logs[0].contains(r#"dry-run, would have answered {"action":"deny""#));
    assert!(logs[0].contains(r#""reference_id":"canary-1"}"#));
    assert_eq!(alerts.len(), 1, "one alert, not one per chunk");
    assert_eq!(alerts[0]["action"], "Allowed");
    assert_eq!(alerts[0]["disposition"], "Logged");
    assert_eq!(alerts[0]["unmapped"]["dry_run"], true);
    assert_eq!(alerts[0]["metadata"]["correlation_uid"], "req-dry");
}

#[test]
fn dry_run_continues_a_request_that_was_not_fully_screened() {
    let mut dry = decoding(64);
    dry.dry_run = true;
    let filter = start(dry);
    let padded = frame(&hex("padding ".repeat(200).as_bytes()));
    assert!(filter.run(buffered("req", &padded)).iter().all(continues));
    let (logs, alerts) = filter.finish();
    assert!(logs[0].contains("dry-run, would have answered"));
    assert_eq!(alerts[0]["disposition"], "Logged");
}

#[test]
fn in_observability_mode_nothing_is_answered_and_a_token_raises_an_alert() {
    let filter = start(screener());
    let observed = |mut message: ProcessingRequest| {
        message.observability_mode = true;
        message
    };
    let answers = filter.run(vec![
        observed(headers("req-observed")),
        observed(body(&frame(TOKEN), true)),
    ]);
    assert!(answers.is_empty(), "Envoy ignores answers in this mode");
    let (logs, alerts) = filter.finish();
    assert!(logs[0].contains("Envoy is in observability mode, would have answered"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["disposition"], "Allowed");
    assert_eq!(alerts[0]["unmapped"]["token_id"], "canary-1");
}

// The response side.

#[test]
fn the_response_is_continued_and_not_scanned() {
    let filter = start(screener());
    let response = |request| ProcessingRequest {
        request: Some(request),
        ..ProcessingRequest::default()
    };
    let leaked = HttpBody {
        body: frame(TOKEN),
        end_of_stream: true,
        ..HttpBody::default()
    };
    let mut messages = buffered("req", &frame("clean"));
    messages.push(response(Request::ResponseHeaders(HttpHeaders::default())));
    messages.push(response(Request::ResponseBody(leaked)));
    messages.push(response(Request::ResponseTrailers(HttpTrailers::default())));
    let answers = filter.run(messages);
    assert_eq!(answers.len(), 5);
    assert!(answers.iter().all(continues));
    assert!(matches!(
        answers[2].as_ref().unwrap().response,
        Some(Response::ResponseHeaders(_))
    ));
    assert!(matches!(
        answers[3].as_ref().unwrap().response,
        Some(Response::ResponseBody(_))
    ));
    assert!(matches!(
        answers[4].as_ref().unwrap().response,
        Some(Response::ResponseTrailers(_))
    ));
    let (logs, alerts) = filter.finish();
    assert_eq!(logs.len(), 1, "one line per request");
    assert!(alerts.is_empty());
}

// Alerts.

#[test]
fn a_deny_raises_one_alert_with_the_request_id_and_no_token_text() {
    let filter = start(screener());
    filter.run(buffered("req-clean", &frame("nothing here")));
    filter.run(buffered(
        "0d5f487b-015e-4bda-a2c2-f1b226384908",
        &frame(TOKEN),
    ));
    // `finish` checks that the alert holds no token text.
    let (_, alerts) = filter.finish();
    assert_eq!(alerts.len(), 1);
    let event = &alerts[0];
    assert_eq!(event["class_uid"], 2004);
    assert_eq!(event["disposition"], "Blocked");
    assert_eq!(
        event["metadata"]["correlation_uid"],
        "0d5f487b-015e-4bda-a2c2-f1b226384908"
    );
    assert_eq!(event["unmapped"]["token_id"], "canary-1");
    assert_eq!(event["unmapped"]["pass"], "exact");
    assert_eq!(event["unmapped"]["enforcement_point"], "envoy-filter");
    assert!(
        event["metadata"]["uid"]
            .as_str()
            .unwrap()
            .starts_with("envoy-filter-")
    );
}

#[test]
fn each_alert_has_its_own_id() {
    let filter = start(screener());
    filter.run(buffered("a", &frame(TOKEN)));
    filter.run(buffered("b", &frame(TOKEN)));
    let (_, alerts) = filter.finish();
    assert_eq!(alerts.len(), 2);
    assert_ne!(alerts[0]["metadata"]["uid"], alerts[1]["metadata"]["uid"]);
}

#[test]
fn the_request_id_is_read_from_either_header_field_and_left_out_when_unfit() {
    let with = |key: &str, value: &str, raw: &[u8]| HttpHeaders {
        headers: Some(HeaderMap {
            headers: vec![HeaderValue {
                key: key.to_string(),
                value: value.to_string(),
                raw_value: raw.to_vec(),
            }],
        }),
        ..HttpHeaders::default()
    };
    assert_eq!(
        request_id(&with("x-request-id", "", b"abc-1")).as_deref(),
        Some("abc-1")
    );
    assert_eq!(
        request_id(&with("x-request-id", "abc-2", b"")).as_deref(),
        Some("abc-2")
    );
    assert_eq!(
        request_id(&with("X-Request-Id", "", b"abc-3")).as_deref(),
        Some("abc-3")
    );
    assert_eq!(request_id(&with("x-other", "", b"abc")), None);
    assert_eq!(request_id(&with("x-request-id", "", b"")), None);
    assert_eq!(request_id(&with("x-request-id", "", b"two words")), None);
    assert_eq!(request_id(&with("x-request-id", "", b"line\nbreak")), None);
    assert_eq!(request_id(&with("x-request-id", "", &[0xff, 0xfe])), None);
    assert_eq!(request_id(&with("x-request-id", "", &[b'a'; 257])), None);
    assert_eq!(request_id(&HttpHeaders::default()), None);

    // A body with no headers before it (request_header_mode SKIP) has no reference.
    let filter = start(screener());
    let answers = filter.run(vec![body(&frame(TOKEN), true)]);
    assert_eq!(denial(&answers[0])["reference_id"], "canary-1");
    let (_, alerts) = filter.finish();
    assert!(alerts[0]["metadata"].get("correlation_uid").is_none());
}

// Nothing shows a token.

#[test]
fn debug_output_never_holds_token_text() {
    let screener = decoding(usize::MAX);
    let shown = format!("{screener:?}");
    assert!(shown.contains("tokens: 2"), "{shown}");
    assert!(!shown.contains(TOKEN) && !shown.contains("second-canary"));

    let matcher = screener.matcher();
    let mut exchange = Exchange::new(&screener, &matcher);
    let Step::Reply(_) = exchange.handle(body(&TOKEN.as_bytes()[..20], false)) else {
        panic!("half a token continues");
    };
    // The scanner carries the last bytes it saw over to the next chunk.
    let shown = format!("{:?}", exchange.scanner);
    assert!(!shown.contains(&TOKEN[..20]), "{shown}");

    let config = args("--manifest --passes all --on-budget-exceeded deny tokens.json").unwrap();
    assert!(!format!("{config:?}").contains(TOKEN));
}

#[test]
fn a_bad_tokens_file_is_refused_without_showing_tokens() {
    let short = Screener::new(format!("{TOKEN}\nabc\n").as_bytes(), false).unwrap_err();
    assert!(!short.contains(TOKEN) && !short.contains("abc"), "{short}");
    let empty = Screener::new(b"# nothing\n", false).unwrap_err();
    assert!(empty.contains("no tokens"));
    let manifest = Screener::new(TOKENS.as_bytes(), true).unwrap_err();
    assert!(manifest.starts_with("manifest: "));
    assert!(!manifest.contains(TOKEN));
}

// Reloading the tokens file.

/// A reloader for the tokens file at `path`, for a filter that started with
/// the contents `loaded`.
fn watching(path: &str, manifest: bool, loaded: &[u8]) -> Reloader {
    Reloader::new(TokenSource::new(path, manifest), Digest::of(loaded, None))
}

/// Whether a request whose body holds `token` is denied.
fn denies(filter: &Harness, token: &str) -> bool {
    let answers = filter.run(buffered("req", &frame(token)));
    immediate(answers.last().unwrap()).is_some()
}

#[test]
fn a_reload_picks_up_a_new_token_once_the_file_has_settled() {
    let file = TempFile::new(TOKENS);
    let filter = start(screener());
    let mut reloader = watching(file.path(), false, TOKENS.as_bytes());
    assert!(denies(&filter, TOKEN));
    assert!(!denies(&filter, OTHER_TOKEN));

    assert_eq!(reloader.check(&filter.screener), None);
    file.write(&format!("{OTHER_TOKEN}\n"));
    // The first sight of a change waits for a second look.
    assert_eq!(reloader.check(&filter.screener), None);
    assert!(!denies(&filter, OTHER_TOKEN));
    let line = reloader.check(&filter.screener).unwrap();
    assert!(line.ends_with("1 token in force (was 2)"), "{line}");
    assert!(denies(&filter, OTHER_TOKEN));
    // The token that was removed is no longer denied.
    assert!(!denies(&filter, TOKEN));
    assert_eq!(reloader.check(&filter.screener), None);
}

#[test]
fn a_request_in_flight_finishes_on_the_tokens_it_started_with() {
    let file = TempFile::new(TOKENS);
    let filter = start(screener());
    let mut reloader = watching(file.path(), false, TOKENS.as_bytes());

    let mut session = filter.open();
    session.send(headers("req-before"));
    assert!(continues(&session.next().unwrap()));

    file.write(&format!("{OTHER_TOKEN}\n"));
    reloader.check(&filter.screener);
    assert!(reloader.check(&filter.screener).is_some());

    session.send(body(&frame(OTHER_TOKEN), true));
    assert!(continues(&session.next().unwrap()));
    drop(session);
    assert!(denies(&filter, OTHER_TOKEN));
}

#[test]
fn a_file_that_does_not_load_leaves_the_old_tokens_in_force() {
    let file = TempFile::new(TOKENS);
    let filter = start(decoding(usize::MAX));
    let mut reloader = watching(file.path(), false, TOKENS.as_bytes());

    file.write(&format!("{OTHER_TOKEN}\nabc\n"));
    assert_eq!(reloader.check(&filter.screener), None);
    let line = reloader.check(&filter.screener).unwrap();
    assert!(
        line.contains("failed, the tokens loaded before stay in force (2)"),
        "{line}"
    );
    assert!(!line.contains(OTHER_TOKEN));
    // Logged once, not at every check.
    assert_eq!(reloader.check(&filter.screener), None);
    assert!(denies(&filter, TOKEN));
    assert!(!denies(&filter, OTHER_TOKEN));

    // A good file after a bad one loads, and keeps the decoding settings.
    file.write(&format!("{OTHER_TOKEN}\n"));
    reloader.check(&filter.screener);
    assert!(reloader.check(&filter.screener).is_some());
    assert!(denies(&filter, &hex(OTHER_TOKEN.as_bytes())));
}

#[test]
fn a_manifest_reloads_as_a_manifest() {
    let manifest = |id: &str, token: &str| {
        format!(r#"{{"version":1,"tokens":[{{"id":"{id}","token":"{token}"}}]}}"#)
    };
    let first = manifest("db-backup-key", TOKEN);
    let file = TempFile::new(&first);
    let filter = start(Screener::new(first.as_bytes(), true).unwrap());
    let answers = filter.run(buffered("req", &frame(TOKEN)));
    assert_eq!(denial(&answers[1])["reference_id"], "db-backup-key");

    let mut reloader = watching(file.path(), true, first.as_bytes());
    file.write(&manifest("ci-deploy-key", OTHER_TOKEN));
    reloader.check(&filter.screener);
    reloader.check(&filter.screener).unwrap();
    let answers = filter.run(buffered("req", &frame(OTHER_TOKEN)));
    assert_eq!(denial(&answers[1])["reference_id"], "ci-deploy-key");
}

// Signed manifests.

fn plain_manifest(id: &str, token: &str) -> String {
    format!(r#"{{"version":1,"tokens":[{{"id":"{id}","token":"{token}"}}]}}"#)
}

fn signing_key() -> SecretKey {
    SecretKey::from_seed([4; 32])
}

#[test]
fn a_signed_manifest_loads_and_a_changed_one_does_not() {
    let secret = signing_key();
    let manifest = plain_manifest("decoy-1", TOKEN);
    let file = TempFile::new(&manifest);
    let signature_file = signature_path(file.path());
    std::fs::write(&signature_file, secret.sign(manifest.as_bytes())).unwrap();
    // As `main` loads it: the manifest and `<path>.sig`, read from disk.
    let source = TokenSource::signed(file.path(), secret.public());
    let (registry, _) = source.load().unwrap();
    let filter = start(Screener::for_registry(&registry).unwrap());
    let answers = filter.run(buffered("req", &frame(TOKEN)));
    assert_eq!(denial(&answers[1])["reference_id"], "decoy-1");

    // The same signature over a manifest with another token.
    file.write(&plain_manifest("decoy-1", OTHER_TOKEN));
    let error = source.load().unwrap_err().to_string();
    assert!(error.contains("does not match its signature"), "{error}");
    assert!(!error.contains(OTHER_TOKEN));

    // A signature by some other key.
    file.write(&manifest);
    let other = SecretKey::from_seed([5; 32]).sign(manifest.as_bytes());
    std::fs::write(&signature_file, other).unwrap();
    assert!(source.load().is_err());

    // No signature at all.
    std::fs::remove_file(&signature_file).unwrap();
    assert!(source.load().is_err());
}

#[test]
fn a_reload_needs_a_signature_that_fits_the_new_manifest() {
    let secret = signing_key();
    let first = plain_manifest("first", TOKEN);
    let first_signature = secret.sign(first.as_bytes());
    let file = TempFile::new(&first);
    let signature_file = signature_path(file.path());
    std::fs::write(&signature_file, &first_signature).unwrap();
    let key = secret.public();
    let signed = Some((first_signature.as_bytes(), &key));
    let registry = registry_from(first.as_bytes(), true, signed).unwrap();
    let filter = start(Screener::for_registry(&registry).unwrap());
    let mut reloader = Reloader::new(
        TokenSource::signed(file.path(), key.clone()),
        Digest::of(first.as_bytes(), Some(first_signature.as_bytes())),
    );
    assert_eq!(reloader.check(&filter.screener), None);

    // Someone swaps the manifest but cannot sign it.
    let second = plain_manifest("second", OTHER_TOKEN);
    file.write(&second);
    assert_eq!(reloader.check(&filter.screener), None);
    let line = reloader.check(&filter.screener).unwrap();
    assert!(
        line.contains("failed") && line.contains("does not match its signature"),
        "{line}"
    );
    assert!(!line.contains(OTHER_TOKEN), "{line}");
    assert!(denies(&filter, TOKEN), "the signed tokens stay in force");
    assert!(!denies(&filter, OTHER_TOKEN));
    // Logged once, not at every check.
    assert_eq!(reloader.check(&filter.screener), None);

    // The owner signs the new manifest: now it loads.
    std::fs::write(&signature_file, secret.sign(second.as_bytes())).unwrap();
    assert_eq!(reloader.check(&filter.screener), None);
    let line = reloader.check(&filter.screener).unwrap();
    assert!(line.contains("reloaded"), "{line}");
    assert!(denies(&filter, OTHER_TOKEN));
    assert!(!denies(&filter, TOKEN));

    // A missing signature file is a failure, not a pass.
    file.write(&plain_manifest("third", TOKEN));
    std::fs::remove_file(&signature_file).unwrap();
    reloader.check(&filter.screener);
    let line = reloader.check(&filter.screener).unwrap();
    assert!(line.contains("failed"), "{line}");
    assert!(denies(&filter, OTHER_TOKEN));
    assert!(!denies(&filter, TOKEN));
}

#[test]
fn the_manifest_key_option_parses_and_implies_a_manifest() {
    let config = args("--manifest-key signing.pub manifest.json").unwrap();
    assert_eq!(config.common.manifest_key.as_deref(), Some("signing.pub"));
    assert!(config.common.manifest);
    assert_eq!(args("manifest.json").unwrap().common.manifest_key, None);
    assert!(args("--manifest-key").is_err());
}

// The command line.

#[test]
fn the_defaults_are_loopback_no_echo_and_the_exact_pass() {
    let config = args("tokens.txt").unwrap();
    assert_eq!(config.path, "tokens.txt");
    assert_eq!(config.addr, "127.0.0.1:9001");
    assert!(
        config
            .addr
            .parse::<SocketAddr>()
            .unwrap()
            .ip()
            .is_loopback()
    );
    assert!(!config.echo && !config.common.manifest && !config.common.dry_run);
    assert_eq!(config.common.passes, Passes::EXACT);
    assert_eq!(config.common.on_budget, None);
    assert_eq!(config.common.limits.max_time, Some(Duration::from_secs(5)));
    assert_eq!(config.max_message, 64 << 20);
    assert_eq!(config.common.reload, None);
    assert!(config.common.alerts.is_empty());
}

#[test]
fn the_options_parse() {
    let config = args(
        "--echo-token --manifest --dry-run --passes json,base64 --on-budget-exceeded allow \
         --decode-limit-mib 8 --decode-time-ms=250 --decode-depth 3 --max-message-mib 16 \
         --alerts stdout --alerts file:/var/log/honeyhook.jsonl --reload-secs 5 \
         tokens.json 127.0.0.1:9100",
    )
    .unwrap();
    assert_eq!(config.path, "tokens.json");
    assert_eq!(config.addr, "127.0.0.1:9100");
    assert!(config.echo && config.common.manifest && config.common.dry_run);
    assert_eq!(config.common.passes, Passes::JSON | Passes::BASE64);
    assert_eq!(config.common.on_budget, Some(BudgetPolicy::Allow));
    assert_eq!(config.common.limits.max_decoded_bytes, 8 << 20);
    assert_eq!(
        config.common.limits.max_time,
        Some(Duration::from_millis(250))
    );
    assert_eq!(config.common.limits.max_depth, 3);
    assert_eq!(config.max_message, 16 << 20);
    assert_eq!(config.common.alerts.len(), 2);
    assert_eq!(config.common.reload, Some(Duration::from_secs(5)));
}

#[test]
fn decoding_needs_an_explicit_budget_policy() {
    let error = args("--passes all tokens.txt").unwrap_err();
    assert!(error.contains("--on-budget-exceeded"));
    assert!(args("--passes exact tokens.txt").is_ok());
    assert!(args("--passes all --on-budget-exceeded deny tokens.txt").is_ok());
    // Without decoding the option is still taken: it also covers a body Envoy
    // sends only part of.
    let config = args("--on-budget-exceeded allow tokens.txt").unwrap();
    assert_eq!(config.common.on_budget, Some(BudgetPolicy::Allow));
}

#[test]
fn bad_command_lines_are_refused() {
    for line in [
        "",
        "a b c",
        "--no-such-option tokens.txt",
        "--passes rot13 tokens.txt",
        "--on-budget-exceeded maybe tokens.txt",
        "--decode-limit-mib lots tokens.txt",
        "--max-message-mib 0 tokens.txt",
        "--reload-secs 0 tokens.txt",
        "--reload-secs soon tokens.txt",
        "--alerts https://example.com/hook tokens.txt",
        "tokens.txt --alerts",
    ] {
        assert!(args(line).is_err(), "`{line}` should be refused");
    }
}

// Found in review.

#[test]
fn a_token_in_the_request_id_never_reaches_an_alert() {
    let filter = start(screener());
    let answers = filter.run(buffered(TOKEN, &frame(TOKEN)));
    assert_eq!(denial(&answers[1])["reference_id"], "canary-1");
    // `finish` itself checks that no alert holds token text.
    let (_, alerts) = filter.finish();
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0]["metadata"].get("correlation_uid").is_none());

    // The same when the alert is for a request that was not fully screened.
    let filter = start(screener());
    filter.run(vec![in_mode(headers(TOKEN), BodySendMode::None)]);
    let (_, alerts) = filter.finish();
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0]["metadata"].get("correlation_uid").is_none());
}

/// Request headers with a `content-encoding`.
fn encoded(request_id: &str, coding: &str) -> ProcessingRequest {
    let mut message = headers(request_id);
    if let Some(Request::RequestHeaders(headers)) = &mut message.request {
        headers.headers.as_mut().unwrap().headers.push(HeaderValue {
            key: "Content-Encoding".to_string(),
            raw_value: coding.as_bytes().to_vec(),
            ..HeaderValue::default()
        });
    }
    message
}

#[test]
fn a_compressed_body_is_not_passed_off_as_screened() {
    // Stands in for a gzip body: the filter would see bytes with no token in them.
    let request = |coding: &str| vec![encoded("req-gzip", coding), body(b"\x1f\x8b\x08", true)];

    let filter = start(screener());
    let answers = filter.run(request("gzip"));
    assert_eq!(answers.len(), 1, "refused at the headers");
    assert_eq!(denial(&answers[0])["reference_id"], "body-not-fully-seen");
    let (logs, alerts) = filter.finish();
    assert!(logs[0].starts_with("403 "));
    assert!(logs[0].contains("compressed"));
    assert_eq!(alerts.len(), 1);

    let mut open = screener();
    open.on_budget = BudgetPolicy::Allow;
    let filter = start(open);
    assert!(filter.run(request("identity, br")).iter().all(continues));
    let (logs, alerts) = filter.finish();
    assert!(logs[0].ends_with("not fully screened"));
    assert_eq!(alerts[0]["disposition"], "Allowed");

    // `identity` means not encoded.
    let filter = start(screener());
    assert!(filter.run(request("identity")).iter().all(continues));
    assert!(filter.finish().1.is_empty());
}

#[test]
fn a_body_mode_this_build_does_not_know_is_refused() {
    let filter = start(screener());
    let mut first = in_mode(headers("req"), BodySendMode::Buffered);
    first.protocol_config.as_mut().unwrap().request_body_mode = 99;
    let answers = filter.run(vec![first, body(&frame(TOKEN), true)]);
    assert_eq!(answers, [Err(tonic::Code::Unimplemented)]);
}

#[test]
fn a_deny_after_the_request_seemed_over_is_still_logged() {
    let mut open = screener();
    open.on_budget = BudgetPolicy::Allow;
    let filter = start(open);
    // Envoy says it sends no body, then sends one with a token in it.
    let answers = filter.run(vec![
        in_mode(headers("req-late"), BodySendMode::None),
        body(&frame(TOKEN), true),
    ]);
    assert_eq!(denial(answers.last().unwrap())["reference_id"], "canary-1");
    let (logs, _) = filter.finish();
    assert!(logs.iter().any(|line| line.starts_with("403 ")), "{logs:?}");
}

// Expiry warnings.

/// A manifest with one token that expired on 2026-12-01 and, with `soon`, one
/// that expires on 2027-01-06.
fn dated_manifest(soon: bool) -> String {
    let past =
        format!(r#"{{"id":"past","tenant":"acme","expires":"2026-12-01","token":"{TOKEN}"}}"#);
    let soon = if soon {
        format!(r#",{{"id":"soon","expires":"2027-01-06","token":"{OTHER_TOKEN}"}}"#)
    } else {
        String::new()
    };
    format!(r#"{{"version":1,"tokens":[{past}{soon}]}}"#)
}

/// The watch a program would hold after starting with `manifest`.
fn expiry_watch(manifest: &str, within_days: u32) -> ExpiryWatch {
    let registry = honeyhook_core::Registry::from_manifest(manifest.as_bytes()).unwrap();
    let mut watch = ExpiryWatch::new(within_days);
    watch.load(&registry);
    watch
}

#[test]
fn the_expiry_warning_option_parses() {
    assert_eq!(args("tokens.txt").unwrap().common.expiry_warning_days, 30);
    let config = args("--expiry-warning-days 7 tokens.txt").unwrap();
    assert_eq!(config.common.expiry_warning_days, 7);
    let config = args("--expiry-warning-days=0 tokens.txt").unwrap();
    assert_eq!(config.common.expiry_warning_days, 0);
    assert!(args("--expiry-warning-days soon tokens.txt").is_err());
    assert!(args("--expiry-warning-days").is_err());
    assert!(USAGE.contains("--expiry-warning-days <n>"));
}

#[test]
fn a_reload_warns_of_expiry_and_an_expired_token_is_still_denied() {
    let first = dated_manifest(false);
    let file = TempFile::new(&first);
    let filter = start(Screener::new(first.as_bytes(), true).unwrap());
    let mut watch = expiry_watch(&first, 30);
    let today = honeyhook_core::Date::parse("2026-12-07").unwrap();
    let at_start = watch.lines(today);
    assert_eq!(
        at_start,
        [
            "expiry warning: token past (tenant acme), expiry date 2026-12-01, 6 days ago: \
          expired; still matched, as a retired token is"
        ]
    );
    let answers = filter.run(buffered("req", &frame(TOKEN)));
    assert_eq!(denial(&answers[1])["reference_id"], "past");

    let mut reloader = watching(file.path(), true, first.as_bytes()).with_expiry(watch);
    assert!(reloader.tick(&filter.screener, Some(today)).is_empty());
    file.write(&dated_manifest(true));
    assert!(reloader.tick(&filter.screener, Some(today)).is_empty());
    let lines = reloader.tick(&filter.screener, Some(today));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("reloaded "), "{lines:?}");
    assert_eq!(
        lines[1],
        "expiry warning: token soon (tenant default), expiry date 2027-01-06, 30 days left: \
         expires soon; it stays matched after that date"
    );
    for (token, id) in [(TOKEN, "past"), (OTHER_TOKEN, "soon")] {
        let answers = filter.run(buffered("req", &frame(token)));
        assert_eq!(denial(&answers[1])["reference_id"], id);
    }
    // Later the same day: nothing. The next day: both again, once.
    assert!(reloader.tick(&filter.screener, Some(today)).is_empty());
    let tomorrow = today.plus_days(1);
    let lines = reloader.tick(&filter.screener, tomorrow);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(reloader.tick(&filter.screener, tomorrow).is_empty());
    for line in at_start.iter().chain(&lines) {
        assert!(!line.contains(TOKEN) && !line.contains(OTHER_TOKEN));
    }
}

// Who made the request, in the alert.

/// Request headers with `extra` after the usual ones.
fn headers_with(request_id: &str, extra: &[(&str, &[u8])]) -> ProcessingRequest {
    let mut message = headers(request_id);
    let Some(Request::RequestHeaders(headers)) = &mut message.request else {
        unreachable!("`headers` makes request headers");
    };
    let map = headers.headers.as_mut().unwrap();
    for (key, value) in extra {
        map.headers.push(HeaderValue {
            key: key.to_string(),
            raw_value: value.to_vec(),
            ..HeaderValue::default()
        });
    }
    message
}

fn context_args() -> ContextSource {
    args(
        "--actor-header X-Actor --source-application-header x-app --agent-header x-agent \
         --run-header x-run --session-header x-session --task-header x-task \
         --model-header=x-model --alert-label env=prod \
         --alert-label team=payments --alert-label-header ticket=X-Ticket \
         --alert-label-header team=x-team tokens.txt",
    )
    .unwrap()
    .context
}

#[test]
fn an_alert_says_who_made_the_request_when_headers_are_named_for_it() {
    let mut screener = screener();
    screener.context = context_args();
    let filter = start(screener);
    let found = frame(TOKEN);
    let long = [b's'; 257];
    let holds_token = format!("session-{TOKEN}");
    // 1: every header, once; names are matched without regard to case.
    filter.run(vec![
        headers_with(
            "req-1",
            &[
                ("x-actor", b"user_made_up_01"),
                ("X-App", b"claude-code"),
                ("x-agent", b"build-fixer"),
                ("x-run", b"run-0007"),
                ("x-session", b"session-41"),
                ("x-task", b"nightly-triage"),
                ("x-model", b"example-model"),
                ("x-ticket", b"made-up-41"),
                ("x-team", b"from-the-request"),
            ],
        ),
        body(&found, true),
    ]);
    // 2: values that may not be used: a token; too long; repeated; not
    // UTF-8; a control character. The model is fine.
    filter.run(vec![
        headers_with(
            "req-2",
            &[
                ("x-actor", holds_token.as_bytes()),
                ("x-app", &long),
                ("x-run", TOKEN.as_bytes()),
                ("x-session", b"one"),
                ("x-session", b"two"),
                ("x-task", &[0xff, 0xfe]),
                ("x-model", "mod\u{e8}le-7".as_bytes()),
                ("x-ticket", b"a\nb"),
            ],
        ),
        body(&found, true),
    ]);
    // 3: a clean request raises no alert.
    filter.run(vec![
        headers_with("req-3", &[("x-actor", b"user_made_up_01")]),
        body(&frame("nothing here"), true),
    ]);
    // `finish` checks that no alert holds token text.
    let (logs, alerts) = filter.finish();
    assert_eq!(alerts.len(), 2);
    assert_eq!(
        alerts[0]["unmapped"],
        serde_json::json!({
            "enforcement_point": "envoy-filter",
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
            "labels": {"env": "prod", "team": "payments", "ticket": "made-up-41"},
        })
    );
    let unmapped = alerts[1]["unmapped"].as_object().unwrap();
    assert_eq!(unmapped["model"], "mod\u{e8}le-7");
    assert_eq!(
        unmapped["labels"],
        serde_json::json!({"env": "prod", "team": "payments"})
    );
    assert_eq!(unmapped.len(), 7, "five members, the model and the labels");
    // The log lines say nothing of the caller.
    assert!(logs.iter().all(|line| !line.contains("user_made_up_01")));
}

#[test]
fn without_the_options_the_alert_is_as_before_whatever_the_headers() {
    let filter = start(screener());
    filter.run(vec![
        headers_with("req-1", &[("x-actor", b"user_made_up_01")]),
        body(&frame(TOKEN), true),
    ]);
    let (_, alerts) = filter.finish();
    assert_eq!(
        alerts[0]["unmapped"],
        serde_json::json!({
            "enforcement_point": "envoy-filter",
            "dry_run": false,
            "token_id": "canary-1",
            "tenant": "default",
            "pass": "exact",
        })
    );
}

#[test]
fn the_context_options_parse_and_refuse_bad_values() {
    assert_eq!(
        args("tokens.txt").unwrap().context,
        ContextSource::default()
    );
    let context = context_args();
    assert_eq!(context.actor.as_deref(), Some("x-actor"));
    assert_eq!(context.model.as_deref(), Some("x-model"));
    assert_eq!(context.source_application.as_deref(), Some("x-app"));
    assert_eq!(context.run.as_deref(), Some("x-run"));
    assert_eq!(
        context.labels.iter().collect::<Vec<_>>(),
        [("env", "prod"), ("team", "payments")]
    );
    assert_eq!(
        context.label_headers,
        [
            ("ticket".to_string(), "x-ticket".to_string()),
            ("team".to_string(), "x-team".to_string())
        ]
    );
    for bad in [
        "--actor-header t",
        "--agent-header two:words t",
        "--run-header t",
        "--source-application-header= t",
        "--alert-label env t",
        "--alert-label Env=prod t",
        "--alert-label env=a --alert-label env=b t",
        "--alert-label-header ticket t",
        "--alert-label-header Ticket=x-ticket t",
        "--alert-label-header ticket= t",
        "--alert-label-header ticket=x-a --alert-label-header ticket=x-b t",
        // A forgotten value does not take the next option for one.
        "--actor-header --dry-run t",
        "--task-header --alert-label=env=prod t",
        "--model-header=--dry-run t",
        "--alert-label --dry-run t",
        "--alert-label-header --dry-run t",
        "--alert-label-header --actor-header=x-actor t",
    ] {
        assert!(args(bad).is_err(), "{bad}");
    }
    // The message says what went wrong, and dry-run was not switched on by
    // an option that was taken for a header name.
    let problem = args("--actor-header --dry-run t").unwrap_err();
    assert!(problem.contains("--actor-header") && problem.contains("another option"));
}

#[test]
fn the_caller_is_in_alerts_raised_when_only_the_headers_have_come() {
    let context: &[(&str, &[u8])] = &[
        ("x-actor", b"user_made_up_01"),
        ("x-session", b"session-41"),
        ("x-ticket", b"made-up-41"),
    ];
    // Envoy set not to send bodies, and a compressed body: both are
    // answered at the headers.
    let unsent = in_mode(headers_with("req-unsent", context), BodySendMode::None);
    let mut compressed = headers_with("req-gzip", context);
    if let Some(Request::RequestHeaders(headers)) = &mut compressed.request {
        headers.headers.as_mut().unwrap().headers.push(HeaderValue {
            key: "content-encoding".to_string(),
            raw_value: b"gzip".to_vec(),
            ..HeaderValue::default()
        });
    }
    for first in [unsent, compressed] {
        let mut screener = screener();
        screener.context = context_args();
        let filter = start(screener);
        let answers = filter.run(vec![first]);
        assert_eq!(denial(&answers[0])["reference_id"], "body-not-fully-seen");
        let (_, alerts) = filter.finish();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0]["severity"], "Medium");
        let unmapped = &alerts[0]["unmapped"];
        assert_eq!(unmapped["actor_id"], "user_made_up_01");
        assert_eq!(unmapped["session_id"], "session-41");
        assert_eq!(unmapped["labels"]["ticket"], "made-up-41");
    }
}

#[test]
fn the_caller_is_read_from_the_older_header_field_too() {
    // Older versions of Envoy sent a header's value in `value`.
    let mut message = headers("req-1");
    if let Some(Request::RequestHeaders(headers)) = &mut message.request {
        let map = headers.headers.as_mut().unwrap();
        for (key, value) in [("x-actor", "user_made_up_01"), ("x-ticket", "made-up-41")] {
            map.headers.push(HeaderValue {
                key: key.to_string(),
                value: value.to_string(),
                ..HeaderValue::default()
            });
        }
        // A token in that field is screened like any other.
        map.headers.push(HeaderValue {
            key: "x-session".to_string(),
            value: format!("session-{TOKEN}"),
            ..HeaderValue::default()
        });
    }
    let mut screener = screener();
    screener.context = context_args();
    let filter = start(screener);
    filter.run(vec![message, body(&frame(TOKEN), true)]);
    // `finish` checks that no alert holds token text.
    let (_, alerts) = filter.finish();
    assert_eq!(alerts.len(), 1);
    let unmapped = &alerts[0]["unmapped"];
    assert_eq!(unmapped["actor_id"], "user_made_up_01");
    assert_eq!(unmapped["labels"]["ticket"], "made-up-41");
    assert!(unmapped.get("session_id").is_none());
}

#[test]
fn a_stream_without_a_headers_message_alerts_without_a_caller() {
    let mut screener = screener();
    screener.context = context_args();
    let filter = start(screener);
    filter.run(vec![body(&frame(TOKEN), true)]);
    let (_, alerts) = filter.finish();
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0]["unmapped"],
        serde_json::json!({
            "enforcement_point": "envoy-filter",
            "dry_run": false,
            "token_id": "canary-1",
            "tenant": "default",
            "pass": "exact",
            "labels": {"env": "prod", "team": "payments"},
        })
    );
}

#[test]
fn a_token_cut_in_two_across_headers_takes_every_header_value_out() {
    let (first, second) = TOKEN.split_at(TOKEN.len() / 2);
    let mut screener = screener();
    screener.context = context_args();
    let filter = start(screener);
    let found = frame(TOKEN);
    // In two members written one after the other; and in two members with
    // another between them, which do not join.
    filter.run(vec![
        headers_with(
            "req-1",
            &[
                ("x-actor", b"user_made_up_01"),
                ("x-session", first.as_bytes()),
                ("x-model", second.as_bytes()),
                ("x-ticket", b"made-up-41"),
            ],
        ),
        body(&found, true),
    ]);
    filter.run(vec![
        headers_with(
            "req-2",
            &[
                ("x-session", first.as_bytes()),
                ("x-model", b"example-model"),
                ("x-agent", second.as_bytes()),
            ],
        ),
        body(&found, true),
    ]);
    // `finish` checks that no alert holds token text.
    let (_, alerts) = filter.finish();
    assert_eq!(alerts.len(), 2);
    let members = |index: usize| {
        let unmapped = alerts[index]["unmapped"].as_object().unwrap();
        ["actor_id", "session_id", "model", "agent_id"]
            .into_iter()
            .filter(|name| unmapped.contains_key(*name))
            .collect::<Vec<_>>()
    };
    assert!(members(0).is_empty(), "a token in two headers");
    // The operator's labels stay; the one from a header goes.
    assert!(
        alerts[0]["unmapped"]["labels"] == serde_json::json!({"env": "prod", "team": "payments"}),
        "only the operator's labels"
    );
    assert!(
        members(1) == ["session_id", "model", "agent_id"],
        "pieces that do not meet"
    );
}
