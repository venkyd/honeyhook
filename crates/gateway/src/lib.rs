// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! A [Tower](https://docs.rs/tower) middleware that screens the body of an
//! HTTP request for honeytokens before the inner service sees it.
//!
//! Put it in front of the service that forwards requests to a model vendor.
//! It scans bytes and knows nothing about any vendor's API, so the same layer
//! serves all of them. Only the request body and its trailers are screened:
//! the request's headers and its URI are not, and neither is the response.
//!
//! ```
//! use honeyhook_core::{Limits, Passes, Registry};
//! use honeyhook_gateway::{BudgetPolicy, MatcherHandle, MatcherSet, ScreenLayer};
//!
//! let registry = Registry::from_token_list("hh9f2c61d07ab34e5c8a1f6b3d")?;
//! let matchers = MatcherHandle::new(MatcherSet::from_registry(
//!     &registry,
//!     Passes::ALL,
//!     Limits::default(),
//! )?);
//! // The policy for a request that cannot be fully screened has no default.
//! let layer = ScreenLayer::new(matchers.clone(), BudgetPolicy::Deny)
//!     .max_body_bytes(8 * 1024 * 1024);
//! // `layer` now wraps any `tower::Service` that takes an `http::Request`,
//! // and `matchers.replace(..)` loads new tokens while it runs.
//! # let _ = layer;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! See `examples/axum_gateway.rs` for a runnable server.
//!
//! # What happens to a request
//!
//! 1. The body is read frame by frame. Each data frame is scanned as it
//!    arrives (with a [`StreamScanner`](honeyhook_core::StreamScanner), so a
//!    token split across frames is found) and held back. In a trailers
//!    frame, each name and each value is scanned on its own. Nothing reaches
//!    the inner service until the whole body has a verdict, because a chunk
//!    already forwarded cannot be recalled.
//! 2. **No token:** the inner service is called with the same headers and a
//!    [`ScreenedBody`] that yields the same frames, byte for byte, except
//!    that data frames with no bytes in them are left out.
//! 3. **A token**, in the data or in a trailer: the inner service is not
//!    called. The reply is `403` with a small JSON body that names the
//!    token's id. Reading stops at the frame that completed the token.
//! 4. **Not fully screened:** the [`BudgetPolicy`] given to
//!    [`ScreenLayer::new`] decides. `Deny` refuses the request and `Allow`
//!    lets it through. The cases are:
//!    - The matcher's decode budget ran out: `403`.
//!    - The body is larger than [`ScreenLayer::max_body_bytes`], or arrived
//!      in so many small frames that holding them would take more memory
//!      than that limit allows: `413`. Under `Allow`, the part that was read
//!      was scanned and the rest is passed on unscanned as it arrives.
//!    - The request has a `Content-Encoding` other than `identity`, such as
//!      `gzip`: `415`. The body is not decompressed, and a token inside a
//!      compressed body cannot be seen, so none of it counts as screened.
//!      Under `Allow` it is passed on unscanned.
//! 5. A body that fails while it is read gets `400`, in dry-run mode and
//!    under either policy: there is no complete body to pass on. The inner
//!    service is not called.
//!
//! In dry-run mode every request that would have been refused in steps 3 and
//! 4 goes through instead, and its alert is marked as a dry run. A request
//! that the `Allow` policy lets through was not going to be refused, so its
//! alert says "allowed" with or without dry-run mode.
//!
//! Every case in steps 3, 4 and 5 raises an alert, if [`ScreenLayer::alerts`]
//! was given a writer. Alerts, log lines, errors and `Debug` output never
//! hold token text. The deny reply holds it only if
//! [`ScreenLayer::echo_token`] is turned on.
//!
//! # Tenants
//!
//! With [`ScreenLayer::tenant_header`] set, the value of that request header
//! is taken as the tenant's name, and the request is checked against that
//! tenant's tokens only. A request without the header, with the header more
//! than once, or whose value names no tenant in the [`MatcherSet`], is
//! checked against every tenant's tokens.
//!
//! Whoever sets that header chooses which tokens a request is checked
//! against. Use a header that the gateway's own trusted front end sets or
//! overwrites, never one a client can send unchanged.
//!
//! # Where the scanning runs
//!
//! Scanning is CPU work and it runs inline, on the task that polls the
//! request, not on a blocking-thread pool. To keep that fair to other tasks,
//! a frame is scanned in pieces of at most 64 KiB and the future yields to
//! the executor after every 64 KiB scanned. Each frame read also counts as
//! 1 KiB, so a body of empty or tiny frames that is always ready yields at
//! least every 64 frames. One poll therefore does a bounded amount of work:
//! the exact pass covers 64 KiB in tens of microseconds, and the decoding
//! passes are bounded per piece by the matcher's
//! [`Limits`](honeyhook_core::Limits). The bytes scanned for one request are
//! bounded by `max_body_bytes`, plus its trailers.
//!
//! This keeps the crate free of any async runtime: it needs no `tokio`, and
//! works on any executor. The cost is that an encoded token is found across
//! a piece boundary only if its encoded form fits in the scanner's window
//! (see [`honeyhook_core::stream`]), the same rule that already applies
//! between network frames. A token that appears byte for byte is always
//! found. Set [`Limits::max_time`](honeyhook_core::Limits::max_time) if the
//! decoding passes are on and requests are untrusted.
//!
//! # Bounds on the service
//!
//! The future is boxed and `Send`, so the inner service, its future and the
//! request body must be `Send + 'static`. (The scanner borrows the matcher,
//! and only an `async` block can hold both across a wait without `unsafe`.)

mod body;
mod matchers;

use std::collections::VecDeque;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use honeyhook_alert::Alerts;
use honeyhook_core::alert::{Alert, Finding, Outcome};
use honeyhook_core::{Matcher, Pass, Verdict};
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body::{Body, Frame};
use serde_json::json;
use tower::{Layer, Service};

pub use body::{ResponseBody, ScreenedBody};
pub use matchers::{MatcherHandle, MatcherSet};

/// The largest body screened unless [`ScreenLayer::max_body_bytes`] says
/// otherwise: 64 MiB, the hook server's limit.
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 << 20;

/// The header a request's reference is read from unless
/// [`ScreenLayer::request_id_header`] says otherwise.
pub const DEFAULT_REQUEST_ID_HEADER: &str = "x-request-id";

/// What every alert from this crate gives as its enforcement point.
pub const ENFORCEMENT_POINT: &str = "gateway";

/// A frame is scanned in pieces of at most this many bytes, and the future
/// yields to the executor after this many bytes scanned.
const SCAN_PIECE: usize = 64 * 1024;

/// What reading one frame counts for toward the next yield, whatever is in
/// it, so that frames with little or nothing to scan still lead to a yield.
const FRAME_YIELD_COST: usize = 1024;

/// What one held frame is charged on top of its data: the size of the frame
/// itself in the queue of held frames.
const FRAME_OVERHEAD: usize = size_of::<Frame<Bytes>>();

/// What each trailer is charged on top of its name and value: about what a
/// header map keeps for one entry.
const TRAILER_OVERHEAD: usize = size_of::<HeaderName>() + size_of::<HeaderValue>();

/// The least that is allowed for the overhead of held frames, so that a
/// small `max_body_bytes` does not refuse a body in a few ordinary frames.
const MIN_OVERHEAD_ALLOWANCE: usize = 64 * 1024;

const DENY_REASON: &str = "This request contains a string your organization has blocked";
const UNSCREENED_REASON: &str =
    "This request could not be fully screened for strings your organization has blocked.";
const TOO_LARGE_REASON: &str =
    "This request is larger than can be screened for strings your organization has blocked.";
const ENCODED_REASON: &str = "This request has a Content-Encoding, so it cannot be screened for strings \
     your organization has blocked. Send the body uncompressed.";
const UNREADABLE_REASON: &str = "The request body could not be read.";

/// What to do with a request that could not be fully screened: the matcher's
/// decode budget ran out, the body is over the size limit, or the body has a
/// `Content-Encoding`.
///
/// There is no default. Failing open lets an unscreened request reach the
/// model; failing closed refuses requests that may be harmless. Which is
/// right depends on the deployment, so [`ScreenLayer::new`] asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetPolicy {
    /// Fail open: let the request through, and raise an alert.
    Allow,
    /// Fail closed: refuse the request, and raise an alert.
    Deny,
}

type Report = Arc<dyn Fn(&str) + Send + Sync>;

/// Everything a request needs, shared by the layer and its services.
#[derive(Clone)]
struct Settings {
    matchers: MatcherHandle,
    on_budget: BudgetPolicy,
    max_body_bytes: usize,
    dry_run: bool,
    echo: bool,
    alerts: Option<Arc<Alerts>>,
    request_id_header: HeaderName,
    tenant_header: Option<HeaderName>,
    report: Option<Report>,
    /// Numbers the alerts, so each has its own id.
    alert_count: Arc<AtomicU64>,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("on_budget", &self.on_budget)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("dry_run", &self.dry_run)
            .field("echo_token", &self.echo)
            .field("alerts", &self.alerts.is_some())
            .field("request_id_header", &self.request_id_header)
            .field("tenant_header", &self.tenant_header)
            .finish_non_exhaustive()
    }
}

/// A [`Layer`] that screens request bodies for honeytokens. See the
/// [crate documentation](crate) for what it does with each request.
#[derive(Debug, Clone)]
pub struct ScreenLayer {
    settings: Settings,
}

impl ScreenLayer {
    /// A layer that screens with the matchers in `matchers` and treats a
    /// request that could not be fully screened as `on_budget_exceeded`
    /// says.
    ///
    /// Everything else has a default: bodies up to
    /// [`DEFAULT_MAX_BODY_BYTES`], no dry run, no token in the deny reply, no
    /// alerts, the request reference from `x-request-id`, no tenant header.
    pub fn new(matchers: MatcherHandle, on_budget_exceeded: BudgetPolicy) -> Self {
        Self {
            settings: Settings {
                matchers,
                on_budget: on_budget_exceeded,
                max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                dry_run: false,
                echo: false,
                alerts: None,
                request_id_header: HeaderName::from_static(DEFAULT_REQUEST_ID_HEADER),
                tenant_header: None,
                report: None,
                alert_count: Arc::new(AtomicU64::new(0)),
            },
        }
    }

    /// Sets the largest body that is screened. A larger body is treated as
    /// not fully screened.
    ///
    /// The limit also bounds the memory one request holds while it waits for
    /// its verdict, at about twice the limit. The data held is at most
    /// `bytes`. Each held frame is also charged a fixed overhead (the size of
    /// a `Frame<Bytes>`, about 100 bytes; trailers are charged by their
    /// length as well), and that overhead is allowed to reach `bytes`, or
    /// 64 KiB if `bytes` is less. A body that arrives in so many small frames
    /// that the overhead goes past its allowance is treated as larger than
    /// the limit, even if its data is not. Data frames with no bytes are
    /// dropped and cost nothing.
    ///
    /// Not counted: the one frame that crossed either bound, whose size the
    /// server that produced the body decides, and what the body and the
    /// server hold themselves.
    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.settings.max_body_bytes = bytes;
        self
    }

    /// Turns dry-run mode on or off. In dry-run mode no request is refused
    /// for what was found in it, or for not being fully screened; one that
    /// would have been raises an alert marked as a dry run.
    ///
    /// One refusal remains: a body that fails while it is read is answered
    /// with `400` in any mode, because there is no complete body to pass on.
    pub fn dry_run(mut self, dry_run: bool) -> Self {
        self.settings.dry_run = dry_run;
        self
    }

    /// Sets whether the deny reply names the token found, as well as its id.
    /// Off by default: the reply goes back to whoever sent the request.
    pub fn echo_token(mut self, echo: bool) -> Self {
        self.settings.echo = echo;
        self
    }

    /// Sends an alert through `alerts` for every request that is denied,
    /// would have been denied in dry-run mode, or was not fully screened
    /// (which includes one whose body could not be read).
    pub fn alerts(mut self, alerts: Arc<Alerts>) -> Self {
        self.settings.alerts = Some(alerts);
        self
    }

    /// Sets the request header whose value goes into an alert as the
    /// request's reference. A value that is not printable ASCII, or that
    /// itself holds a token, is left out.
    pub fn request_id_header(mut self, name: HeaderName) -> Self {
        self.settings.request_id_header = name;
        self
    }

    /// Sets the request header that names the request's tenant. See
    /// [Tenants](crate#tenants) for who may be trusted to set it.
    pub fn tenant_header(mut self, name: HeaderName) -> Self {
        self.settings.tenant_header = Some(name);
        self
    }

    /// Calls `report` with one line for each request that was not simply
    /// allowed, and for each alert that could not be queued. The line says
    /// what was found and never holds token text; write it to the host's log.
    pub fn report(mut self, report: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.settings.report = Some(Arc::new(report));
        self
    }
}

impl<S> Layer<S> for ScreenLayer {
    type Service = Screen<S>;

    fn layer(&self, inner: S) -> Screen<S> {
        Screen {
            inner,
            settings: Arc::new(self.settings.clone()),
        }
    }
}

/// The [`Service`] made by [`ScreenLayer`]: screens each request's body, then
/// calls the inner service or answers for it.
#[derive(Debug, Clone)]
pub struct Screen<S> {
    inner: S,
    settings: Arc<Settings>,
}

impl<S> Screen<S> {
    /// The inner service.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// The inner service, to change it.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Gives back the inner service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

/// The future a [`Screen`] returns.
pub type ScreenFuture<ResBody, E> =
    Pin<Box<dyn Future<Output = Result<Response<ResponseBody<ResBody>>, E>> + Send>>;

impl<S, B, ResBody> Service<Request<B>> for Screen<S>
where
    S: Service<Request<ScreenedBody<B>>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send,
    B: Body + Send + 'static,
    ResBody: 'static,
{
    type Response = Response<ResponseBody<ResBody>>;
    type Error = S::Error;
    type Future = ScreenFuture<ResBody, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        // The service that was polled ready is the one that takes the call;
        // the clone left behind is polled ready again before its next use.
        let clone = self.inner.clone();
        let inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(screen(Arc::clone(&self.settings), inner, request))
    }
}

/// What to do with a request once its body has a verdict.
enum Decision {
    /// Call the inner service.
    Forward,
    /// Answer without calling the inner service.
    Refuse(StatusCode, String),
}

/// Why a request in which no token was found was not fully screened.
#[derive(Clone, Copy)]
enum Unscreened {
    /// The matcher's decode budget ran out.
    Budget,
    /// The body is over the size limit, or in too many frames to hold.
    Oversized,
    /// The body has a `Content-Encoding`.
    Encoded,
    /// The body failed while it was read.
    Unreadable,
}

/// How the reading of a body ended.
enum Read<'m> {
    /// A verdict was reached. `ended` says whether the body was read to its
    /// end; `oversized` whether it went over the size limit.
    Done {
        verdict: Verdict<'m>,
        ended: bool,
        oversized: bool,
    },
    /// The body failed.
    Failed,
}

async fn screen<S, B, ResBody>(
    settings: Arc<Settings>,
    mut inner: S,
    request: Request<B>,
) -> Result<Response<ResponseBody<ResBody>>, S::Error>
where
    S: Service<Request<ScreenedBody<B>>, Response = Response<ResBody>>,
    B: Body,
{
    let (parts, body) = request.into_parts();
    let mut body = Box::pin(body);
    let mut held = VecDeque::new();

    // The matchers are let go at the end of this block, before the inner
    // service is called: a long upstream call must not keep a replaced
    // matcher in memory.
    let (decision, ended) = {
        let set = settings.matchers.current();
        // A reference that holds a token would put the token in the alert.
        let reference = parts
            .headers
            .get(&settings.request_id_header)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .filter(|value| matches!(set.all().scan(value.as_bytes()), Verdict::Allow));
        if has_content_coding(&parts.headers) {
            // Nothing is read: if the request goes through, the whole body
            // is passed on as it arrives.
            (settings.unscreened(Unscreened::Encoded, reference), false)
        } else {
            let matcher = set.matcher_for(tenant(&settings, &parts.headers));
            match read(matcher, settings.max_body_bytes, body.as_mut(), &mut held).await {
                Read::Failed => (
                    settings.unscreened(Unscreened::Unreadable, reference),
                    false,
                ),
                Read::Done {
                    verdict,
                    ended,
                    oversized,
                } => (settings.decide(verdict, oversized, reference), ended),
            }
        }
    };

    match decision {
        Decision::Refuse(status, reply) => Ok(refusal(status, reply)),
        Decision::Forward => {
            let rest = (!ended).then_some(body);
            let request = Request::from_parts(parts, ScreenedBody::new(held, rest));
            let response = inner.call(request).await?;
            Ok(response.map(ResponseBody::inner))
        }
    }
}

/// The tenant a request names, if a tenant header is set and the request has
/// it exactly once. With more than one value there is no telling which the
/// trusted front end set, so none is believed.
fn tenant<'h>(settings: &Settings, headers: &'h HeaderMap) -> Option<&'h str> {
    let mut values = headers.get_all(settings.tenant_header.as_ref()?).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

/// Whether the body is in any content coding but `identity`: compressed, in
/// practice. Looks at every `Content-Encoding` value and every coding in a
/// comma-separated list.
fn has_content_coding(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONTENT_ENCODING)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(<[u8]>::trim_ascii)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
}

/// Reads `body`, scanning each frame and keeping it in `held`, until the body
/// ends, a token is found, more than `max_bytes` of data have arrived, or
/// the frames held cost more than their allowance.
async fn read<'m, B: Body>(
    matcher: &'m Matcher,
    max_bytes: usize,
    mut body: Pin<&mut B>,
    held: &mut VecDeque<Frame<Bytes>>,
) -> Read<'m> {
    let mut scanner = matcher.stream();
    let mut total = 0usize;
    // What the held frames cost beyond their data, and how much of that is
    // allowed.
    let mut overhead = 0usize;
    let overhead_allowed = max_bytes.max(MIN_OVERHEAD_ALLOWANCE);
    // A trailer that could not be fully screened, if no token is found.
    let mut unscreened = Verdict::Allow;
    let mut since_yield = 0usize;
    loop {
        // Every frame counts toward the yield, so a body that is always
        // ready with empty or tiny frames cannot keep the executor.
        if since_yield >= SCAN_PIECE {
            since_yield = 0;
            yield_now().await;
        }
        since_yield += FRAME_YIELD_COST;
        let frame = match poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
            None => {
                return Read::Done {
                    verdict: worse(scanner.finish(), unscreened),
                    ended: true,
                    oversized: false,
                };
            }
            Some(Ok(frame)) => body::into_bytes_frame(frame),
            Some(Err(_)) => return Read::Failed,
        };
        let data = frame.data_ref().cloned();
        // An empty data frame carries nothing: it is not held, so that any
        // number of them holds no memory.
        if data.as_ref().is_some_and(Bytes::is_empty) {
            continue;
        }
        let trailers = frame.trailers_ref();
        let cost = FRAME_OVERHEAD.saturating_add(trailers.map_or(0, trailers_cost));
        overhead = overhead.saturating_add(cost);
        let mut oversized = overhead > overhead_allowed;
        let in_trailers = trailers.map(|trailers| scan_trailers(matcher, trailers));
        // Held even when it is over a bound: it is passed on if the request
        // is let through.
        held.push_back(frame);

        if let Some(verdict) = in_trailers {
            if verdict.is_deny() {
                return Read::Done {
                    verdict,
                    ended: false,
                    oversized,
                };
            }
            unscreened = worse(unscreened, verdict);
        }
        if let Some(data) = data {
            // The part of this frame that is within the limit is still scanned.
            let room = max_bytes.saturating_sub(total);
            total = total.saturating_add(data.len());
            oversized |= data.len() > room;
            for piece in data[..data.len().min(room)].chunks(SCAN_PIECE) {
                if since_yield >= SCAN_PIECE {
                    since_yield = 0;
                    yield_now().await;
                }
                since_yield += piece.len();
                if scanner.push(piece).is_deny() {
                    break;
                }
            }
        }
        if oversized || scanner.verdict().is_deny() {
            return Read::Done {
                verdict: worse(scanner.finish(), unscreened),
                ended: false,
                oversized,
            };
        }
    }
}

/// Scans each trailer's name and each value, one at a time. Returns the
/// first hit, or else whether any of them ran out of decode budget.
fn scan_trailers<'m>(matcher: &'m Matcher, trailers: &HeaderMap) -> Verdict<'m> {
    let names = trailers.keys().map(|name| name.as_str().as_bytes());
    let values = trailers.values().map(HeaderValue::as_bytes);
    let mut worst = Verdict::Allow;
    for text in names.chain(values) {
        worst = worse(worst, matcher.scan(text));
        if worst.is_deny() {
            break;
        }
    }
    worst
}

/// About what a trailers frame holds beyond the frame itself.
fn trailers_cost(trailers: &HeaderMap) -> usize {
    trailers
        .iter()
        .map(|(name, value)| TRAILER_OVERHEAD + name.as_str().len() + value.len())
        .fold(0, usize::saturating_add)
}

/// The verdict that matters more: a token, then anything that is not an
/// allow (not fully screened), then an allow. `first` wins a tie.
fn worse<'m>(first: Verdict<'m>, second: Verdict<'m>) -> Verdict<'m> {
    let rank = |verdict: &Verdict<'_>| match verdict {
        Verdict::Deny(_) => 2,
        Verdict::Allow => 0,
        _ => 1,
    };
    if rank(&second) > rank(&first) {
        second
    } else {
        first
    }
}

/// Lets the executor run other tasks once, then carries on. Needs no runtime.
fn yield_now() -> impl Future<Output = ()> {
    let mut yielded = false;
    poll_fn(move |cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
}

impl Settings {
    /// Turns a verdict into what to do, and raises the alert and the log line
    /// that go with it.
    fn decide(&self, verdict: Verdict<'_>, oversized: bool, reference: Option<&str>) -> Decision {
        let (finding, status, reply, what) = match verdict {
            Verdict::Deny(hit) => {
                let what = match hit.pass() {
                    Pass::Exact => format!("token {}", hit.token_id()),
                    pass => format!("token {} pass={}", hit.token_id(), pass.name()),
                };
                // The token is echoed as it was planted, whatever encoding it
                // was found in. A hashed manifest holds no token text, so
                // there is then nothing to echo.
                let reason = match hit.token().filter(|_| self.echo) {
                    Some(token) => format!("{DENY_REASON}: {}", token.as_str()),
                    None => format!("{DENY_REASON}."),
                };
                let finding = Finding::Token {
                    token_id: hit.token_id(),
                    tenant: hit.tenant(),
                    pass: hit.pass(),
                };
                let reply = reply_json(&reason, hit.token_id());
                (finding, StatusCode::FORBIDDEN, reply, what)
            }
            Verdict::Allow if !oversized => return Decision::Forward,
            // Over the size limit, out of decode budget, or a verdict this
            // build does not know: either way not fully screened.
            _ if oversized => return self.unscreened(Unscreened::Oversized, reference),
            _ => return self.unscreened(Unscreened::Budget, reference),
        };
        self.enforce(finding, status, reply, &what, reference)
    }

    /// What to do with a request that was not fully screened and in which no
    /// token was found, with the alert and the log line that go with it.
    fn unscreened(&self, cause: Unscreened, reference: Option<&str>) -> Decision {
        // None of these lines repeats anything the request said.
        let (status, reply, what) = match cause {
            Unscreened::Budget => (
                StatusCode::FORBIDDEN,
                reply_json(UNSCREENED_REASON, "budget-exceeded"),
                "decode budget exceeded, not fully screened".to_owned(),
            ),
            Unscreened::Oversized => (
                StatusCode::PAYLOAD_TOO_LARGE,
                reply_json(TOO_LARGE_REASON, "body-too-large"),
                format!(
                    "body over {} bytes or in too many frames, not fully screened",
                    self.max_body_bytes
                ),
            ),
            Unscreened::Encoded => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                reply_json(ENCODED_REASON, "body-encoded"),
                "body has a content-encoding, not screened".to_owned(),
            ),
            // Refused whatever the policy and the mode: there is no complete
            // body to pass on.
            Unscreened::Unreadable => {
                self.alert(Finding::NotFullyScreened, Outcome::Denied, reference);
                self.log("refused: the request body could not be read");
                let reply = reply_json(UNREADABLE_REASON, "body-unreadable");
                return Decision::Refuse(StatusCode::BAD_REQUEST, reply);
            }
        };
        if self.on_budget == BudgetPolicy::Allow {
            self.alert(Finding::NotFullyScreened, Outcome::Allowed, reference);
            self.log(&format!("allowed: {what}"));
            return Decision::Forward;
        }
        self.enforce(Finding::NotFullyScreened, status, reply, &what, reference)
    }

    /// Refuses the request, or in dry-run mode lets it through, and raises
    /// the alert and the log line for whichever it was.
    fn enforce(
        &self,
        finding: Finding<'_>,
        status: StatusCode,
        reply: String,
        what: &str,
        reference: Option<&str>,
    ) -> Decision {
        if self.dry_run {
            self.alert(finding, Outcome::DryRun, reference);
            self.log(&format!("dry-run, would have refused: {what}"));
            Decision::Forward
        } else {
            self.alert(finding, Outcome::Denied, reference);
            self.log(&format!("refused: {what}"));
            Decision::Refuse(status, reply)
        }
    }

    /// Queues an alert, if alerts are on. Never waits: an alert that cannot
    /// be queued is dropped, and the log says so.
    fn alert(&self, finding: Finding<'_>, outcome: Outcome, reference: Option<&str>) {
        let Some(alerts) = &self.alerts else {
            return;
        };
        let time_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let count = self.alert_count.fetch_add(1, Ordering::Relaxed) + 1;
        let alert = Alert {
            time_ms,
            uid: &format!("{ENFORCEMENT_POINT}-{time_ms}-{count}"),
            enforcement_point: ENFORCEMENT_POINT,
            request_reference: reference,
            finding,
            outcome,
        };
        if !alerts.send(alert.to_ocsf()) {
            self.log("alert dropped: the alert queue is full or the alert writer has stopped");
        }
    }

    fn log(&self, line: &str) {
        if let Some(report) = &self.report {
            report(line);
        }
    }
}

/// The JSON body of a refusal, in the shape of the hook server's deny reply.
fn reply_json(reason: &str, reference_id: &str) -> String {
    json!({
        "action": "deny",
        "deny_reason": reason,
        "reference_id": reference_id,
    })
    .to_string()
}

fn refusal<B>(status: StatusCode, reply: String) -> Response<ResponseBody<B>> {
    let length = reply.len();
    let mut response = Response::new(ResponseBody::refused(Bytes::from(reply)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    response
}
