// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The extension module behind the `honeyhook` Python package.
//!
//! Everything here is a wrapper: parsing, matching, streaming and alert
//! building are done by `honeyhook-core`, so the Python and Rust releases give
//! the same answers. What this crate adds is the conversion between Python
//! objects and the core's types, and the release of the interpreter lock (the
//! GIL) around every scan.
//!
//! Token text never reaches a `repr`, an exception message or an alert. The
//! one way to read it from Python is the explicit `Verdict.reveal_token()`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use honeyhook_core::alert::{
    Alert, AlertContext, AlertLabels, Finding, OCSF_VERSION, Outcome as AlertOutcome,
    context_value_fits, screen_context_value,
};
use honeyhook_core::{Limits, Pass, Passes, StreamScanner, Token};
use pyo3::buffer::PyBuffer;
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyOSError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};

create_exception!(
    honeyhook,
    HoneyhookError,
    PyException,
    "Base class of every error honeyhook raises itself."
);
create_exception!(
    honeyhook,
    ManifestError,
    HoneyhookError,
    "A manifest or token list did not load. The message never holds token text."
);
create_exception!(
    honeyhook,
    MatcherError,
    HoneyhookError,
    "A matcher could not be compiled, or a finished stream was pushed to."
);

/// The bytes of a Python argument.
///
/// `bytes` cannot change, so it is read in place. Anything else that exports
/// a buffer (`bytearray`, `memoryview`, `mmap`, ...) is copied first: the scan
/// runs without the GIL, and another thread could change such an object in
/// the meantime.
enum Body<'a> {
    Borrowed(&'a [u8]),
    Copied(Vec<u8>),
}

impl<'a> Body<'a> {
    fn extract(data: &'a Bound<'_, PyAny>) -> PyResult<Self> {
        if let Ok(bytes) = data.cast::<PyBytes>() {
            return Ok(Self::Borrowed(bytes.as_bytes()));
        }
        let wrong_type = || {
            let name = data
                .get_type()
                .name()
                .map(|name| name.to_string())
                .unwrap_or_else(|_| "object".to_string());
            PyTypeError::new_err(format!(
                "expected bytes, bytearray or memoryview of bytes, not {name}"
            ))
        };
        if data.is_instance_of::<PyString>() {
            return Err(wrong_type());
        }
        let buffer = PyBuffer::<u8>::get(data).map_err(|error| {
            // An object that cannot give a buffer at all is the wrong type;
            // one that can but failed (a released memoryview, say) keeps
            // its own error.
            if error.is_instance_of::<PyTypeError>(data.py())
                || error.is_instance_of::<pyo3::exceptions::PyBufferError>(data.py())
            {
                wrong_type()
            } else {
                error
            }
        })?;
        Ok(Self::Copied(buffer.to_vec(data.py())?))
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Copied(bytes) => bytes,
        }
    }
}

/// An owned copy of what a scan found, so a verdict can outlive the call.
#[derive(Clone)]
enum Outcome {
    Allow,
    Deny(Found),
    BudgetExceeded,
}

#[derive(Clone)]
struct Found {
    token_id: String,
    tenant: String,
    pass: Pass,
    offset: Option<usize>,
    /// Absent when the registry came from a hashed manifest, which holds no
    /// token text.
    token: Option<Token>,
}

impl Outcome {
    fn from_core(verdict: honeyhook_core::Verdict<'_>) -> Self {
        match verdict {
            honeyhook_core::Verdict::Allow => Self::Allow,
            honeyhook_core::Verdict::Deny(hit) => Self::Deny(Found {
                token_id: hit.token_id().to_string(),
                tenant: hit.tenant().to_string(),
                pass: hit.pass(),
                offset: hit.offset(),
                token: hit.token().cloned(),
            }),
            // An exceeded budget, or an outcome this build does not know:
            // either way the body was not fully screened. The core's alert
            // code reads an unknown outcome the same way.
            _ => Self::BudgetExceeded,
        }
    }
}

/// The result of scanning one body.
///
/// Exactly one of `denied`, `allowed` and `budget_exceeded` is true.
#[pyclass(frozen, module = "honeyhook")]
struct Verdict {
    outcome: Outcome,
}

impl Verdict {
    fn found(&self) -> Option<&Found> {
        match &self.outcome {
            Outcome::Deny(found) => Some(found),
            _ => None,
        }
    }
}

#[pymethods]
impl Verdict {
    /// Whether a token was found.
    #[getter]
    fn denied(&self) -> bool {
        matches!(self.outcome, Outcome::Deny(_))
    }

    /// Whether the body was fully screened and no token was found.
    #[getter]
    fn allowed(&self) -> bool {
        matches!(self.outcome, Outcome::Allow)
    }

    /// Whether the decoding passes hit a limit before they finished, so the
    /// body was not fully screened. The host decides whether to fail open or
    /// closed.
    #[getter]
    fn budget_exceeded(&self) -> bool {
        matches!(self.outcome, Outcome::BudgetExceeded)
    }

    /// Id of the token found, or None. Safe to log.
    #[getter]
    fn token_id(&self) -> Option<&str> {
        self.found().map(|found| found.token_id.as_str())
    }

    /// Tenant the token belongs to, or None.
    #[getter]
    fn tenant(&self) -> Option<&str> {
        self.found().map(|found| found.tenant.as_str())
    }

    /// Name of the pass that found the token (`exact`, `json`, `percent`,
    /// `base64` or `hex`), or None.
    #[getter]
    fn matched_pass(&self) -> Option<&'static str> {
        self.found().map(|found| found.pass.name())
    }

    /// Byte offset where the token starts. Known only for the exact pass.
    #[getter]
    fn offset(&self) -> Option<usize> {
        self.found().and_then(|found| found.offset)
    }

    /// The text of the token found, or None.
    ///
    /// For a deny reason that echoes the token, so that a blocked subagent's
    /// error also blocks its parent. Keep it out of logs and alerts.
    fn reveal_token(&self) -> Option<&str> {
        self.found()
            .and_then(|found| found.token.as_ref())
            .map(Token::as_str)
    }

    fn __repr__(&self) -> String {
        match &self.outcome {
            Outcome::Allow => "Verdict(allowed)".to_string(),
            Outcome::BudgetExceeded => "Verdict(budget_exceeded)".to_string(),
            Outcome::Deny(found) => {
                let offset = match found.offset {
                    Some(offset) => offset.to_string(),
                    None => "None".to_string(),
                };
                format!(
                    "Verdict(denied, token_id={:?}, tenant={:?}, matched_pass={:?}, offset={offset})",
                    found.token_id,
                    found.tenant,
                    found.pass.name(),
                )
            }
        }
    }
}

/// The tokens an enforcement point checks against, grouped by tenant.
///
/// Made by `Registry.load`, `Registry.from_manifest` or
/// `Registry.from_token_list`.
#[pyclass(frozen, module = "honeyhook")]
struct Registry {
    inner: honeyhook_core::Registry,
}

fn manifest_error(error: honeyhook_core::ManifestError) -> PyErr {
    ManifestError::new_err(error.to_string())
}

/// Reads a file. With an errno, Python picks the right OSError subclass
/// (FileNotFoundError and so on) and shows the file name.
fn read_file(path: &std::path::Path) -> PyResult<Vec<u8>> {
    std::fs::read(path).map_err(|error| match error.raw_os_error() {
        Some(errno) => {
            let text = error.to_string();
            let reason = text.split(" (os error").next().unwrap_or(&text).to_string();
            let name = path.to_string_lossy().into_owned();
            PyOSError::new_err((errno, reason, name))
        }
        None => error.into(),
    })
}

/// Checks a manifest's signature, then loads it.
fn signed(manifest: &[u8], signature: &[u8], key: &str) -> PyResult<honeyhook_core::Registry> {
    // The error never shows the key text.
    let key = honeyhook_core::signature::PublicKey::parse(key)
        .map_err(|error| ManifestError::new_err(format!("public key: {error}")))?;
    honeyhook_core::Registry::from_signed_manifest(manifest, signature, &key)
        .map_err(manifest_error)
}

#[pymethods]
impl Registry {
    /// Reads a version 1 JSON manifest from a file.
    ///
    /// With `public_key` (the text of a `hhpk_...` key), the manifest must be
    /// signed: the signature is read from `<path>.sig` and checked before the
    /// manifest is parsed.
    #[staticmethod]
    #[pyo3(signature = (path, *, public_key=None))]
    fn load(path: PathBuf, public_key: Option<&str>) -> PyResult<Self> {
        let bytes = read_file(&path)?;
        let inner = match public_key {
            Some(key) => {
                let mut signature_path = path.into_os_string();
                signature_path.push(".sig");
                let signature = read_file(&PathBuf::from(signature_path))?;
                signed(&bytes, &signature, key)?
            }
            None => honeyhook_core::Registry::from_manifest(&bytes).map_err(manifest_error)?,
        };
        Ok(Self { inner })
    }

    /// Builds a registry from the bytes of a version 1 JSON manifest.
    #[staticmethod]
    fn from_manifest(data: &Bound<'_, PyAny>) -> PyResult<Self> {
        let body = Body::extract(data)?;
        let inner =
            honeyhook_core::Registry::from_manifest(body.as_slice()).map_err(manifest_error)?;
        Ok(Self { inner })
    }

    /// Builds a registry from a manifest that must carry a good signature.
    /// `signature` is the contents of the manifest's `.sig` file and
    /// `public_key` the text of the `hhpk_...` key it must be signed with.
    #[staticmethod]
    fn from_signed_manifest(
        data: &Bound<'_, PyAny>,
        signature: &Bound<'_, PyAny>,
        public_key: &str,
    ) -> PyResult<Self> {
        let (body, signature) = (Body::extract(data)?, Body::extract(signature)?);
        let inner = signed(body.as_slice(), signature.as_slice(), public_key)?;
        Ok(Self { inner })
    }

    /// Builds a registry from a plain token list: one token per line, blank
    /// lines and lines starting with `#` ignored. Ids are `canary-1`,
    /// `canary-2` and so on.
    #[staticmethod]
    fn from_token_list(text: &str) -> PyResult<Self> {
        let inner = honeyhook_core::Registry::from_token_list(text).map_err(manifest_error)?;
        Ok(Self { inner })
    }

    /// The tenants that have tokens, sorted.
    #[getter]
    fn tenants(&self) -> Vec<String> {
        let mut tenants: Vec<String> = self.inner.tenants().iter().map(|t| t.to_string()).collect();
        tenants.sort();
        tenants.dedup();
        tenants
    }

    /// The ids of the tokens, in manifest order.
    #[getter]
    fn token_ids(&self) -> Vec<String> {
        let entries = self.inner.entries().iter();
        entries.map(|entry| entry.id().to_string()).collect()
    }

    /// Things worth telling the operator about a registry that still loaded,
    /// as text. They name tokens by id.
    #[getter]
    fn warnings(&self) -> Vec<String> {
        self.inner
            .warnings()
            .iter()
            .map(|w| w.to_string())
            .collect()
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn __repr__(&self) -> String {
        format!(
            "Registry(tokens={}, tenants={:?})",
            self.inner.len(),
            self.tenants()
        )
    }
}

/// The pass names, in the order `Matcher.passes` lists them.
const DECODING_PASSES: [(&str, Passes); 4] = [
    ("json", Passes::JSON),
    ("percent", Passes::PERCENT),
    ("base64", Passes::BASE64),
    ("hex", Passes::HEX),
];

fn pass_by_name(name: &str) -> PyResult<Passes> {
    match name {
        "exact" => Ok(Passes::EXACT),
        "all" => Ok(Passes::ALL),
        _ => DECODING_PASSES
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, pass)| *pass)
            .ok_or_else(|| {
                PyValueError::new_err(format!(
                    "unknown pass {name:?}: expected exact, json, percent, base64, hex or all"
                ))
            }),
    }
}

fn parse_passes(passes: Option<&Bound<'_, PyAny>>) -> PyResult<Passes> {
    let Some(passes) = passes else {
        return Ok(Passes::EXACT);
    };
    if let Ok(name) = passes.cast::<PyString>() {
        return pass_by_name(name.to_str()?);
    }
    let mut set = Passes::EXACT;
    for name in passes.try_iter()? {
        let name = name?;
        let name = name
            .cast::<PyString>()
            .map_err(|_| PyTypeError::new_err("pass names must be strings"))?;
        set |= pass_by_name(name.to_str()?)?;
    }
    Ok(set)
}

fn not_negative(name: &str, value: i64) -> PyResult<u64> {
    u64::try_from(value).map_err(|_| PyValueError::new_err(format!("{name} must not be negative")))
}

/// A compiled search over a fixed set of tokens.
///
/// It can be shared by any number of threads. A matcher owns a snapshot of
/// the registry: to pick up changed tokens, build a new one and swap it in.
#[pyclass(frozen, module = "honeyhook")]
struct Matcher {
    inner: Arc<honeyhook_core::Matcher>,
}

#[pymethods]
impl Matcher {
    #[new]
    #[pyo3(signature = (registry, passes=None, *, tenant=None, max_depth=None, max_decoded_bytes=None, max_time_ms=None))]
    fn new(
        py: Python<'_>,
        registry: &Registry,
        passes: Option<&Bound<'_, PyAny>>,
        tenant: Option<&str>,
        max_depth: Option<i64>,
        max_decoded_bytes: Option<i64>,
        max_time_ms: Option<i64>,
    ) -> PyResult<Self> {
        let passes = parse_passes(passes)?;
        let mut limits = Limits::default();
        if let Some(depth) = max_depth {
            // The core treats anything above 8 as 8.
            // The core honours at most 8 layers; show the caller what is in force.
            limits.max_depth = u8::try_from(not_negative("max_depth", depth)?)
                .unwrap_or(u8::MAX)
                .min(8);
        }
        if let Some(bytes) = max_decoded_bytes {
            limits.max_decoded_bytes =
                usize::try_from(not_negative("max_decoded_bytes", bytes)?).unwrap_or(usize::MAX);
        }
        if let Some(ms) = max_time_ms {
            limits.max_time = Some(Duration::from_millis(not_negative("max_time_ms", ms)?));
        }
        let registry = &registry.inner;
        // Compiling a large token set takes a while, so do it without the GIL.
        let compiled = py.detach(|| match tenant {
            Some(tenant) => honeyhook_core::Matcher::for_tenant(registry, tenant),
            None => honeyhook_core::Matcher::for_registry(registry),
        });
        let inner = compiled.map_err(|error| MatcherError::new_err(error.to_string()))?;
        Ok(Self {
            inner: Arc::new(inner.with_passes(passes).with_limits(limits)),
        })
    }

    /// Scans a body and returns the verdict for the first token found.
    ///
    /// The GIL is released for the scan, so other threads keep running.
    /// `bytes` is scanned in place; `bytearray`, `memoryview` and other
    /// buffers are copied first.
    fn scan(&self, py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<Verdict> {
        let body = Body::extract(data)?;
        let matcher = &*self.inner;
        let outcome = py.detach(|| Outcome::from_core(matcher.scan(body.as_slice())));
        Ok(Verdict { outcome })
    }

    /// Starts a scan of a body that will arrive in pieces.
    ///
    /// `window` is how many bytes are carried over from one chunk to the
    /// next. The default covers an encoded token of two nested layers that
    /// straddles a chunk boundary.
    #[pyo3(signature = (*, window=None))]
    fn stream(&self, window: Option<i64>) -> PyResult<Stream> {
        let window = match window {
            Some(window) => {
                Some(usize::try_from(not_negative("window", window)?).unwrap_or(usize::MAX))
            }
            None => None,
        };
        let scanner = OwnedScanner::new(Arc::clone(&self.inner), |matcher| {
            let scanner = matcher.stream();
            match window {
                Some(window) => scanner.with_window(window),
                None => scanner,
            }
        });
        Ok(Stream {
            window: scanner.borrow_dependent().window(),
            state: Mutex::new(StreamState {
                scanner: Some(scanner),
                bytes_seen: 0,
                outcome: Outcome::Allow,
            }),
        })
    }

    /// The passes this matcher runs, by name. `exact` always runs.
    #[getter]
    fn passes(&self) -> Vec<&'static str> {
        let enabled = self.inner.passes();
        let decoding = DECODING_PASSES.iter();
        std::iter::once("exact")
            .chain(
                decoding
                    .filter(|(_, pass)| enabled.contains(*pass))
                    .map(|(name, _)| *name),
            )
            .collect()
    }

    /// How many tokens this matcher searches for.
    #[getter]
    fn token_count(&self) -> usize {
        self.inner.token_count()
    }

    /// How many layers of base64 or hex are decoded.
    #[getter]
    fn max_depth(&self) -> u8 {
        self.inner.limits().max_depth
    }

    /// The most bytes one scan may produce by decoding.
    #[getter]
    fn max_decoded_bytes(&self) -> usize {
        self.inner.limits().max_decoded_bytes
    }

    /// The most time one scan may spend, in milliseconds, or None for no limit.
    #[getter]
    fn max_time_ms(&self) -> Option<u128> {
        self.inner.limits().max_time.map(|time| time.as_millis())
    }

    fn __repr__(&self) -> String {
        format!(
            "Matcher(tokens={}, passes={:?})",
            self.inner.token_count(),
            self.passes()
        )
    }
}

/// The core's stream scanner with the lifetime the cell below expects.
type Scanner<'m> = StreamScanner<'m>;

self_cell::self_cell!(
    /// A stream scanner together with the matcher it borrows from.
    ///
    /// The core's `StreamScanner<'m>` holds a `&'m Matcher`, and a Python
    /// object cannot hold a borrow, so the two are kept in one value.
    struct OwnedScanner {
        owner: Arc<honeyhook_core::Matcher>,

        #[covariant]
        dependent: Scanner,
    }
);

struct StreamState {
    /// None once the stream is finished.
    scanner: Option<OwnedScanner>,
    bytes_seen: usize,
    outcome: Outcome,
}

/// A scan in progress over a body that arrives in pieces.
///
/// Made by `Matcher.stream()`. Use one per body and push the pieces in order.
#[pyclass(frozen, module = "honeyhook")]
struct Stream {
    window: usize,
    state: Mutex<StreamState>,
}

/// Locks the state. Call it only with the GIL released: a thread that waited
/// for the lock while holding the GIL would stop every other Python thread
/// for the length of a scan.
fn lock(state: &Mutex<StreamState>) -> MutexGuard<'_, StreamState> {
    // A poisoned lock only means a scan panicked; the state is still plain data.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[pymethods]
impl Stream {
    /// Scans the next piece and returns the verdict for everything pushed so
    /// far. Once a token has been found the verdict stays denied.
    ///
    /// The GIL is released for the scan.
    fn push(&self, py: Python<'_>, chunk: &Bound<'_, PyAny>) -> PyResult<Verdict> {
        let body = Body::extract(chunk)?;
        let state = &self.state;
        let outcome = py.detach(|| {
            let mut state = lock(state);
            let scanner = state.scanner.as_mut()?;
            let (outcome, bytes_seen) = scanner.with_dependent_mut(|_, scanner| {
                let outcome = Outcome::from_core(scanner.push(body.as_slice()));
                (outcome, scanner.bytes_seen())
            });
            state.bytes_seen = bytes_seen;
            state.outcome = outcome.clone();
            Some(outcome)
        });
        match outcome {
            Some(outcome) => Ok(Verdict { outcome }),
            None => Err(MatcherError::new_err(
                "the stream is finished: start a new one with Matcher.stream()",
            )),
        }
    }

    /// Ends the scan and returns the verdict for the whole body. Calling it
    /// again returns the same verdict; pushing after it raises MatcherError.
    fn finish(&self, py: Python<'_>) -> Verdict {
        let state = &self.state;
        let outcome = py.detach(|| {
            let mut state = lock(state);
            state.scanner = None;
            state.outcome.clone()
        });
        Verdict { outcome }
    }

    /// The verdict for everything pushed so far.
    #[getter]
    fn verdict(&self, py: Python<'_>) -> Verdict {
        let state = &self.state;
        let outcome = py.detach(|| lock(state).outcome.clone());
        Verdict { outcome }
    }

    /// How many bytes are carried over from one chunk to the next.
    #[getter]
    fn window(&self) -> usize {
        self.window
    }

    /// How many bytes have been pushed.
    #[getter]
    fn bytes_seen(&self, py: Python<'_>) -> usize {
        let state = &self.state;
        py.detach(|| lock(state).bytes_seen)
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        format!(
            "Stream(window={}, bytes_seen={})",
            self.window,
            self.bytes_seen(py)
        )
    }
}

/// Builds the alert for a verdict: one line of JSON, an OCSF Detection
/// Finding, the same event the Rust enforcement points emit.
///
/// Returns None for an allowed verdict, which needs no alert. The event names
/// the token by id and never holds its text.
///
/// `outcome` says what the host did with the request: `denied`, `allowed`
/// (it went ahead although something was found, because the host fails open)
/// or `dry_run`. `uid` must be unique at this enforcement point. `time_ms` is
/// milliseconds since the Unix epoch and defaults to now.
///
/// The rest says who and what made the request, and is optional: `actor_id`
/// (the account), `source_application` (the product the request came
/// through), `session_id`, `model`, `agent_id`, `run_id`, `task_id`, and
/// `labels`, a mapping of string keys to string values. Each is written
/// under `unmapped`. A value that is empty, longer than 256 bytes or holds a
/// control character is left out, never cut short; so is a label with a key
/// that is not 1 to 64 characters of `a-z`, `0-9`, `_`, `.` and `-`, and
/// every label past the first 16 in order of key.
///
/// The verdict does not carry its matcher, so by default these values are
/// not screened for tokens. Pass `matcher`, the one the verdict came from,
/// and each value and each label is scanned with it and left out unless
/// nothing is found. Do so whenever a value came from the request.
#[pyfunction]
#[pyo3(signature = (verdict, *, uid, enforcement_point, outcome, request_reference=None, time_ms=None, actor_id=None, source_application=None, session_id=None, model=None, agent_id=None, run_id=None, task_id=None, labels=None, matcher=None))]
#[allow(clippy::too_many_arguments)]
fn ocsf_alert(
    verdict: &Verdict,
    uid: &str,
    enforcement_point: &str,
    outcome: &str,
    request_reference: Option<&str>,
    time_ms: Option<i64>,
    actor_id: Option<&str>,
    source_application: Option<&str>,
    session_id: Option<&str>,
    model: Option<&str>,
    agent_id: Option<&str>,
    run_id: Option<&str>,
    task_id: Option<&str>,
    labels: Option<&Bound<'_, PyAny>>,
    matcher: Option<&Matcher>,
) -> PyResult<Option<String>> {
    let matcher = matcher.map(|matcher| &*matcher.inner);
    // The one check the Rust enforcement points use, when there is a
    // matcher; without one, the rules of form alone.
    let safe = |value: &&str| match matcher {
        Some(matcher) => screen_context_value(matcher, value).is_some(),
        None => context_value_fits(value),
    };
    let mut kept = AlertLabels::new();
    if let Some(labels) = labels {
        for item in labels.call_method0("items")?.try_iter()? {
            let (key, value): (String, String) = item?
                .extract()
                .map_err(|_| PyTypeError::new_err("labels must map str keys to str values"))?;
            match matcher {
                Some(matcher) => kept.offer(matcher, &key, &value),
                None => kept.offer_unscreened(&key, &value),
            }
        }
    }
    let context = AlertContext::new()
        .actor_id(actor_id.filter(safe))
        .source_application(source_application.filter(safe))
        .session_id(session_id.filter(safe))
        .model(model.filter(safe))
        .agent_id(agent_id.filter(safe))
        .run_id(run_id.filter(safe))
        .task_id(task_id.filter(safe))
        .labels(&kept);
    let outcome = match outcome {
        "denied" => AlertOutcome::Denied,
        "allowed" => AlertOutcome::Allowed,
        "dry_run" => AlertOutcome::DryRun,
        _ => {
            return Err(PyValueError::new_err(format!(
                "unknown outcome {outcome:?}: expected denied, allowed or dry_run"
            )));
        }
    };
    let time_ms = match time_ms {
        Some(time_ms) => not_negative("time_ms", time_ms)?,
        None => {
            let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
            let ms = since_epoch.map(|elapsed| elapsed.as_millis()).unwrap_or(0);
            u64::try_from(ms).unwrap_or(u64::MAX)
        }
    };
    let finding = match &verdict.outcome {
        Outcome::Allow => return Ok(None),
        Outcome::Deny(found) => Finding::Token {
            token_id: &found.token_id,
            tenant: &found.tenant,
            pass: found.pass,
        },
        Outcome::BudgetExceeded => Finding::NotFullyScreened,
    };
    let alert = Alert {
        time_ms,
        uid,
        enforcement_point,
        request_reference,
        finding,
        outcome,
    };
    Ok(Some(alert.to_ocsf_with_context(None, &context)))
}

/// The compiled part of the `honeyhook` package. Import `honeyhook` instead.
#[pymodule]
fn _honeyhook(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    module.add_class::<Registry>()?;
    module.add_class::<Matcher>()?;
    module.add_class::<Verdict>()?;
    module.add_class::<Stream>()?;
    module.add_function(wrap_pyfunction!(ocsf_alert, module)?)?;
    module.add("HoneyhookError", py.get_type::<HoneyhookError>())?;
    module.add("ManifestError", py.get_type::<ManifestError>())?;
    module.add("MatcherError", py.get_type::<MatcherError>())?;
    module.add("OCSF_VERSION", OCSF_VERSION)?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
