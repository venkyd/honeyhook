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
//! Token text never reaches a `repr` or an exception message, and the one
//! way to read it from Python is the explicit `Verdict.reveal_token()`. An
//! alert holds what the caller passes to `ocsf_alert`: the request reference
//! and the caller context are screened with the verdict's own matcher first,
//! unless the caller opts out.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use honeyhook_core::alert::{
    Alert, AlertContext, AlertLabels, Finding, OCSF_VERSION, Outcome as AlertOutcome,
};
use honeyhook_core::{Limits, Pass, Passes, StreamScanner, Token};
use pyo3::buffer::PyBuffer;
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyOSError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyMapping, PyString};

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

/// The name of an object's type, for a `TypeError`. A message built from
/// this says what kind of thing was given and nothing of what it held.
fn type_name(object: &Bound<'_, PyAny>) -> String {
    let name = object.get_type().name();
    name.map_or_else(|_| "object".to_string(), |name| name.to_string())
}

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
            let name = type_name(data);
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
    /// The matcher the verdict came from. `ocsf_alert` screens the caller
    /// context with it, so that the caller cannot pass the wrong one or none.
    /// Every verdict has one: Python cannot construct a `Verdict`, and
    /// `Matcher.scan` and the three places a `Stream` returns one all set it.
    /// It is shared with the `Matcher` object, not copied, and no Python
    /// attribute shows it.
    matcher: Arc<honeyhook_core::Matcher>,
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
        Ok(Verdict {
            outcome,
            matcher: Arc::clone(&self.inner),
        })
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
            matcher: Arc::clone(&self.inner),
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
    /// The matcher the stream scans with, for the verdicts it returns. The
    /// scanner in `state` holds one too, but is dropped by `finish`.
    matcher: Arc<honeyhook_core::Matcher>,
    state: Mutex<StreamState>,
}

/// Locks the state. Call it only with the GIL released: a thread that waited
/// for the lock while holding the GIL would stop every other Python thread
/// for the length of a scan.
fn lock(state: &Mutex<StreamState>) -> MutexGuard<'_, StreamState> {
    // A poisoned lock only means a scan panicked; the state is still plain data.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Stream {
    /// A verdict that remembers this stream's matcher.
    fn verdict_for(&self, outcome: Outcome) -> Verdict {
        Verdict {
            outcome,
            matcher: Arc::clone(&self.matcher),
        }
    }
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
            Some(outcome) => Ok(self.verdict_for(outcome)),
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
        self.verdict_for(outcome)
    }

    /// The verdict for everything pushed so far.
    #[getter]
    fn verdict(&self, py: Python<'_>) -> Verdict {
        let state = &self.state;
        let outcome = py.detach(|| lock(state).outcome.clone());
        self.verdict_for(outcome)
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

/// How many entries of `labels` are looked at, in iteration order. The rest
/// are ignored, so the work on a huge mapping is bounded. It is the core's
/// bound, the one the hook server keeps to for a request's metadata.
const LABELS_LOOKED_AT: usize = honeyhook_core::alert::MAX_LABELS_OFFERED;

/// The text of a caller-context argument, or None if it is a `str` that is
/// not valid UTF-8 (one with a lone surrogate, which `json.loads` can make).
/// Such a value does not fit in an alert and is left out like any other that
/// does not: raising would let a request suppress its own alert, and the
/// `UnicodeEncodeError` would carry the whole value.
///
/// Anything but a `str` is a `TypeError` that names the type only.
fn context_text<'a>(value: &'a Bound<'_, PyAny>, what: &str) -> PyResult<Option<&'a str>> {
    let Ok(text) = value.cast::<PyString>() else {
        let name = type_name(value);
        return Err(PyTypeError::new_err(format!(
            "{what} must be str, not {name}"
        )));
    };
    // The error is dropped here, and the value with it.
    Ok(text.to_str().ok())
}

/// The text of `uid` or `enforcement_point`, which are the host's own. One
/// that is not valid UTF-8 is the host's mistake and an error, but a
/// `ValueError` that names the argument only: the `UnicodeEncodeError` it
/// stands in for would carry the whole value.
fn host_text<'a>(value: &'a Bound<'_, PyString>, what: &str) -> PyResult<&'a str> {
    value.to_str().map_err(|_| {
        PyValueError::new_err(format!(
            "{what} is not valid UTF-8: it holds a lone surrogate"
        ))
    })
}

/// As `context_text`, for an argument that may be None or left out.
fn context_member<'a>(
    value: Option<&'a Bound<'_, PyAny>>,
    what: &str,
) -> PyResult<Option<&'a str>> {
    match value {
        Some(value) => context_text(value, what),
        None => Ok(None),
    }
}

/// The first `LABELS_LOOKED_AT` entries of a `labels` argument.
fn label_entries<'py>(
    labels: Option<&Bound<'py, PyAny>>,
) -> PyResult<Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>)>> {
    let Some(labels) = labels else {
        return Ok(Vec::new());
    };
    if labels.cast::<PyMapping>().is_err() {
        let name = type_name(labels);
        return Err(PyTypeError::new_err(format!(
            "labels must be a mapping of str to str, not {name}"
        )));
    }
    // `items()` of a dict or of any other Mapping is a view: nothing is
    // copied, and no more than the entries taken here are read.
    let items = labels.call_method0("items")?.try_iter()?;
    let mut entries = Vec::new();
    for item in items.take(LABELS_LOOKED_AT) {
        let entry = item?.extract().map_err(|_| {
            PyTypeError::new_err("labels must be a mapping: its items() must give pairs")
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Builds the alert for a verdict: one line of JSON, an OCSF Detection
/// Finding, the same event the Rust enforcement points emit.
///
/// Returns None for an allowed verdict, which needs no alert. The event names
/// the token by its id. `uid` and `enforcement_point` are the host's own
/// values and are written as given. `request_reference` and the caller
/// context below come from the request and are screened first, so with the
/// default `screen=True` they bring no token the verdict's matcher can find.
///
/// `request_reference` is the request's own id, written as
/// `metadata.correlation_uid`. With `screen=True` it is scanned with the
/// verdict's matcher and left out unless the verdict is an allow, as the
/// Rust enforcement points do; with `screen=False` it is written as given.
/// Either way it is left out, and nothing is raised, if it is not valid
/// UTF-8 (a lone surrogate).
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
/// under `unmapped`. A value is left out, never cut short and never an
/// error, if it is empty, longer than 256 bytes, not valid UTF-8 (a lone
/// surrogate), or holds a control character, a line or paragraph separator
/// (U+2028, U+2029) or an invisible format character (such as U+200B, U+202E
/// or U+FEFF). So is a label with such a value or with a key that is not 1
/// to 64 characters of `a-z`, `0-9`, `_`, `.` and `-` starting with a letter
/// or a digit. Only the first 64 entries of `labels`, in iteration order,
/// are looked at, and of those that are kept the first 16 in order of key
/// are written.
///
/// Screening. A verdict remembers the matcher it came from (and so keeps
/// that matcher's compiled tokens in memory for as long as it lives). With
/// `screen=True`, the default, each value and each label key and value is
/// scanned with that matcher and left out unless the verdict is an allow.
/// What is left is then scanned once more joined together, and if anything
/// is found all of the caller context is left out, so that a token cut in
/// two across values is not written either.
///
/// `screen=False` is for values the host configured itself and did not take
/// from a request: only the rules of form above apply, nothing is scanned,
/// and a value that holds a token is written to the alert with the token in
/// it.
///
/// Raises TypeError if a value is not a str, `labels` is not a mapping, or
/// a key or value among its first 64 entries is not a str; the message
/// names the type and never the value. Raises ValueError, naming only the
/// argument, if `uid` or `enforcement_point` is not valid UTF-8.
#[pyfunction]
#[pyo3(signature = (verdict, *, uid, enforcement_point, outcome, request_reference=None, time_ms=None, actor_id=None, source_application=None, session_id=None, model=None, agent_id=None, run_id=None, task_id=None, labels=None, screen=true))]
#[allow(clippy::too_many_arguments)]
fn ocsf_alert(
    py: Python<'_>,
    verdict: &Verdict,
    uid: &Bound<'_, PyString>,
    enforcement_point: &Bound<'_, PyString>,
    outcome: &str,
    request_reference: Option<&Bound<'_, PyAny>>,
    time_ms: Option<i64>,
    actor_id: Option<&Bound<'_, PyAny>>,
    source_application: Option<&Bound<'_, PyAny>>,
    session_id: Option<&Bound<'_, PyAny>>,
    model: Option<&Bound<'_, PyAny>>,
    agent_id: Option<&Bound<'_, PyAny>>,
    run_id: Option<&Bound<'_, PyAny>>,
    task_id: Option<&Bound<'_, PyAny>>,
    labels: Option<&Bound<'_, PyAny>>,
    screen: bool,
) -> PyResult<Option<String>> {
    let uid = host_text(uid, "uid")?;
    let enforcement_point = host_text(enforcement_point, "enforcement_point")?;
    // None too for a reference that is not UTF-8: it is left out.
    let request_reference = match request_reference {
        Some(reference) => match reference.cast::<PyString>() {
            Ok(text) => text.to_str().ok(),
            // The words 0.3.0 raised this with.
            Err(_) => {
                let name = type_name(reference);
                return Err(PyTypeError::new_err(format!(
                    "'{name}' object is not an instance of 'str'"
                )));
            }
        },
        None => None,
    };
    // The form and the screening of every value are the core's: here the
    // arguments are only turned into text.
    let mut context = AlertContext::new()
        .actor_id(context_member(actor_id, "actor_id")?)
        .source_application(context_member(source_application, "source_application")?)
        .session_id(context_member(session_id, "session_id")?)
        .model(context_member(model, "model")?)
        .agent_id(context_member(agent_id, "agent_id")?)
        .run_id(context_member(run_id, "run_id")?)
        .task_id(context_member(task_id, "task_id")?);
    let entries = label_entries(labels)?;
    let mut offers = Vec::with_capacity(entries.len());
    for (key, value) in &entries {
        let key = context_text(key, "a label key")?;
        let value = context_text(value, "a label value")?;
        // A key or a value that is not UTF-8: the label is left out.
        offers.extend(key.zip(value));
    }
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
    // The matcher the verdict came from, never one the caller chose. Each
    // text scanned here is at most 256 bytes, and the joined one a few
    // thousand, so the GIL is kept.
    let matcher = screen.then_some(&*verdict.matcher);
    let mut kept = AlertLabels::new();
    for (key, value) in offers {
        match matcher {
            Some(matcher) => kept.offer(matcher, key, value),
            None => kept.offer_unscreened(key, value),
        }
    }
    context = context.labels(&kept);
    if let Some(matcher) = matcher {
        context = context.screened(matcher);
    }
    // The request's id is screened as the hook server and the gateway screen
    // it: scanned, with no rule of form, and left out unless the verdict is
    // an allow. It has no length limit, so the GIL is released for the scan.
    let request_reference = request_reference.filter(|reference| {
        matcher.is_none_or(|matcher| {
            py.detach(|| {
                matches!(
                    matcher.scan(reference.as_bytes()),
                    honeyhook_core::Verdict::Allow
                )
            })
        })
    });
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
