// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Runs the conformance suite of the open spec (`docs/spec/conformance`)
//! against honeyhook, and against the small reference adapter that sits next
//! to the suite.
//!
//! The adapter is `honeyhook conformance-adapter`, which only a build with the
//! `conformance` feature has, so these tests need the feature:
//!
//!     cargo test -p honeyhook-cli --features conformance --test conformance
//!
//! The runner is a Python script that uses the standard library only. The
//! interpreter is `python3`, or what `PYTHON` names.
//!
//! To write `RESULTS.md` again after the suite or the adapter changes:
//!
//!     HONEYHOOK_WRITE_RESULTS=1 cargo test -p honeyhook-cli --features conformance --test conformance

#![cfg(feature = "conformance")]

use std::path::PathBuf;
use std::process::Command;

fn suite() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/conformance")
}

fn python() -> String {
    std::env::var("PYTHON").unwrap_or_else(|_| "python3".into())
}

/// Runs the runner with `arguments` and returns whether it passed and what it
/// printed.
fn run(arguments: &[&str]) -> (bool, String) {
    let python = python();
    let output = Command::new(&python)
        .arg(suite().join("run.py"))
        .args(arguments)
        .output()
        .unwrap_or_else(|error| {
            panic!("the conformance runner needs Python 3: could not start `{python}`: {error}")
        });
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), printed)
}

/// honeyhook passes every case, at both levels, and the committed results
/// are what this build produces.
#[test]
fn honeyhook_passes_the_suite() {
    let results = suite().join("RESULTS.md");
    let mode = if std::env::var_os("HONEYHOOK_WRITE_RESULTS").is_some() {
        "--results"
    } else {
        "--check-results"
    };
    let (passed, printed) = run(&[
        "--require",
        "exact",
        "--require",
        "decoding",
        mode,
        results.to_str().unwrap(),
        "--",
        env!("CARGO_BIN_EXE_honeyhook"),
        "conformance-adapter",
    ]);
    assert!(passed, "{printed}");
    assert!(printed.contains(" 0 failed, 0 unsupported."), "{printed}");
}

/// The reference adapter passes everything it claims. It shares no code with
/// honeyhook, so a case only honeyhook could pass shows up here.
#[test]
fn the_reference_adapter_passes_what_it_claims() {
    let adapter = suite().join("reference_adapter.py");
    let (passed, printed) = run(&["--", &python(), adapter.to_str().unwrap()]);
    assert!(passed, "{printed}");
    assert!(printed.contains(" 0 failed, "), "{printed}");
    // It does claim something.
    assert!(!printed.contains(": 0 passed"), "{printed}");
}
