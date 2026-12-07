// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! In-process speed of `Matcher::scan`: no HTTP, no signature check.
//!
//! Every body is clean, so each scan reads the whole body; that is the common
//! case and the slowest one for an allow. Run with `cargo bench -p honeyhook-core`.
//! End-to-end speed through the server is measured by `bench/speed.py`.

// The criterion macros generate public items without documentation.
#![allow(missing_docs)]

use std::hint::black_box;
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use honeyhook_core::hashed::Salt;
use honeyhook_core::{Matcher, Passes, Registry};

/// A small repeatable generator, so the benchmark needs no randomness crate.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn text(&mut self, alphabet: &[u8], length: usize) -> String {
        (0..length)
            .map(|_| alphabet[(self.next() % alphabet.len() as u64) as usize] as char)
            .collect()
    }
}

const HEX: &[u8] = b"0123456789abcdef";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `count` tokens of 32 random lowercase hex characters, as upstream's README suggests.
fn matcher(count: usize, passes: Passes) -> Matcher {
    let mut rng = Lcg(count as u64);
    let tokens: Vec<String> = (0..count).map(|_| rng.text(HEX, 32)).collect();
    let registry = Registry::from_token_list(&tokens.join("\n")).unwrap();
    Matcher::for_registry(&registry)
        .unwrap()
        .with_passes(passes)
}

/// A request body of about `size` bytes shaped like a transcript: JSON whose
/// strings hold log lines with escaped line breaks.
fn transcript(size: usize) -> Vec<u8> {
    let mut rng = Lcg(7);
    let mut body = String::from(r#"{"type":"prompt","messages":[{"role":"user","content":""#);
    while body.len() < size {
        body.push_str(&format!(
            "2026-12-07T10:{:02}:{:02}Z INFO service=api request_id={} status=200 duration_ms={} the request was retried and the cache was warmed\\n",
            rng.next() % 60,
            rng.next() % 60,
            rng.text(HEX, 32),
            rng.next() % 900,
        ));
    }
    body.push_str(r#""}]}"#);
    body.into_bytes()
}

/// A request body that is one large base64 attachment: the costly case for the
/// base64 pass, which decodes the whole run at every alignment.
fn attachment(size: usize) -> Vec<u8> {
    let mut rng = Lcg(11);
    let mut body = String::from(
        r#"{"type":"prompt","messages":[{"role":"user","content":[{"type":"image","data":""#,
    );
    body.push_str(&rng.text(BASE64, size));
    body.push_str(r#""}]}]}"#);
    body.into_bytes()
}

fn size_name(size: usize) -> String {
    if size >= 1 << 20 {
        format!("{}MiB", size >> 20)
    } else {
        format!("{}KiB", size >> 10)
    }
}

/// The exact pass: body size against token count.
fn exact(c: &mut Criterion) {
    let mut group = c.benchmark_group("exact");
    for tokens in [16, 1_000, 100_000] {
        let matcher = matcher(tokens, Passes::EXACT);
        for size in [4 << 10, 4 << 20, 64 << 20] {
            let body = transcript(size);
            group.throughput(Throughput::Bytes(body.len() as u64));
            if size > 4 << 20 {
                group
                    .sample_size(10)
                    .measurement_time(Duration::from_secs(8));
            } else {
                group
                    .sample_size(30)
                    .measurement_time(Duration::from_secs(4));
            }
            group.bench_with_input(
                BenchmarkId::new(format!("{tokens}-tokens"), size_name(size)),
                &body,
                |b, body| b.iter(|| black_box(matcher.scan(black_box(body)))),
            );
        }
    }
    group.finish();
}

/// The decoding passes, on a log-like body and on a base64 attachment.
fn decoding(c: &mut Criterion) {
    let mut group = c.benchmark_group("decoding");
    group
        .sample_size(10)
        .measurement_time(Duration::from_secs(8));
    let size = 4 << 20;
    for (name, body) in [
        ("transcript", transcript(size)),
        ("attachment", attachment(size)),
    ] {
        group.throughput(Throughput::Bytes(body.len() as u64));
        for (passes_name, passes) in [
            ("exact", Passes::EXACT),
            ("json", Passes::JSON),
            ("base64", Passes::BASE64),
            ("all", Passes::ALL),
        ] {
            let matcher = matcher(16, passes);
            group.bench_with_input(
                BenchmarkId::new(format!("{name}-4MiB"), passes_name),
                &body,
                |b, body| b.iter(|| black_box(matcher.scan(black_box(body)))),
            );
        }
    }
    group.finish();
}

/// A streamed scan against a whole-body scan of the same 4 MiB transcript.
fn streaming(c: &mut Criterion) {
    let mut group = c.benchmark_group("streaming");
    group
        .sample_size(10)
        .measurement_time(Duration::from_secs(8));
    let body = transcript(4 << 20);
    group.throughput(Throughput::Bytes(body.len() as u64));
    for (passes_name, passes) in [("exact", Passes::EXACT), ("all", Passes::ALL)] {
        let matcher = matcher(16, passes);
        group.bench_with_input(BenchmarkId::new(passes_name, "whole"), &body, |b, body| {
            b.iter(|| black_box(matcher.scan(black_box(body))))
        });
        for piece in [1 << 10, 16 << 10, 256 << 10] {
            group.bench_with_input(
                BenchmarkId::new(passes_name, size_name(piece)),
                &body,
                |b, body| {
                    b.iter(|| {
                        let mut stream = matcher.stream();
                        for chunk in body.chunks(piece) {
                            stream.push(black_box(chunk));
                        }
                        black_box(stream.finish())
                    })
                },
            );
        }
    }
    group.finish();
}

/// The same tokens loaded through a hashed manifest, against plaintext.
fn hashed(c: &mut Criterion) {
    let mut group = c.benchmark_group("hashed");
    group
        .sample_size(10)
        .measurement_time(Duration::from_secs(8));
    let body = transcript(4 << 20);
    group.throughput(Throughput::Bytes(body.len() as u64));
    for tokens in [16, 1_000, 100_000] {
        let mut rng = Lcg(tokens as u64);
        let list: Vec<String> = (0..tokens).map(|_| rng.text(HEX, 32)).collect();
        let plain = Registry::from_token_list(&list.join("\n")).unwrap();
        let manifest = plain.to_hashed_manifest(&Salt::new([7; 32])).unwrap();
        let registry = Registry::from_manifest(manifest.as_bytes()).unwrap();
        for (passes_name, passes) in [("exact", Passes::EXACT), ("all", Passes::ALL)] {
            let matcher = Matcher::for_registry(&registry)
                .unwrap()
                .with_passes(passes);
            group.bench_with_input(
                BenchmarkId::new(format!("{tokens}-tokens"), passes_name),
                &body,
                |b, body| b.iter(|| black_box(matcher.scan(black_box(body)))),
            );
        }
    }
    group.finish();
}

criterion_group!(benches, exact, decoding, streaming, hashed);
criterion_main!(benches);
