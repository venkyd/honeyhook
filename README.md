# honeyhook

A Rust library and hook server that stop an AI agent when it reads a planted decoy secret (a honeytoken).

**Status:** pre-release. The core crate validates tokens, loads a registry, and finds tokens in a body: byte for byte, or behind JSON escapes, percent-encoding, base64 and hex, nested up to a set depth and within a decode budget (v0.1 milestones 1 to 4). The server and CLI are still stubs, and nothing has been benchmarked.

The design, scope, threat model and roadmap are in [honeyhook spec.md](honeyhook%20spec.md).

## Layout

| Path            | Contents                                         |
|-----------------|--------------------------------------------------|
| `crates/core`   | Generator, registry, matcher, verdict            |
| `crates/server` | Hook server                                      |
| `crates/cli`    | The `honeyhook` binary: generate, verify         |

## Build

Requires Rust 1.85 or later.

```sh
cargo build --workspace
cargo test --workspace
```

The checks CI runs on every push:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo deny check
cargo audit
```

CI also fuzzes the matcher for 60 seconds. To run that locally you need a nightly toolchain and `cargo-fuzz`:

```sh
cargo +nightly fuzz run scan -- -max_total_time=60
```

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
