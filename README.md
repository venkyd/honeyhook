# honeyhook

A Rust library and hook server that stop an AI agent when it reads a planted decoy secret (a honeytoken).

**Status:** pre-release. The core crate validates tokens, loads a registry from a JSON manifest or from upstream's plain token list, and finds tokens that appear byte for byte in a body (v0.1 milestones 1 to 3). Encoded tokens are not detected yet, and the server and CLI are stubs.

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

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
