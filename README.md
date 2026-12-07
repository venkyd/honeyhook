# honeyhook

A Rust library and hook server that stop an AI agent when it reads a planted decoy secret (a honeytoken).

**Status:** pre-release. The core crate and the hook server work (v0.1 milestones 1 to 6). The CLI is still a stub, and nothing has been benchmarked.

The design, scope, threat model and roadmap are in [honeyhook spec.md](honeyhook%20spec.md).

## Layout

| Path            | Contents                                         |
|-----------------|--------------------------------------------------|
| `crates/core`   | Generator, registry, matcher, verdict            |
| `crates/server` | Hook server                                      |
| `crates/cli`    | The `honeyhook` binary: generate, verify         |

## Hook server

`honeyhook-server` is a drop-in replacement for [`anthropics/honeytokens`](https://github.com/anthropics/honeytokens): the same command line, environment variables, tokens file and replies. Upstream's own test file runs against it unchanged. Its README covers deployment (TLS proxy, address allowlist, connecting it to your organization, rotating the secret), and all of that applies here.

```sh
cargo build --release
HONEYTOKENS_SECRET='whsec_...' ./target/release/honeyhook-server tokens.txt
```

Run like that, it does exactly what upstream does. What it adds is opt-in:

| Option | Effect |
|---|---|
| `--dry-run` | Allow every request and log what would have been denied. Use this first on real traffic. |
| `--passes json,percent,base64,hex` (or `all`) | Also find tokens behind JSON escapes, percent-encoding, base64 and hex. |
| `--on-budget-exceeded allow\|deny` | What to answer when decoding hits a limit before it finishes. Required with `--passes`; there is no default. |
| `--decode-limit-mib`, `--decode-time-ms`, `--decode-depth` | The decoding limits (defaults 256, 5000 and 2). |
| `--manifest` | Read the tokens file as a JSON manifest, which gives each token its own id. |

A deny always echoes the token as it was planted, whatever encoding it was found in, unless `--no-echo-token` is set. The log never holds a token value.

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
