# honeyhook

A Rust library and hook server that stop an AI agent when it reads a planted decoy secret (a honeytoken).

**Status:** pre-release. The core crate, the hook server, the CLI and the evasion benchmark work (v0.1 milestones 1 to 8). Speed has not been measured yet.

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

## CLI

`honeyhook generate` makes tokens and `honeyhook verify` checks they are still where they were planted.

```sh
honeyhook generate --manifest manifest.json --placements placements.json \
    --place app/.env --place deploy/secrets.yml --token-prefix sk_live_
# plant each token at its location, then:
honeyhook verify --manifest manifest.json --placements placements.json
```

- The **manifest** holds the tokens. It is what the server loads with `--manifest`.
- The **placement file** says where each token is planted. It is a map of every tripwire: keep it where agents cannot read it, and never give it to a server.
- Neither command prints a token, so both are safe to run inside an agent session that is itself being screened. Both files are written readable by their owner only.
- `verify` exits 1 if anything has drifted: a token edited out, a file deleted, a retired token still planted, an active token with no placement.
- Planting is manual in this version: copy each token from the manifest to its location.

## Benchmark

[`bench/`](bench/README.md) holds a public evasion benchmark: a corpus generated from a seed, and a harness that scores any detector on it. The current results, for upstream and for honeyhook in both modes, are in [`bench/results/latest/SCOREBOARD.md`](bench/results/latest/SCOREBOARD.md). It reports what honeyhook misses as well as what it catches.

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
