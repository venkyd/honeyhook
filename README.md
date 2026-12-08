# honeyhook

A Rust library and hook server that block governed model requests containing planted decoy secrets before inference.

[Try the demo](#quickstart) · [Install prebuilt binaries](docs/INSTALL.md) · [Deploy with Claude Enterprise](docs/CLAUDE.md)

**v0.3 release candidate.** The library API and command line may change before 1.0. The [open spec](docs/spec/README.md) defines the versioned formats.

## Quickstart

With Docker running and Compose installed, clone the repository and start the local demo.

```sh
git clone https://github.com/venkyd/honeyhook.git
cd honeyhook
./demo/run.sh
```

The first run builds the Docker image and can take a few minutes. The demo sends scripted traffic through the hook.

**Expected verdicts**

```text
hook says:   ALLOW
hook says:   DENY   token id decoy-001
```

The first verdict is for a clean request. The second is for a request carrying the planted decoy. The demo also prints an OCSF finding for each denial.

![Terminal demo running ./demo/run.sh. The hook allows a clean request and denies a request carrying decoy-001.](docs/assets/honeyhook-quickstart.gif)

[Demo walkthrough](demo/README.md)

## How it works

1. Plant decoys outside the places an agent needs for its task.
2. Send selected model requests or tool results through a Honeyhook enforcement point.
3. When a request carries a decoy, the enforcement point can block it and emit an OCSF finding.

Honeyhook extends the [Anthropic reference hook server](https://github.com/anthropics/honeytokens) with optional decoding, dry run, signed and hashed manifests, and token lifecycle tools. See the [architecture diagram](docs/DESIGN.md#parts) for the screening and alert paths.

## Threat model

Detection requires a decoy to reach screened traffic. A tool may already have read it by the time the inference hook denies the request. Restrict access to manifests and placement files, and use decoys alongside controls that limit what agents can read. The [benchmark](#benchmark) shows the matcher’s coverage and known misses.

## Hook server

The [Claude Enterprise deployment guide](docs/CLAUDE.md) walks through starting the hook, observing verdicts in shadow mode, and validating alert delivery.

### Claude Enterprise pilot

Use the [pilot checklist](docs/CLAUDE.md#claude-enterprise-pilot) to verify a clean request, a decoy denial, and the matching SOC finding.

## Other integrations

### Gateway middleware

Use the [Tower middleware](crates/gateway/src/lib.rs) to screen requests in a Rust gateway. See the [Axum example](crates/gateway/examples/axum_gateway.rs) for a runnable integration.

### Envoy filter

Configure the [Envoy external-processing filter](crates/envoy-filter/README.md) for a buffered request path.

### MCP proxy

Use the [stdio MCP proxy](crates/mcp-proxy/README.md) to screen tool results and quarantine the session after a hit.

### Python

Use the [Python package](python/README.md) to call the same matcher from a gateway or agent framework.

## CLI

The [CLI guide](docs/CLI.md) starts with generating a decoy, planting it, and verifying its placement.

### Lifecycle

Use the [lifecycle commands](docs/CLI.md#lifecycle) to rotate, retire, and revoke decoys.

### Coverage

[Replay tool-call traces](docs/CLI.md#coverage) to see which file placements an agent would have reached.

## Benchmark

The [scoreboard](bench/results/latest/SCOREBOARD.md) reports matches, misses, false positives, and incomplete scans on a synthetic corpus. The [latency report](bench/results/latest/SPEED.md) records request timing. The [Python and Rust comparison](bench/results/latest/EQUIVALENCE.md) shows identical results on 6,216 requests per mode.

## Open spec

See the [open spec](docs/spec/README.md) and [conformance suite](docs/spec/conformance/README.md) for the manifest, verdict, alert, trace, and placement formats.

## Build

Install Rust 1.85 or later and run `cargo build --workspace --locked`. See [Contributing](CONTRIBUTING.md) for tests and bench checks.

## Contributing

[Roadmap](docs/ROADMAP.md) · [Design decisions](docs/DECISIONS.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security reporting](SECURITY.md) · [Code of conduct](CODE_OF_CONDUCT.md)

## Licence

[Apache-2.0](LICENSE) · [Notices](NOTICE)
