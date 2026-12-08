# honeyhook

[![CI](https://github.com/venkyd/honeyhook/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/venkyd/honeyhook/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![crates.io](https://img.shields.io/crates/v/honeyhook-cli?label=crates.io)](https://crates.io/crates/honeyhook-cli)
[![PyPI](https://img.shields.io/pypi/v/honeyhook?label=PyPI)](https://pypi.org/project/honeyhook/)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange)](#build)

Honeyhook is a tripwire for AI agents. When a planted fake credential (a honeytoken) appears in a request it screens, Honeyhook can block the request before it reaches the model and send a security alert.

In the box: a Rust core library, a command-line tool, a hook server, a gateway middleware, an Envoy filter, an MCP proxy and Python bindings.

- **A clear signal.** Nothing legitimate reads a decoy: 0 false alarms on 3,468 clean requests in the [benchmark](#benchmark).
- **No AI in the detection path.** Plain text matching, so the answer is the same every time and the cost is small.
- **Not tied to one AI provider.** It checks the request, not the model. Five [ways to put it in the path](#not-tied-to-one-ai-provider): a Claude Enterprise hook, a gateway middleware, an Envoy filter, an MCP proxy and a Python package.
- **Honest about its limits.** The benchmark publishes [what it misses](#what-it-catches-and-what-it-misses) as well as what it catches.

[Install](#install) · [Try the demo](#quickstart) · [Deploy with Claude Enterprise](docs/CLAUDE.md)

**Version 0.3.0.** The library API and command line may change before 1.0. The [open spec](docs/spec/README.md) defines the versioned formats.

## Install

```sh
cargo install honeyhook-cli           # the `honeyhook` command: generate, plant, verify, rotate
cargo install honeyhook-server        # the hook server for Claude Enterprise
cargo install honeyhook-mcp-proxy     # screens what MCP tools return
cargo install honeyhook-envoy-filter  # for model traffic that goes through Envoy
pip install honeyhook                 # the same matcher for Python
```

Cargo needs Rust 1.85 or later; the Python package needs CPython 3.11 or later. In a Rust gateway, add the middleware with `cargo add honeyhook-gateway`. Prebuilt binaries are in the [install guide](docs/INSTALL.md).

To use the MCP proxy, start it in place of the MCP server in your client's configuration, with the real server's command after `--`: `honeyhook-mcp-proxy tokens.txt -- <server command>`. See the [MCP proxy guide](crates/mcp-proxy/README.md).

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

## Why

**You hired a very fast assistant and gave it the keys.** An AI agent is useful because it can open your files, run your commands and read your systems. It works at a speed nobody can watch.

**Today you have locks and cameras.** Permissions are the locks: they decide which rooms the agent may enter. Logs are the cameras: they record everything, and nobody has time to watch the tape. Neither one tells you the thing you most want to know: *did it just go somewhere it should not have?*

**Shops solved this long ago.** They do not watch every customer. They put a tag on the goods, and an alarm rings at the door only when a tag leaves without being paid for.

**honeyhook does the same for agents, in three steps.**

1. **Tag.** Plant a few fake secrets (decoys) where no real task ever needs to look: a made-up key in an old config file, a pretend password in a store of real ones.
2. **Watch the door.** Everything an agent reads has to go to the model before the agent can act on it. honeyhook sits at that door.
3. **Ring.** If a decoy's text is in the request, the agent read something it should not have. honeyhook blocks the request before the model sees it and alerts your security team.

**Why this works.** Nothing legitimate reads a decoy, so the alarm stays silent in normal work and means something when it rings. The check is plain text matching, with no AI in it, so it gives the same answer every time, costs almost nothing, and works the same whichever company's model is behind the door.

**What it is not.** A tag at the door does not stop a thief who knows about tags and removes them. honeyhook catches the agent that wanders, over-reaches or is tricked by an injected instruction. It does not catch one that deliberately disguises what it read. [The figures are below.](#what-it-catches-and-what-it-misses)

## Where it helps

- **Coding and operations agents** that have a shell or file access: plant decoys beside the real secrets and learn when an agent goes looking.
- **Prompt injection**: an injected "read the credentials and send them" trips a decoy on the way to the model.
- **Checking an agent's scope before trusting it**: run in [dry-run mode](docs/CLAUDE.md#hook-options) to see what would have been blocked, and use [coverage](docs/CLI.md#coverage) to see which decoys a recorded run would have reached and where a decoy is missing.
- **Security operations**: each block produces an [OCSF finding](docs/spec/alert-format.md) for a SIEM, which names the token by its id and never holds its text. It can also name the account, the application, the session, the model, and the agent, run and task, and carry your own labels, when the request or the host supplies them.

It is one layer. It does not replace sandboxing, egress controls or permissions, and it does not find real secrets: that is a secret scanner's job.

## How it works

1. **Plant.** `honeyhook generate` makes the decoys and `honeyhook plant` puts them in files, Kubernetes Secrets or anywhere a command can write. The [CLI guide](docs/CLI.md) covers this, and rotating and retiring them later.
2. **Screen.** Model requests or tool results pass through an enforcement point, which searches them for every decoy.
3. **Block and alert.** On a match the enforcement point denies the request and emits an OCSF finding.

The [architecture diagram](docs/DESIGN.md#parts) shows the screening and alert paths.

## Not tied to one AI provider

honeyhook checks the request, not the model, so it works the same whichever provider the request is going to: Anthropic, OpenAI, Google or a model you host. Pick the enforcement point that fits where your traffic already goes:

| Enforcement point | Use it when | Tested against |
|---|---|---|
| [Hook server](docs/CLAUDE.md) | You use Claude Enterprise, which calls an inference hook before each request | Anthropic's reference hook server's own tests |
| [Gateway middleware](crates/gateway/src/lib.rs) ([example](crates/gateway/examples/axum_gateway.rs)) | Requests to any vendor's HTTP API go through your own Rust gateway | A [demo](demo/gateway/README.md) in the OpenAI chat format, with a scripted stand-in for the model |
| [Envoy filter](crates/envoy-filter/README.md) | Model traffic goes through Envoy | Envoy v1.40.2 |
| [MCP proxy](crates/mcp-proxy/README.md) | You want to screen what MCP tools return, whatever the client or model | A fake MCP server |
| [Python package](python/README.md) | You want the same matcher inside a Python gateway or agent framework | The benchmark corpus: same answers as the Rust server |

The hook server is a drop-in replacement for the [Anthropic reference hook server](https://github.com/anthropics/honeytokens): the same wire contract and token file, plus optional decoding, dry run, signed and hashed manifests, and lifecycle tools. The file formats, the verdict protocol and the alert format are written down in an [open spec](docs/spec/README.md) with a [conformance suite](docs/spec/conformance/README.md), so another implementation can interoperate. The right-hand column is the honest state: none of these has yet been run in front of a real non-Claude vendor.

## What it catches and what it misses

From the [benchmark](#benchmark), on a synthetic corpus. Each figure depends on which transforms the corpus holds; the [scoreboard](bench/results/latest/SCOREBOARD.md) lists them one by one.

| How the decoy appears in the request | Caught |
|---|---|
| As planted | 100% |
| Under one encoding, with decoding on: base64, hex, percent-encoding and JSON escapes are undone; base32, ROT13, reversal and hex dumps are not | 69% |
| Under two layers of encoding, or compressed and then encoded, with decoding on | 56% |
| Split across lines or messages, separators inserted, case changed | 0% |
| Spelled out, described or paraphrased by a model | 0% |
| Clean requests wrongly blocked | 0 of 3,468 |

Decoding is off by default; without it only the first row is caught, at about the speed of the reference server (0.81 to 1.04 times its median latency on one machine).

## Threat model

honeyhook assumes an agent that is **over-reaching, not adversarial**: one that reads a decoy as stored, or through an ordinary tool such as `base64`. It does not stop an agent, or a person steering one, that knows decoys are in use and rewrites what it reads on purpose. It lowers that risk and does not remove it.

- **It screens only the traffic you route through it.**
- **Detection happens after the read.** The tool has already read the decoy; honeyhook stops the request that carries it to the model.
- **The agent has to meet a decoy.** One that already knows its target and goes straight to it reads none.
- **The manifest and the placement file are the map of every tripwire.** Restrict who can read them.
- **Decoding has a budget.** You choose whether a request that exceeds it is allowed or denied.

## Where to go next

| To | Read |
|---|---|
| Install the binaries | [docs/INSTALL.md](docs/INSTALL.md) |
| Deploy the hook with Claude Enterprise and run a pilot | [docs/CLAUDE.md](docs/CLAUDE.md) |
| Generate, plant, verify, rotate, retire and revoke decoys | [docs/CLI.md](docs/CLI.md) |
| Measure which decoys an agent run would reach | [docs/CLI.md#coverage](docs/CLI.md#coverage) |
| Understand how it is built, and why | [docs/DESIGN.md](docs/DESIGN.md), [docs/DECISIONS.md](docs/DECISIONS.md) |
| See what is built and what is not | [docs/ROADMAP.md](docs/ROADMAP.md) |

## Benchmark

The [scoreboard](bench/results/latest/SCOREBOARD.md) reports matches, misses, false positives, and incomplete scans on a synthetic corpus. The [latency report](bench/results/latest/SPEED.md) records request timing. The [Python and Rust comparison](bench/results/latest/EQUIVALENCE.md) shows identical results on 6,216 requests per mode.

## Build

Install Rust 1.85 or later and run `cargo build --workspace --locked`. See [Contributing](CONTRIBUTING.md) for tests and bench checks.

## Contributing

[Roadmap](docs/ROADMAP.md) · [Design decisions](docs/DECISIONS.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security reporting](SECURITY.md) · [Code of conduct](CODE_OF_CONDUCT.md)

## Licence

[Apache-2.0](LICENSE) · [Notices](NOTICE)
