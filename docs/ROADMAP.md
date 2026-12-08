# Roadmap

What honeyhook is for, what has been built, and what is planned. How it is built is in [DESIGN.md](DESIGN.md); why it is built that way is in [DECISIONS.md](DECISIONS.md); what changed in each release is in the [changelog](../CHANGELOG.md).

## Goals

- Stop an agent at the moment a honeytoken enters its context, for any model vendor.
- Stay deterministic: no model in the detection path, and near-zero false positives.
- Match the speed of [`anthropics/honeytokens`](https://github.com/anthropics/honeytokens) (called upstream below) in exact-only mode, so that extra detection is an optional cost.
- Be a drop-in replacement for the upstream hook server: the same wire contract, and upstream's token configuration accepted as it is.
- Make placement measurable: report where tokens would have been missed.
- Emit alerts in a standard schema (OCSF).

## Non-goals

- Detecting paraphrased or semantically transformed secrets. String matching cannot do this, and the benchmark reports it as a known limit.
- Hosting decoy services or callback endpoints.
- Replacing sandboxing, egress controls or permission systems. honeyhook is one layer among several.
- Detecting real secrets. That is a secret scanner's job.

## Releases

No release has a final tag yet. Each of v0.1, v0.2 and v0.3 is built and tagged as a release candidate; the latest tag is `v0.3.0-rc.1`. Nothing is published to crates.io or PyPI.

| Release | Status | Contents |
|---|---|---|
| v0.1 | Built; tag `v0.1.0-rc.1` | Core crate, hook server with dry-run mode, CLI `generate` and `verify`, benchmark tiers 0 to 2 |
| v0.2 | Built; tags `v0.2.0-rc.1`, `v0.2.0-rc.2` | Gateway middleware, Envoy filter, streaming matcher, MCP proxy with session quarantine, Python package, OCSF alerts, hot reload, signed and hashed manifests, first version of the open spec |
| v0.3 | Built; tag `v0.3.0-rc.1` | Planters, rotation, retirement and revocation, scanner allowlists, coverage, benchmark tiers 3 and 4, open spec 1.0 with a conformance suite |
| v0.4 | Planned | CI scope tests, compliance evidence pack, evasion challenge |

### Exit criteria, and how far each was met

**v0.1**

- *Drop-in for upstream.* Met: upstream's own tests run unchanged against the hook server.
- *Exact-only speed within noise of upstream.* Met on one machine: across 27 combinations of token count, request size and concurrency, the default mode took between 0.81 and 1.04 times upstream's median latency ([SPEED.md](../bench/results/latest/SPEED.md)).
- *A published scoreboard with two detectors, in the benchmark's own repository.* Partly met. The [scoreboard](../bench/results/latest/SCOREBOARD.md) covers upstream and honeyhook and is committed here, where CI checks it. The benchmark's own repository is not public yet, and there is no scoreboard page outside this repository.

**v0.2**

- *One end-to-end demo with a non-Claude model.* Not fully met. [demo/gateway](../demo/gateway/README.md) speaks the OpenAI chat completions format, but it has been run only with a scripted stand-in for the model.
- *Zero false positives on the benchmark's negative set.* Met: 0 of 3,468.
- *Python and Rust score identically on the benchmark.* Met: the two give the same answer to every request of the corpus ([EQUIVALENCE.md](../bench/results/latest/EQUIVALENCE.md)).
- *Python package on PyPI.* Not met. Wheels are built and tested in CI for Linux, macOS and Windows and kept as workflow artifacts; none is published.
- Also untested outside this repository: the MCP proxy has run only against a fake server, the Envoy filter only against Envoy v1.40.2, and the gateway middleware has not run in front of a real vendor.

**v0.3**

- *A coverage report on a public trace set.* Not met. The committed report ([demo/coverage](../demo/coverage/README.md)) is on a synthetic trace set written for this project.
- *The conformance suite passes.* Met: honeyhook passes all 436 cases. Nobody outside this project has implemented the spec or run the suite.
- Also untested against the real thing: the Kubernetes planter (a stand-in `kubectl`, not a cluster), the trufflehog, detect-secrets and GitHub allowlist forms (only the gitleaks form was checked against the tool), and the converter for Claude Code transcripts (made-up transcript lines only). The four model-written kinds of tier 4 variant have not been reviewed by a person.

## Planned for v0.4

None of this is built.

| Item | What it is |
|---|---|
| CI scope tests | A pytest plugin and a GitHub Action that run an agent on its normal tasks with decoys planted, and fail the build if it reads one |
| Compliance evidence pack | A generated report of tokens planted, coverage percentage, fire drills passed and denies, mapped to control frameworks |
| Evasion challenge | A public contest to get a token past the detector; accepted bypasses join the benchmark corpus |

Exit criteria: scope tests run in a sample CI pipeline; a first evidence report is generated; the challenge is open, and accepted bypasses feed the corpus.

## Later

Not scheduled, and not built.

**Detection and response**

- Per-placement attribution: a unique token per location, so that a deny names the exact place that was read.
- Outbound scanning: check tool-call arguments and model responses as well as inputs, to catch a token on its way out.
- Session quarantine at the gateway and the hook server, as the MCP proxy has.
- Graded response: block on exact matches, and alert only on deeply decoded matches until their false-positive rate is known.
- More passes, off by default: reversal, separator stripping and case folding.
- Agent-harness hooks: adapters for the pre-tool hooks that coding agents expose.
- Red-team oracle mode: a tripped token as the pass or fail signal in prompt-injection tests.
- Paste protection: the gateway check blocks marked internal documents from being pasted into an AI assistant.
- Hostname and network decoys, once the string-matching layers are stable.

**Tokens and placement**

- Token shapes that look like a JWT or a hostname. Today a token is letters and digits after an optional prefix.
- Fire drills: a scheduled synthetic read that proves the whole path, from plant to alert, still works.
- Tamper alerts: an event when a planted token is removed or changed. Today `honeyhook verify` reports this when it is run.
- Placement recommender: go further than the suggestions `honeyhook coverage` makes now.
- Data-copy tracing: a unique token per shared copy of a dataset or document.
- A sequence number in the manifest, so that an older signed manifest cannot be put back.
- A Kubernetes operator that injects and rotates decoy keys per namespace.
- A Terraform provider for declaring decoys as infrastructure code.
- A coding-agent plugin: one command to plant decoys in a developer workspace and wire the hook.

**Enforcement points**

- Per-tenant token sets at the hook server, the Envoy filter and the MCP proxy. Today only the gateway middleware selects a tenant, by a header.
- A metrics endpoint, and a dashboard template for it. Today the hook server logs alert delivery counters.
- The Streamable HTTP transport and token reload in the MCP proxy.
- TLS on the Envoy filter's listener, and `https://` targets for the alert webhook.
- Expiry warnings as alert events. Today they are log lines.

**Packaging**

- Final tags, and publishing to crates.io and PyPI.
- A container image and a Helm chart for the server and the proxy. Today the `Dockerfile` builds an image of the hook server; none is published.
- An SBOM with each release. Release archives already carry checksums and signed build provenance.
- WASM bindings for the core.

**Benchmark**

- A scoreboard page outside this repository, and the benchmark in a public repository of its own.
- A chart of recall against throughput, one point per detector and mode. Today the scoreboard and the speed table are separate.
- A saved speed baseline per release, with a CI check that fails on a slowdown. Today CI checks only that the committed scoreboard is what the commit produces.
- One results file per release, with the previous release run again on each new corpus.

## Open questions

Views on any of these are welcome in an issue.

- **Which public trace set should the coverage report use?** None has yet been checked for a licence and a format that would allow it. Traces of runs that wandered or were hostile are what is needed; see [the coverage section of the README](../README.md#coverage).
- **Is the open spec clear enough to implement?** Nobody outside the project has tried. What was unclear to a first implementer is how a 1.1 will be written; see [spec/](spec/README.md).
- **Do the pieces hold up against the real thing?** A real non-Claude model in the gateway demo, a real MCP client and server, a real cluster, and the scanners other than gitleaks have not been tried. Reports of either outcome are useful.
- **Which transforms do real tools produce that honeyhook misses?** Adding one to the [benchmark corpus](../bench/README.md) is useful even without a fix.
