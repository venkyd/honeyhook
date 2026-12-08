# Changelog

Pre-1.0: the library API and the command line may change between minor versions. The file formats (manifest, signature, placement file, trace) and the verdict protocol follow the versioning policy of the [open spec](docs/spec/README.md), which is at 1.0.

## Unreleased (since 0.3.0-rc.1)

- The hook defaults to a three-second decoding budget and accepts an optional server-side verdict deadline.
- Optional audit references join Claude Activity Feed denials to OCSF findings.
- Each alert destination has an independent delivery queue. The hook reports cumulative delivery, drop, and failure counts.
- The benchmark reports matches, incomplete screens, and errors. The design page diagrams the path from token management to verdict and alert delivery.
- The planning document at the repository root is replaced by `docs/ROADMAP.md` (what is built and what is planned) and `docs/DECISIONS.md` (why things are the way they are). `docs/DESIGN.md` now covers 0.3.

## 0.3.0 (release candidate)

Added:

- **Planting.** `honeyhook plant` writes each token to its location: a file, a Kubernetes Secret (through `kubectl`), or anywhere a command you supply can write (a cloud secret manager, a database, a wiki). `verify` checks all three.
- **Rotate, retire, revoke.** `honeyhook rotate` replaces a token in place and keeps the old one matching as retired, or removes it with `--revoke`. `retire` and `revoke` end a placement. Each action is appended to an audit log next to the placement file. A signed manifest is re-signed with `--key`, or the command refuses.
- **Status.** `honeyhook status` lists tokens by state and flags those expired or about to expire.
- **Scanner allowlists.** `honeyhook allowlist` writes the decoys' paths in the form gitleaks, trufflehog, detect-secrets or GitHub secret scanning accept. Only the gitleaks form has been checked against the real tool.
- **Coverage.** `honeyhook coverage` replays recorded agent runs against the placement file and reports which decoys the runs would have reached, which they nearly reached, and what it could not judge. The trace format is in `docs/spec/trace-format.md`. A sample report on a synthetic trace set is in `demo/coverage/`.
- **Benchmark tiers 3 and 4** (corpus 0.2.0): 18 nested transforms, and 8 fixed tokens spelled out or described 13 ways each. honeyhook with decoding finds 56% of tier 3 (10 transforms fully, 8 not at all: compression, three layers, base32 or reversal inside base64) and 0% of tier 4, as does every string matcher. Tiers 0 to 2 are unchanged.
- **Expiry warnings.** The hook server and the Envoy filter write a log line for every active token within `--expiry-warning-days` of its expiry date (default 30; 0 turns it off), and for every expired one: at start, after each reload and once a day. The MCP proxy does so at start. An expired token is still matched. The warning is a log line, not an alert event.
- **Open spec 1.0.** The manifest, verdict, alert, trace and placement formats are versioned 1.0 with a compatibility policy (`docs/spec/`). The search has two conformance levels: exact (mandatory) and decoding (optional, per pass, defined by cases). A conformance suite of 436 cases, with a language-neutral adapter contract, a runner and a small reference adapter, is in `docs/spec/conformance/`; honeyhook passes all of it. Nobody outside this project has implemented the spec yet. No format or behaviour changed from the draft.
- **Agent skill.** `skills/honeyhook/SKILL.md` lets a coding agent run the lifecycle commands without seeing token text.

Changed:

- The repository is public. Release archives built from now on carry signed build provenance (`gh attestation verify`). Nothing is published to crates.io or PyPI yet.

Fixed after review, before release. The new commands were reviewed line by line, as the 0.2 enforcement points were:

- **Allowlists:** the gitleaks and trufflehog forms also hid real secrets in any file with a decoy's name in another directory; paths are now anchored to the scan root. The default detect-secrets baseline made `detect-secrets-hook` fail; the baseline is now built from what detect-secrets itself reports on the decoy files.
- **Rotate, retire, revoke:** a failure partway (an unwritable log, a killed process) left the manifest, the placement file and the planted file disagreeing, and each retry added another orphan token. The state is now saved before the log, and `rotate` picks up the replacement an interrupted run left. `--revoke=false` revoked. Rotation ids could be reused. `revoke` now takes the token out of its location first and keeps it in the manifest if it cannot (`--force` overrides).
- **Planting:** a planter command or `kubectl` that never finished hung the CLI with no output; children now have a deadline (`--timeout`, default 60 seconds) and results are printed as they happen. Planting `KEY=value` into a JSON, YAML, TOML or XML file is refused.
- **Files:** the manifest was written through a fixed `.tmp` name that a symlink could redirect. `--key` re-signed a manifest without checking its existing signature.

- **Coverage:** a whole-file read counted as reaching a decoy whose file did not exist, held no token, or was not in the manifest, so coverage could read 100% with nothing planted; such decoys are now reported as not planted and never as reached. A read that was refused or failed was recorded as a whole read; the trace format now marks a read of a missing file (`missing`), and other failures are not reads. A token added after the recorded read no longer counts as seen. Suggestions named live credential files to plant in; they now name a new file beside the one read. The converter no longer copies tool arguments, which can hold real secrets, into the trace. The demo report's figure went from 33.3% to 16.7% as a result.

Known limits:

- The Kubernetes planter was tested against a stand-in `kubectl`, not a cluster.
- The detect-secrets, trufflehog and GitHub allowlist forms were written from those tools' documented formats and not run against them. The GitHub form only takes effect from a committed file, which names the decoys' paths to anyone who can read the repository.
- The coverage report in the repository is on a synthetic trace set. No public trace set has been chosen. The converter for Claude Code transcripts has not been run on a real transcript.
- Coverage is meant for traces of wandering or hostile runs. High coverage on traces of ordinary work predicts false positives, not safety.
- Coverage judges file reads only. Shell commands, searches and other surfaces are reported as not evaluated.
- Planting inside `--root` checks the path and then writes; a directory swapped in between is not caught.

## 0.2.0 (release candidate)

Added:

- **Streaming matcher.** `Matcher::stream()` screens a body that arrives in pieces; the exact pass gives the same verdict however the body is split.
- **Hot reload.** `honeyhook-server --reload-secs <n>` picks up a changed tokens file without a restart. A file that fails to load leaves the old tokens in force.
- **Alerts.** One OCSF Detection Finding per refused or not-fully-screened request, to stdout, a file or a webhook (`--alerts`).
- **Signed manifests.** `honeyhook keygen` and `honeyhook sign`; servers check with `--manifest-key`.
- **Hashed manifests.** `honeyhook hash` writes a manifest with no token text; a server loaded from it finds the same tokens.
- **Gateway middleware** (`honeyhook-gateway`): a Tower layer that screens request bodies in front of any model vendor.
- **Envoy filter** (`honeyhook-envoy-filter`): an external-processing server for Envoy-based gateways.
- **MCP proxy** (`honeyhook-mcp-proxy`): screens what an MCP server returns over stdio and quarantines the session on a hit.
- **Python package** (`python/`): the same core as an extension module for CPython 3.11 and later. Not on PyPI.
- **Equivalence check**: the Python package and the Rust server give the same answer to every request of the benchmark corpus.
- **Gateway demo** (`demo/gateway`): an agent on an OpenAI-style model API behind a screening gateway.
- **Draft open spec** (`docs/spec`): manifest format and verdict protocol, with test vectors.

Changed:

- `Entry::token()` and `Hit::token()` return `Option`: a hashed registry has no token to give. **Breaking** for users of the core library.
- The matcher uses its fastest automaton up to 4 MiB of token text (was 64 KiB).

Known limits of this release:

- Hashed mode is slow above a few thousand tokens, cannot echo the token, needs tokens of 20 characters or more, and gives away each token's length and 20 bits about it.
- A signed manifest can be replaced by an older signed manifest.
- In Envoy's streamed body mode, earlier chunks reach the upstream before a later token is found.
- An agent that can reach the MCP proxy's state directory can release its own quarantine.
- The alert webhook is plain HTTP only.
- The Envoy filter has no TLS on its own listener. (The Tower middleware is given a registry by its host, which can verify a signed manifest with the core library.)
- The gateway demo has run only with a scripted stand-in for the model. The MCP proxy has run only against a fake server. The Envoy filter has run against Envoy v1.40.2 only.
- Nothing is published to crates.io or PyPI, and release archives are not signed while the repository is private.

### Fixed after review (since 0.2.0-rc.1)

Each enforcement point added in 0.2 was reviewed line by line. Fixed:

- **Gateway middleware:** a compressed body (`Content-Encoding`) was forwarded unscreened; it is now 415 or follows the policy. Many tiny or empty frames could hold memory far past the body limit and pin the executor. Request trailers are now screened.
- **Envoy filter:** a token in `x-request-id` reached the alert. A compressed body was passed as screened. An unknown body mode is now refused.
- **MCP proxy:** a server line the proxy's JSON parser rejected, but clients accept, was relayed with an escaped token in it; such lines are now withheld. An error could echo a token placed in a message id. Two shutdown hangs. `release` under `sudo` left the session quarantined while reporting success. A quarantined session could still send a tool call without an id.
- **Hashed manifests:** text built from the manifest's tags could force an HMAC every few bytes with no limit applying; the search now stops and reports the body as not fully screened. `honeyhook hash` could write a manifest that would not load (more than 8 token lengths).
- **Hook server:** a request id that holds a token is left out of the alert.
- **Python:** `Registry.load(path, public_key=...)` and `Registry.from_signed_manifest` check signed manifests.

Also since 0.2.0-rc.1: the option parsing, token loading, reloader and deny replies that three binaries each carried a copy of now live in one crate, `honeyhook-enforce`. With it the Envoy filter takes `--manifest-key`.

Still open from the review: the Envoy filter does not limit connections or concurrent scans (keep its port private); with duplicate JSON object members the MCP proxy scans the last one, and a client that reads the first would see the other; the secret key is not zeroised in memory.

## 0.1.0 (release candidate)

- Core library: token generator, registry and manifest, exact matcher, decoding passes (JSON, percent, base64, hex) with a decode budget.
- Hook server compatible with `anthropics/honeytokens`, passing its tests unchanged.
- `honeyhook` CLI: `generate` and `verify`.
- Evasion benchmark with a committed scoreboard, speed sweep, five-minute Docker demo.
