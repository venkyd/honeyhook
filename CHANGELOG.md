# Changelog

Pre-1.0: the library API and the command line may change between minor versions. The file formats (manifest, signature, placement file, trace) and the verdict protocol follow the versioning policy of the [open spec](docs/spec/README.md), which is at 1.1.

## Unreleased

An alert can now say who and what made the request, and carry labels of your own.

Added:

- **Caller context in alerts.** New optional members under `unmapped`, each written only when the request or the host supplies it:

  | Member | Meaning | Hook server | Gateway | Envoy filter | MCP proxy | Python |
  |---|---|---|---|---|---|---|
  | `actor_id` | The account that made the request | `actor.id` in the request body | `actor_header` | `--actor-header` | | `actor_id=` |
  | `source_application` | The product the request came through (`claude-code`, `claude-ai`, `cowork`) | `source.application` | `source_application_header` | `--source-application-header` | | `source_application=` |
  | `session_id` | The conversation or session | `session_id` | `session_header` | `--session-header` | | `session_id=` |
  | `model` | The model the request was going to | `model` | `model_header` | `--model-header` | | `model=` |
  | `agent_id` | Which agent, as the host names it | | `agent_header` | `--agent-header` | `--agent`, `HONEYHOOK_AGENT` | `agent_id=` |
  | `run_id` | One run of that agent | | `run_header` | `--run-header` | `--run`, `HONEYHOOK_RUN` | `run_id=` |
  | `task_id` | The task the run is for | | `task_header` | `--task-header` | `--task`, `HONEYHOOK_TASK` | `task_id=` |

  The gateway entries are methods of `ScreenLayer` that name a request header; the Envoy filter's options do the same. No header is named by default.
- **Labels in alerts.** `unmapped.labels` is an object of up to 16 string values, such as `{"env":"prod"}`. Set them with `--alert-label key=value` at the hook server, the Envoy filter and the MCP proxy, `ScreenLayer::alert_label` at the gateway, and `labels=` in Python. They can also come from the request: the string members of the hook request's `metadata` map, a header named with `ScreenLayer::alert_label_header` or `--alert-label-header key=header-name`. A label you set wins over one from the request, and is always written.
- **Core API.** `honeyhook_core::alert`: `AlertContext` (with `AlertContext::screened`, which screens what came from a request), `AlertLabels`, `AlertLabelError`, `Alert::to_ocsf_with_context`, `screen_context_value`, `context_value_fits`, `breaks_a_line_or_hides`, `label_key_fits`, and the limits `CONTEXT_VALUE_MAX_BYTES`, `MAX_LABELS`, `MAX_LABELS_OFFERED` and `LABEL_KEY_MAX_CHARS`. `honeyhook_enforce::add_alert_label` parses `--alert-label`. `honeyhook_gateway` re-exports `AlertLabelError`.
- **Python.** `ocsf_alert` takes the keyword arguments in the table and `labels=`. A verdict now remembers the matcher it came from, and `ocsf_alert` screens the caller context with it, so there is no matcher to pass and no wrong one to pass. `screen=False` turns the screening off for values the host configured itself; a value that holds a token is then written. [python/README.md](python/README.md) has the details.
- **Open spec 1.1.** The alert format gains these members ([docs/spec/alert-format.md](docs/spec/alert-format.md#caller-context)). The conformance suite has a new claim, `alert-context`, and 54 cases for it: 490 in all, and honeyhook passes them.

Changed:

- **Hook-server alerts now say who sent the request, with no option to set.** When the request body has `actor.id`, `source.application`, `session_id` or `model`, the alert carries `unmapped.actor_id`, `unmapped.source_application`, `unmapped.session_id` and `unmapped.model`; the string members of a non-empty `metadata` become `unmapped.labels`. There is no flag to turn this off. A consumer that ignores members it does not know is unaffected; one that compares whole events, or that must not store an account id, needs to know.
- **The hook server sends its verdict before it makes the alert.** The alert's `time` is still when the verdict was reached.
- **The gateway screens the request reference with the request's own matcher too**, not only with the matcher for every tenant. With a `MatcherSet` whose tenant matchers have tokens or passes the matcher for every tenant lacks, a reference in which only the tenant's matcher finds something is now left out of the alert, as it should have been.
- **Python `ocsf_alert` screens `request_reference` too.** It is scanned with the verdict's matcher and `metadata.correlation_uid` is left out if anything is found, as the Rust enforcement points do; `screen=False` writes it as given. A `request_reference` that is not valid UTF-8 (a lone surrogate) is now left out where it used to raise `UnicodeEncodeError`, and `uid` or `enforcement_point` in that state raises a `ValueError` that names only the argument. A call with a clean reference gives the output 0.3.0 gave.

Unchanged:

- **At the gateway, the Envoy filter, the MCP proxy and in the core, alerts with nothing configured are byte for byte what 0.3.0 wrote.**
- No existing member of the alert changed. `unmapped.session`, the MCP proxy's session name, is as it was, and is a different member from the new `unmapped.session_id`. No file format changed; every `version` is still `1`. A consumer of spec 1.0 reads the new events, since it ignores members it does not know.
- No existing public function, type or option changed. `Alert::to_ocsf` and `to_ocsf_with_verdict_reference` give the output they gave.
- A request that is allowed costs what it did, and no verdict waits for an alert. The hook server reads the caller's members out of the body only when it writes an alert, after the reply has been sent, on the thread that served the request. That takes microseconds when the members come before `messages`, about 20 ms for a 32 MiB body when they come after, and up to about 200 ms for the worst 64 MiB body a request can be made into.

To know:

- **These are claims, not authentication.** The alert repeats what the request or the host said. Claude Code asserts its own `session_id`; `source.application` is advisory; a gateway header is whatever the caller sent unless your front end overwrites it.
- **No email address is carried.** The hook request has the account's email address and honeyhook does not read it. There is no option for it.
- **No agent, run or task at the Claude hook server.** Claude's request does not carry them. Use `--alert-label` there, or supply them at the gateway, the MCP proxy or in Python.
- **Values are screened and bounded.** A value taken from a request is scanned with the request's matcher and passes, and left out if anything is found. The values that pass are then scanned once more joined together, and all left out if that finds anything, so that a token cut in pieces across two values is not written in pieces. A value is 1 to 256 bytes with no control character, line or paragraph separator, or invisible format character ([the list](docs/spec/alert-format.md#caller-context)); a longer one is left out, never cut short. A label key is 1 to 64 characters from `a-z`, `0-9`, `_`, `.` and `-`, and starts with a letter or a digit. A label that breaks a rule is dropped when it came from a request, and stops the program at start when you set it.
- **With small decode limits a clean value can be left out.** A value that looks like base64 or hex, or several values joined, can exceed the decode budget when screened, and anything but an allow leaves it out.
- **An option that needs a value does not take the next option for one.** `--agent --dry-run` is refused at start; so are the Envoy filter's `--*-header` options given another option as the header name.

## 0.3.0

The first published release: the eight crates are on crates.io and the Python package is on PyPI.

Since the release candidate `v0.3.0-rc.1`:

- The hook defaults to a three-second decoding budget and accepts an optional server-side verdict deadline.
- Optional audit references join Claude Activity Feed denials to OCSF findings.
- Each alert destination has an independent delivery queue. The hook reports cumulative delivery, drop, and failure counts.
- The benchmark reports matches, incomplete screens, and errors. The design page diagrams the path from token management to verdict and alert delivery.
- The planning document at the repository root is replaced by `docs/ROADMAP.md` (what is built and what is planned) and `docs/DECISIONS.md` (why things are the way they are). `docs/DESIGN.md` now covers 0.3.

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

- The repository is public. Release archives built from now on carry signed build provenance (`gh attestation verify`).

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
