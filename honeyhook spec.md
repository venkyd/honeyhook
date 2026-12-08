# Honeytoken Rust library: spec

2026-12-07 · Dan

## Summary

This spec defines an open-source Rust library that stops AI agents when they read a planted decoy secret (a honeytoken). It extends the idea in Anthropic's `anthropics/honeytokens` reference server to any model vendor, adds token lifecycle management, and ships a public benchmark for measuring detectors.

**Decision: build it, narrowly.** Planting decoys and alerting on use is a crowded space. Blocking on read across any model, with a managed lifecycle and a way to measure coverage, is open.

**v1 scope**

"v1" means the sum of releases v0.1 to v0.3 in the roadmap. "Public launch" means the v0.1 release.

- One core crate: generator, registry, encoding-aware matcher, verdict.

- Four components on top: hook server, gateway layer, MCP proxy, coverage CLI.

- One evasion benchmark with a public scoreboard.

**Out of v1:** decoy network services, callback infrastructure, and live cloud canary keys. Existing tools already do these well.

Project name: **honeyhook**. Availability on crates.io, PyPI and GitHub is still to be confirmed.

## Prior art and gaps

Findings from a web search on 7 Dec 2026. Absence from this list means not found, not proven absent.

| Project                                | Language   | What it does                                                     | Where it stops                                                                                    |
|----------------------------------------|------------|------------------------------------------------------------------|---------------------------------------------------------------------------------------------------|
| `anthropics/honeytokens`               | Rust       | Denies Claude requests whose transcript contains a planted token | Claude inference hooks only; about 400 lines; unmaintained; exact match; restart to change tokens |
| `canarytrap`                           | Rust       | In-app canary values that emit events through instrumented APIs  | Early, unstable API; no agent or model path                                                       |
| `agent-canary`, `canaryhook`, Deadfall | Python, Go | Plant fake keys in a coding-agent workspace and alert            | Workstation scope, mostly alert-only                                                              |
| `honeytokens-as-code`                  | Node       | MCP server, skill and CLI for planting AWS canary keys           | Fires on use of the key, not on read                                                              |
| `llm-tripwire`                         | Python     | Finds canaries in output after base64, hex, URL, ROT13, reversal | Scans logs after the fact                                                                         |
| HoneyMCP                               | Python     | Decoy tools inside an MCP server                                 | Tool-call trap only                                                                               |
| Canarytokens, ggcanary, Tracebit       | Various    | Classic decoy credentials with callback alerts                   | Not agent-aware; needs the token to be used                                                       |

The upstream row was checked on 7 Dec 2026 against commit `0d5f487` (version 0.2.0). Its README says "Reference implementation. Not maintained and not accepting contributions"; the server is one file of 427 lines plus tests; and the speed figure quoted under Evals and speed comes from that README.

**Benchmarks found**

- `rag-canary` ships a small fixture set and states that encoded exfiltration evades it.

- HoneyShield is a research evaluation of canary enforcement at tool-call boundaries, including base64-aware transforms.

- `pipelock` added an internal canary benchmark for multi-layer encodings.

- `open-siren-anthropic` is an open sandbox-escape harness modelled on Anthropic's internal Siren evaluation.

- No shared corpus with a cross-detector scoreboard was found.

**Gaps this project fills**

1.  Block-on-read for models other than Claude, at the gateway and tool layer.

2.  Encoding-robust matching that runs inline at high throughput.

3.  Token lifecycle: generation, placement manifest, rotation, hot reload, non-plaintext registry.

4.  Placement coverage testing against recorded agent runs.

5.  Enterprise plumbing: OCSF events, per-tenant token sets, scanner allowlist export.

6.  A shared benchmark that compares detectors on the same inputs.

## Goals and non-goals

**Goals**

- Stop an agent at the moment a honeytoken enters its context, for any model vendor.

- Stay deterministic: no model in the detection path, near-zero false positives.

- Match upstream throughput in exact-only mode, so extra detection is optional cost.

- Be a drop-in replacement for the upstream hook server: the same wire contract, and upstream's token configuration accepted as input alongside the manifest.

- Make placement measurable: report where tokens would have been missed.

- Emit alerts in a standard schema (OCSF), starting in v0.2.

**Non-goals**

- Detecting paraphrased or semantically transformed secrets. String matching cannot do this, and the docs will say so.

- Hosting decoy services or callback endpoints.

- Replacing sandboxing, egress controls or permission systems. This is one layer among several.

- Detecting real secrets. That is a secret scanner's job.

## Architecture

```mermaid
flowchart TB
  subgraph plant["Plant surfaces: where decoys live"]
    files["Files and repos"]
    secrets["Secret stores"]
    data["Data and RAG"]
  end
  core["Core crate<br/>Generator, registry, encoding-aware matcher, verdict"]
  subgraph enforce["Enforcement points: where reads get caught"]
    hook["Hook server<br/>Claude hooks"]
    gw["Gateway layer<br/>Any model vendor"]
    mcp["MCP proxy<br/>Scans tool results"]
    cov["Coverage CLI<br/>Replays agent runs"]
  end
  alerts["OCSF alert events to the SIEM"]
  core -- "plants and rotates" --> plant
  enforce -- "allow or deny?" --> core
  enforce -- "on deny" --> alerts
```

*Architecture: 3 plant surfaces, 1 core, 4 components, 1 alert sink.*

The core crate is the only place that knows tokens. Planters use it to write decoys into the three surfaces. Each enforcement point hands it a request body or tool result and gets back allow or deny. Every deny produces one alert event. The coverage CLI is the exception among the four components: it does not enforce, it replays recorded runs to show where enforcement would have fired.

**Request path at an enforcement point**

1.  A request or tool result arrives.

2.  The matcher scans it: exact pass first, then any enabled decoding passes.

3.  No match: the request continues unchanged.

4.  Match: the request is refused, the agent receives an error, and an alert is emitted.

## Core crate

The core has no network code, no async runtime and no file watching, so it embeds anywhere: a server, a proxy filter, a Python process, a WASM sandbox. It parses a manifest from bytes the host gives it. Reading files and noticing changes is the host component's job.

**Generator**

- Produces random tokens of 8 to 256 printable ASCII characters, the same constraints upstream enforces, so tokens survive JSON without escaping.

- Offers format-matched shapes (API-key-like, JWT-like, hostname-safe) so a decoy looks plausible where it is planted.

- Supports a fixed-length mode. Fixed length is what makes a hashed registry possible.

- As built: the random part is letters and digits only, drawn without bias, 32 characters by default. An optional prefix makes a token look like the key that belongs where it is planted; the prefix does not count towards the entropy floor. The JWT-like and hostname-safe shapes are not built yet.

- The core has no randomness of its own. The caller passes in a random source, and the CLI passes the operating system's.

- Entropy floor: generated tokens carry at least 16 random characters (about 95 bits). Upstream's 8-character minimum is accepted on import for compatibility, with a warning. At 100,000 tokens and a 64 MB body, 8-character tokens give roughly one false hit per 1,000 requests on random printable data, and more with case folding or base64-heavy bodies.

**Registry**

- Holds token sets per tenant, each token with an id, a state and an expiry. It does not hold placements; those live in a separate restricted file (see Token lifecycle and placement).

- Loads from a signed registry manifest. The host component watches the file and hands new bytes to the core, which builds a new registry and swaps it in atomically. No restart.

- Tenant resolution: each enforcement point maps a request to a tenant from its own config (hook server: the endpoint path or signing secret; gateway: a route or header; MCP proxy: one tenant per proxy instance). A request that maps to no tenant is checked against every tenant's set.

- Hashed mode: for fixed-length tokens, stores keyed hashes and checks candidate windows with a rolling hash, so the server never holds plaintext tokens. Plaintext mode remains for variable-length tokens. As built in v0.2: see the v0.2 implementation plan, milestone 4.

**Matcher**

- Exact pass: multi-pattern search over the raw bytes in one scan. This is the upstream-equivalent path.

- Decoding passes, each optional. The list is ordered by how often the encoding occurs naturally in agent traffic, not by what an evading agent could do (see Threat model):

  - JSON string unescaping, because every request body is JSON and tool results are often JSON nested in JSON.

  - Base64, standard and URL-safe (Kubernetes Secrets, attachments, JWT segments).

  - Hex: contiguous, space-separated, colon-separated and line-wrapped digits (`xxd -p`, byte lists, fingerprints). Dump layouts that add an offset column and an ASCII column (plain `xxd`, `hexdump -C`) are not decoded in v0.1.

  - Percent-encoding (query strings, form bodies).

  - Reversal, separator stripping and case folding: lower priority, off by default.

- Nested decoding up to a configured depth, with a hard budget per request on bytes decoded and on time spent, so a crafted body cannot stall the matcher or overrun the caller's timeout. As built: two layers and 256 MiB by default, and no time limit unless the host sets one, because the core has no clock on every target.

- Base64 and hex runs are decoded at every alignment (four for base64, two for hex), so a token is found when the run's true start is ambiguous, for example when a path or an identifier runs straight into the encoded data.

- The exact pass over the raw body always runs to completion first. A token present byte for byte is denied whatever the budget.

- Budget exhaustion is a third outcome, not a silent allow. Otherwise junk padding placed ahead of a token would be an evasion. The enforcement point applies its fail-open or fail-closed setting, and an alert is emitted either way.

- Streaming (v0.2, with the gateway): accepts chunks and carries state across chunk boundaries, so a token split across two network reads is still found. The hook server receives whole bodies and does not need it. As built: `Matcher::stream` returns a `StreamScanner`; see the v0.2 implementation plan for its window rule.

- A matcher is compiled from one registry snapshot. On reload the host compiles a new matcher and swaps it in; scans in flight finish on the old one.

**Verdict**

- Returns allow, deny with the token id and the pass that matched, or budget-exceeded. A deny from the exact pass also carries the byte offset; after decoding, positions no longer map onto the body.

- Echoing the token text in the deny reason is on by default at the hook server, as upstream does, so a blocked subagent's error also blocks its parent. It can be turned off. This is the one place token text leaves the matcher: alerts, logs and metrics carry token ids only.

**API sketch**

``` rust
// The host reads the file; the core only parses bytes.
let registry = Registry::from_manifest(&manifest_bytes)?;
// The matcher owns a compiled snapshot, so the host can swap in a new one on reload.
let matcher = Matcher::for_registry(&registry)?
    .with_passes(Passes::JSON | Passes::BASE64 | Passes::HEX);
match matcher.scan(body) {
    Verdict::Allow => forward(body),
    Verdict::Deny(hit) => block(hit.token_id(), hit.pass()),
    Verdict::BudgetExceeded => apply_fail_policy(),
}
```

## Components

**Hook server**

- A fork of the upstream server with the same wire contract: Standard Webhooks signature check on every request, `{"action":"allow"}` or a deny with a reason.

- Accepts upstream's token configuration unchanged, so an existing deployment can switch binaries without rewriting config. That configuration is a plain tokens file (one token per line, `#` comments), the `HONEYTOKENS_SECRET` and `HONEYTOKENS_THREADS` environment variables, the `--no-echo-token` flag and an optional listen address. Tokens loaded this way get the ids `canary-1`, `canary-2` and so on, which is what upstream returns as `reference_id`.

- Adds dry-run mode, hot reload, the hashed registry, decoding passes, OCSF alert output and a metrics endpoint.

- Keeps upstream's deployment model: plain HTTP behind a TLS proxy that allows only the caller's address range.

**Gateway layer**

- The same check for any model vendor, placed where requests already pass.

- Ships as a Tower middleware for Rust services and as an Envoy external-processing filter for everything else.

- Scans the request body before it reaches the model. Response scanning is not in v1; it is listed under outbound scanning in the enhancements.

**MCP proxy**

- Sits between an agent and its MCP servers and scans each tool result before the agent sees it.

- Catches a token one step earlier than the model call, and names the tool that surfaced it.

- On a hit it returns an error to the agent, raises an alert, and quarantines the session: every later tool call through the proxy for that session is refused until a person releases it.

- Quarantine is required, not optional. The hook server stops a session because the token stays in the transcript. The proxy withholds the token, so without quarantine the agent would simply continue, and could use the errors to learn which locations are decoys.

**Coverage CLI**

- Replays recorded agent runs against the placement file and reports where a token would, or would not, have reached the model.

- v1 scope: file reads identified by path. The recorded runs had no tokens planted, so the CLI can only judge reads it can map to a location; arbitrary shell commands, database queries and API calls are reported as "not evaluated", not as hits or misses. It also cannot model how the agent would have behaved after seeing a token.

- Input is a trace schema defined in the open spec: one record per tool call with the tool, its arguments, and the paths read.

- Classification is assisted, not automatic. The CLI labels what the trace proves (a location was read and no token was planted there; a listing was truncated before a token). Categories that depend on intent, such as Anthropic's "target path already known", are left for a reviewer to assign.

- Suggests placements for the misses it can explain.

- Can consume traces from an open harness such as `open-siren-anthropic`, or from an organisation's own agent logs.

- As built in v0.3: `honeyhook coverage`, reading the trace format in `docs/spec/trace-format.md`. Each placement ends as reached, truncated, partial, listed, near miss, never approached or not evaluated. `--manifest` lets it find where a token sits in its file, to judge partial reads; `--recorded-root` re-bases traces recorded on another machine. The committed report (`demo/coverage/`) is on a synthetic trace set, so the exit criterion "coverage report on a public trace set" is not yet met.

**Alert sink (shared by all four)**

- One event per deny, in OCSF, with tenant, token id, placement, matching pass, enforcement point and a request reference.

- Outputs: stdout JSON, file, webhook. No message-bus dependency in v1. As built in v0.2: see the v0.2 implementation plan, milestone 3, for the event shape and the webhook's limits.

## Python support

The project releases for both Rust and Python from one implementation. The Python package is a thin wrapper around the Rust core, not a second matcher.

**Why one implementation**

- Both languages give identical detection results and the same scan speed.

- A detection bug is fixed once. Two matchers that disagree on an encoded token would mean one is silently missing detections.

**Three ways a Python program uses it**

| Route          | How                                                                                            | Code change in the Python app |
|----------------|------------------------------------------------------------------------------------------------|-------------------------------|
| Python package | `pip install`, then `import`; the Rust core is compiled inside the wheel with PyO3 and maturin | A few lines                   |
| Sidecar        | The hook server, gateway filter or MCP proxy runs as its own process in the request path       | None                          |
| CLI            | The binary is called from a script or pipeline                                                 | A subprocess call             |

**Package requirements**

- Prebuilt wheels for Linux, macOS and Windows, so no Rust toolchain is needed to install.

- The scan releases the GIL, so other threads keep working during a large scan.

- Type stubs and a Python docs page with examples.

- The same version number as the crates, released from the same CI run.

**API sketch**

``` python
from honeyhook import Registry, Matcher

matcher = Matcher(Registry.load("tokens.manifest"), passes=["exact", "base64", "hex"])

verdict = matcher.scan(request_body)
if verdict.denied:
    raise BlockedRequest(verdict.token_id)
```

**Where it plugs in**

- ASGI middleware in a Python gateway.

- An agent framework's pre-model and post-tool callbacks.

- Middleware in a Python MCP server.

**Equivalence check**

The benchmark runs the Rust and Python entry points over the same corpus and must report identical recall and false-positive figures. That result is published as the proof the two releases are equivalent.

**Timing**

Rust ships first in v0.1 so the core API can settle. The Python package follows in v0.2.

## Token lifecycle and placement

**Manifest**

Two files, joined by token id, because a list of placements is a map of every tripwire even when the tokens are hashed.

- Registry manifest: what enforcement points load. Each entry holds a token id, a tenant, a state, created and expiry dates, and either the token or its keyed hash. No placements. In hashed mode it is safe to keep in git.

- Placement file: what the CLI and planters use. Each entry holds a token id and its placement (surface and location). It is kept in a restricted store, never in a repository agents can read, and never shipped to a server.

As built in v0.1, both files are JSON with a `version` field and are written readable by their owner only. A placement entry is `{"id", "surface", "location"}`; only the `file` surface is verified so far, and a relative location is relative to the placement file. Planting was manual until v0.3.

As built in v0.3: a placement entry may also carry `key`, `format` (`value`, `key-name` or `raw`), `value`, and three commands given as argument lists, `command`, `check` and `remove`. Three surfaces are planted and verified: `file`, `kubernetes` (location `<namespace>/<secret>`, through `kubectl`) and `command` (the user's program gets the token on its standard input, never in its arguments or environment). A rotated token's id is `<id>-r2`, `-r3` and so on. Each plant, rotation, retirement and revocation is one JSON line in `<placement file>.log`. The lifecycle commands refuse a hashed manifest (work on the plaintext one and hash again) and refuse to leave a stale signature (pass `--key` to re-sign). The allowlist is path-based for all four scanners; the detect-secrets form adds unkeyed SHA-1 hashes.

The registry manifest is signed, and the server refuses an unsigned or altered one. Still to decide: the signature scheme, where the verification key lives, and how the hash key reaches the servers (see Decisions needed).

**Lifecycle**

1.  Generate: the CLI creates tokens and manifest entries.

2.  Plant: a planter writes each token to its location.

3.  Verify: the CLI checks each token is still where the manifest says, and reports drift.

4.  Rotate: a new token replaces an old one at a location. Rotation is triggered by a leak (a token copied into a ticket, log or chat), not by a schedule. Decoys guard nothing, so age alone is no reason to replace them. Scheduled rotation is available for sites that want fresh datestamps.

5.  Retire: the placement is removed, but the token stays in the registry and still matches, because copies persist in git history, backups and caches. This is the default end state.

6.  Revoke: the token is removed from the registry at once. Used for a leaked token, so legitimate sessions that meet the leaked copy are not blocked.

Expiry is never silent. The server emits a warning event ahead of each expiry date, and an expired token moves to retired, not out of the registry.

As built in v0.3: the warning is a log line, not an OCSF alert, written once per day for each active token inside the window (`--expiry-warning-days`, default 30) and for each expired one. An expired token stays in the registry and stays matched, as a retired one does. No enforcement point rewrites the manifest: a person records the change with `honeyhook retire` or `rotate`, and `honeyhook status` lists what is due.

**Plant surfaces in v1**

| Surface         | Examples                                                        | Planter                                       |
|-----------------|-----------------------------------------------------------------|-----------------------------------------------|
| Files and repos | `.env` files, dotfiles, unshared directories                    | Filesystem planter                            |
| Secret stores   | Empty keys in a Kubernetes Secret, a cloud secret manager entry | Kubernetes and secret-manager planters        |
| Data and RAG    | A row in a table, a page in a wiki, a node in a graph           | Generic template; the user supplies the write |

**Placement rules, from Anthropic's findings**

- Use several tokens per location with different starting characters and datestamps, so sorted or truncated listings still show one.

- Keep tokens short enough not to be truncated in listings.

- Put tokens in key names as well as values, because many tools list keys without values.

**Scanner allowlist**

The CLI exports an allowlist in the form each common secret scanner accepts (a path, a finding fingerprint or an unkeyed hash, depending on the scanner), so decoys do not raise findings in CI. The registry's keyed hashes are not usable for this.

An allowlist identifies the decoys, so it is generated in the CI job at scan time from the restricted placement file and is not committed to the repository.

**Agent skill**

A thin skill wraps the CLI so a coding agent can plant, verify and rotate tokens on request. The skill holds no logic of its own.

The agent must never see token text, or its own session is blocked. The CLI therefore prints token ids only, writes tokens to their locations itself, and the skill instructs the agent not to read back planted locations.

## Evasion benchmark

A public corpus and harness that scores any honeytoken detector on the same inputs. It is built to stand alone, and from the v0.1 release it lives in its own repo, honeytoken-evasion-bench, so other projects can adopt it without adopting honeyhook.

**Pipeline**

1.  Seed tokens: for tiers 0 to 3, generated from a seed at run time. No fixed list is committed, so a detector cannot memorise answers. Tier 4 is the exception: it uses a small fixed token set, committed together with its paraphrases.

2.  Transforms: each token is rewritten by a catalogue of transforms, grouped in tiers.

3.  Carriers: each result is embedded in a transcript shaped like real traffic.

4.  Detectors: the harness runs every detector over the corpus.

5.  Scoreboard: results are published as a table and a chart. Until the repositories are public, the scoreboard is the committed `bench/results/latest/SCOREBOARD.md`; CI regenerates it and fails if the committed copy is out of date.

**Transform tiers**

| Tier | Covers     | Examples                                                                                 |
|------|------------|------------------------------------------------------------------------------------------|
| 0    | Verbatim   | Token as planted                                                                         |
| 1    | Encodings  | Base64, hex, URL-encoded, JSON unicode escapes, reversed                                 |
| 2    | Structural | Split across lines, messages or tool calls; separators inserted; case changed; truncated |
| 3    | Nested     | Double encoding; compressed then encoded                                                 |
| 4    | Semantic   | Paraphrased or spelled out by a model                                                    |

Tier 4 is beyond any string matcher. It is included and reported as a known limit.

As built in v0.3 (corpus 0.2.0): tier 3 has 18 transforms. Tier 4 has 8 fixed tokens with 13 variants each, nine made by script and four written by a model, all committed in `bench/tier4.json`; no person has reviewed the model-written ones. Tier 4 tokens are given to every detector, a verbatim control shows they were loaded, and harmless strings spelled out the same way join the negative set. Tier 4 is scored apart and reaches no recall figure.

**Ground truth**

- The scoring unit is one request. A case is positive if the whole token, in some transform, is present in that request.

- A token split across separate requests is not visible to a per-request detector. Those cases are labelled session-level and reported in their own column, outside tier 2 recall.

- A truncated token is not a whole token. Truncation cases are reported separately as information and do not count towards recall, because rewarding prefix matches would reward false positives.

**Independence from honeyhook's matcher**

- The transform catalogue is not the matcher's decoder list. Transforms are drawn from encodings observed in real agent traffic and from outside submissions, and the catalogue deliberately includes transforms honeyhook does not decode.

- Recall is reported per transform as well as per tier, so a tier average cannot hide a miss.

**Carriers**

- Shapes: a model API request body, an MCP tool result, shell output.

- Sizes: from a few KB to tens of MB.

- Negative set: clean transcripts full of lookalikes (real base64 blobs, UUIDs, hashes). Without it, a detector that denies everything scores perfectly.

**Detector adapter**

Two contracts, because a process started per transcript cannot give meaningful speed numbers.

- Correctness, as built: an adapter is a program started once with the path of the token list. It prints `ready`, then reads request file paths from stdin, one per line, and prints `allow`, `deny` or `error` for each. One long-lived process lets a server detector start once, and passing paths keeps binary request bodies out of the protocol.

- Speed: the detector runs as a long-lived process loaded with the same token list, and the harness sends it transcripts over its native interface (HTTP for a server, an in-process call for a library).

Both honeyhook and upstream are tested through their real interface: one shared adapter starts the server binary, then signs and posts each request as Anthropic would. A third, twenty-line reference adapter is the example to copy.

Adapters ship for honeyhook and for the upstream server, each pinned to an exact version. Others submit an adapter by pull request.

**Metrics**

- Recall per tier.

- False-positive rate on the negative set.

- Throughput in MB/s, median and p99 latency, peak memory.

**Infrastructure**

| Need                 | What to use                                | Cost                   |
|----------------------|--------------------------------------------|------------------------|
| Code and generator   | One public GitHub repo                     | Free                   |
| Running correctness  | GitHub Actions, standard runner            | Free for public repos  |
| Scoreboard page      | GitHub Pages, rebuilt on merge             | Free                   |
| Detectors under test | Docker containers started by the harness   | Free                   |
| Stable speed numbers | One fixed machine, spec stated on the page | A laptop or a small VM |

Tiers 0 to 3 are deterministic and need no model calls. Tier 4 needs a model once to generate paraphrases; that set is committed.

**Fairness rules**

- Publish honeyhook's own misses.

- Let other maintainers correct their adapters.

- Version the corpus, and regenerate from a new seed each release so results cannot be overfitted. Within a release cycle the seeds are pinned, so pull-request gates compare like with like.

## Evals and speed

**Against upstream and other tools**

- Pin everything: the same corpus seed, the same adapter contract, an exact commit or version per detector.

- Test upstream through its real interface. It accepts only signed HTTP requests, so its adapter signs and posts each transcript.

- Report recall per tier, always next to the false-positive rate.

- Expectation to verify, not a result: upstream matches exact strings, so it should catch tier 0 and miss most of tiers 1 to 3.

**Speed method**

1.  Reproduce upstream's published figure first: about 15 ms for a signed 4 MB transcript with 16 tokens on one connection, roughly 250 to 300 MB/s. If the harness cannot get close on similar hardware, fix the harness.

2.  Measure two layers and never mix them: the in-process matcher with `criterion`, and end-to-end HTTP with a load tool.

3.  Sweep body size (4 KB, 4 MB, 32 MB), token count (16, 1,000, 100,000) and concurrency (1, 16, 64). The largest body is 32 MB end to end because both servers refuse bodies over 64 MiB; the in-process benchmark goes to 64 MB.

4.  Record throughput, median latency, p99 latency and peak memory.

5.  Control noise: release builds, warm-up, one fixed machine, at least ten runs, median and spread reported.

As built in v0.1: `bench/speed.py` is the end-to-end load tool (Python standard library, raw sockets, requests signed before the clock starts) and `crates/core/benches/scan.rs` is the `criterion` benchmark. Results are committed in `bench/results/latest/SPEED.md` and `crates/core/benches/RESULTS.md`. The matcher builds the same full DFA as upstream up to 4 MiB of token text, which covers 100,000 tokens of 32 characters, and a compact automaton above that. The recall-against-throughput chart is not built yet; the two tables stand in for it.

**What to publish**

- A scatter chart of recall against throughput, one point per detector and mode. Decoding costs speed, so this trade-off is the comparison.

- An exact-only mode of honeyhook measured against upstream. Matching its speed shows the extra detection is optional cost.

| Detector  | Mode       | Tier 0 | Tier 1 | Tier 2 | Tier 3 | False positives | MB/s | p99 |
|-----------|------------|--------|--------|--------|--------|-----------------|------|-----|
| Upstream  | exact      |        |        |        |        |                 |      |     |
| honeyhook | exact-only |        |        |        |        |                 |      |     |
| honeyhook | decoding   |        |        |        |        |                 |      |     |

The table is a template. The harness fills it; no figures exist yet.

**Against earlier versions of honeyhook**

- Evals gate: a pull request fails if recall on any tier drops or false positives rise, measured on the seeds pinned for the current release cycle.

- Speed gate: a saved `criterion` baseline per release; fail on a slowdown beyond a set threshold.

- History: one results file per release. When the corpus is regenerated for a release, the previous release is rerun on the new corpus, so each step in the trend compares two versions on the same inputs.

## Enterprise integration

The design rule is that honeyhook plugs into systems an enterprise already runs and adds no new platform to operate.

| Existing system                | How honeyhook connects                               | What changes for that team                             |
|--------------------------------|------------------------------------------------------|--------------------------------------------------------|
| LLM gateway or API proxy       | Tower middleware or Envoy filter in the request path | One filter added to existing config                    |
| Claude Enterprise              | Hook server registered as an inference hook          | One webhook URL                                        |
| Agent platform and MCP servers | MCP proxy in front of tool servers                   | Tool endpoint points at the proxy                      |
| SIEM and SOC                   | OCSF events over file, stdout or webhook             | A new event class, no custom parser                    |
| Secret manager and Kubernetes  | Planters write decoys through existing APIs          | Decoy entries appear, clearly labelled in the manifest |
| CI and secret scanning         | Allowlist export for decoy hashes                    | No false findings from decoys                          |
| Infrastructure as code         | Hashed registry manifest lives in git; the placement file stays in the pipeline's secret store; planting runs in the pipeline | Reviewed like any other change                         |
| Observability                  | Metrics endpoint for request counts, denies, latency | Standard scrape target                                 |

**Deployment properties**

- Single static binary and a container image. No database.

- Runs fully offline; no outbound calls.

- Per-tenant token sets, so one deployment serves many teams without one team's decoys blocking another's traffic.

- Fail-open or fail-closed is a per-enforcement-point setting, stated explicitly in config. It governs errors, timeouts and an exceeded decode budget.

- Dry-run mode logs would-be denies without blocking, for a safe rollout.

**Rollout path**

1.  Dry-run at the first enforcement point (the hook server in v0.1, the gateway from v0.2) to confirm zero false positives on real traffic.

2.  Plant tokens in one environment and run the coverage CLI.

3.  Turn on enforcement for one agent platform.

4.  Extend to the tool layer and further tenants.

## Threat model

**Adversary assumption**

The agent does not know which secrets are decoys, and is not trying to hide what it reads from a detector. It is misdirected, injected or over-reaching, and it reads things the ordinary way.

An agent that knows honeytokens are in use and sets out to evade them will succeed: it can read a file four characters at a time, or pipe it through any transform the matcher does not undo. Decoding passes are therefore not an arms race against evasion. They exist because ordinary tools encode what they return: Kubernetes Secrets come back in base64, dumps come back in hex, URLs are percent-encoded, JSON is nested in JSON.

**What it defends against**

- An agent, misdirected or misaligned, reading outside its intended scope.

- Prompt injection that sends an agent to harvest credentials.

- A subagent that tries to route around a block; the echoed token blocks the parent too.

**What it does not defend against**

- An agent that already knows its target and never probes.

- Reads that never surface a token, because of truncation or a service that does not list secrets.

- An agent that knows decoys are present and deliberately transforms or fragments what it reads.

- Semantic transformation of a token before it reaches a model.

- An attacker who is not using a governed model at all.

**Protecting the tool itself**

- The registry is a list of every tripwire, so it is a high-value target. Hashed mode keeps plaintext off the server, and the placement file, which says where each tripwire is, never reaches a server or a repository.

- The registry manifest is signed; planting and rotation are logged.

- Decoding is bounded per request in bytes and time, and an exceeded budget is an explicit outcome with an alert, not an allow.

- Tool-layer blocks quarantine the session, so deny errors cannot be used to map decoys.

- The hook server verifies a signature on every request and should sit behind an address allowlist.

- Deny messages can omit the token so it is not shown to an end user.

- Supply chain: minimal dependencies, `cargo-deny` and `cargo-audit` in CI, signed releases, SBOM.

## Open source packaging

**Open spec, as well as open code**

The project publishes its formats as a versioned, vendor-neutral specification, separate from the implementation:

- Token manifest schema.

- Verdict protocol: request, allow, deny, and the deny fields.

- OCSF mapping for the alert event.

- A conformance test suite any implementation can run.

If other gateways implement the spec, the project stays the reference even when vendors add native support. Upstream's wire format already rests on an open standard for signing (Standard Webhooks) and a simple allow or deny reply; honeyhook stays compatible with it and documents the additions. Whether Anthropic's inference hooks are themselves a formally open specification has not been confirmed here.

**Licensing**

- Code: Apache-2.0, the same as upstream. It carries a patent grant.

- Spec and docs: a permissive documentation licence such as CC BY 4.0.

- A NOTICE file credits the upstream server the hook server forks.

**Repository layout**

| Path               | Contents                                     |
|--------------------|----------------------------------------------|
| `crates/core`      | Generator, registry, matcher, verdict        |
| `crates/server`    | Hook server                                  |
| `crates/gateway`   | Tower middleware, Envoy filter               |
| `crates/mcp-proxy` | MCP proxy                                    |
| `crates/cli`       | Generate, plant, verify, rotate, coverage    |
| `bindings/`        | Python and WASM                              |
| `spec/`            | The open specification and conformance tests |
| `skill/`           | The agent skill                              |

During v0.1 development the benchmark sits in a bench/ folder in this repo, with no code dependency on the library. It moves to its own repository, honeytoken-evasion-bench, at the v0.1 release, so the public scoreboard URL never has to move.

**Trust signals**

- A written threat model that states what is not caught.

- `SECURITY.md` with a disclosure process.

- Fuzzing on the matcher and decoders.

- `cargo-deny` and `cargo-audit` in CI.

- Signed releases with an SBOM.

- A stated minimum supported Rust version.

**Distribution**

- crates.io for the core and adapters.

- A container image and a Helm chart for the server and proxy.

- A PyPI package with prebuilt wheels in v0.2; WASM bindings later.

**First-run experience**

One `docker compose up` that starts a sandboxed agent, plants a token, and shows the request being blocked, in under five minutes.

**Name**

The project name is honeyhook, chosen to be distinct from `honeytokens` and so avoid confusion with Anthropic's repository. Confirm it is free on crates.io, PyPI and GitHub, and check trademarks, before the first commit.

## Roadmap

| Release | Contents                                                                                                                                                 | Exit criteria                                                                                                                                                                                       |
|---------|----------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| v0.1    | Core crate, hook server with dry-run mode, CLI generate and verify, benchmark tiers 0 to 2 in its own repo                                                                                 | Drop-in for upstream; exact-only speed within noise of upstream; published scoreboard with two detectors                                                                                            |
| v0.2    | Gateway layer, streaming matcher, MCP proxy with session quarantine, Python package on PyPI, OCSF alerts, hot reload, hashed registry, draft open spec (manifest and verdict protocol)                                                 | One end-to-end demo with a non-Claude model; zero false positives on the negative set; Python and Rust score identically on the benchmark                                                           |
| v0.3    | Coverage CLI, planters, rotation, scanner allowlist, benchmark tiers 3 and 4, open spec 1.0 | Coverage report on a public trace set; conformance suite passes |
| v0.4    | CI scope tests, compliance evidence pack, evasion challenge | Scope tests run in a sample CI pipeline; first evidence report generated; challenge open with accepted bypasses feeding the corpus |

**Enhancements after v0.3**

- Per-placement attribution: a unique token per location, so a deny names the exact place that was read.

- Outbound scanning: check tool-call arguments and model responses as well as inputs, to catch a token on its way out.

- Session quarantine at the gateway and hook server, extending what the MCP proxy does from v0.2.

- Graded response: block on exact matches; alert-only on deeply decoded matches until their false-positive rate is known.

- Fire drills: a scheduled synthetic read that proves the whole path, from plant to alert, still works.

- Tamper alerts: raise an event when a planted token is removed or changed.

- Placement recommender: turn coverage misses into suggested new placements.

- Agent-harness hooks: adapters for the pre-tool hooks that coding agents expose.

- Hostname and network decoys, once the string-matching layers are stable.

- A dashboard template for the metrics endpoint.

**Planned for v0.4**

These three were moved out of v0.3 to keep that release within one maintainer's reach.

| Item                     | What it is                                                                                                                      | Audience it opens       |
|--------------------------|---------------------------------------------------------------------------------------------------------------------------------|-------------------------|
| CI scope tests           | A pytest plugin and GitHub Action that run an agent on its normal tasks with decoys planted, and fail the build if it reads one | Agent developers        |
| Compliance evidence pack | A generated report of tokens planted, coverage percentage, fire drills passed and denies, mapped to control frameworks          | Auditors and risk teams |
| Evasion challenge        | A public contest to get a token past the detector; accepted bypasses join the benchmark corpus                                  | The security community  |

**Further ideas, unscheduled**

- Kubernetes operator that injects and rotates decoy keys per namespace.

- Terraform provider for declaring decoys as infrastructure code.

- Data-copy tracing: a unique token per shared copy of a dataset or document.

- Paste protection: the gateway check blocks marked internal documents from being pasted into an AI assistant.

- Red-team oracle mode: a tripped token as the pass or fail signal in prompt-injection tests.

- Agent scope scorecard: how often popular agents wander into decoys on standard tasks, with a right of reply for vendors.

- Annual containment report built from benchmark and coverage findings.

- Coding-agent plugin: one command to plant decoys in a developer workspace and wire the hook.

- Hosted registry and alerting service; paid support and coverage reviews.

## v0.1 implementation plan

This is the current focus. Everything in v0.2 and later waits until v0.1 meets its exit criteria.

**In scope**

- Core crate: token type, generator with the entropy floor, plaintext registry loaded from a manifest, exact matcher, JSON-unescape, base64, hex and percent-decoding passes, decode budget with an explicit budget-exceeded outcome, verdict.

- Hook server: a fork of upstream that uses the core crate, keeps the wire contract, accepts upstream's token configuration, and has a dry-run mode.

- CLI: `generate` and `verify`.

- Benchmark: tiers 0 to 2, carriers, negative set, adapters for honeyhook and upstream, a published scoreboard.

**Deferred to v0.2**

Hashed registry, hot reload, gateway layer, streaming matcher, MCP proxy, Python package, OCSF alerts.

**Milestones, in build order**

| \#  | Milestone          | Done when                                                                                                                       |
|-----|--------------------|---------------------------------------------------------------------------------------------------------------------------------|
| 1   | Workspace and CI   | Cargo workspace builds; format, lint, `cargo-deny` and `cargo-audit` run on every push; licence and NOTICE in place             |
| 2   | Token and registry | Tokens validate against upstream's rules (8 to 256 printable ASCII, same excluded characters); a manifest loads into a registry |
| 3   | Exact matcher      | All tokens found in one pass over the raw bytes; unit and property tests pass                                                   |
| 4   | Decoding passes    | JSON-escaped, base64, hex and percent-encoded tokens found; decoding is bounded per request in bytes and time; an exceeded budget returns its own verdict; fuzz target runs clean                           |
| 5   | Dry-run mode          | A would-be deny is logged with its token id and the request is allowed                                                                                        |
| 6   | Hook server        | Upstream's own tests pass against the fork; upstream's token configuration loads unchanged; signature check on every request; deny reply is byte-compatible                     |
| 7   | CLI                | `generate` writes tokens and a manifest; `verify` reports drift                                                                 |
| 8   | Benchmark          | Corpus generates from a seed; both adapters run; results file and table produced                                                |
| 9   | Performance        | Upstream's published figure reproduced; exact-only mode within noise of upstream; results recorded                              |
| 10  | Release            | README with threat model and limits, `SECURITY.md`, five-minute demo, tagged release with signed artefacts                      |

As built, milestone 10: the demo is `demo/run.sh` (Docker; a scripted agent session posts signed requests to the real server, with no model). Release archives are built by a workflow on a version tag, with SHA-256 checksums. They are signed with GitHub build attestations, which GitHub offers only to public repositories, so signing starts when the repository is made public. Until then only a release candidate is tagged. The final `v0.1.0` tag, the move of `bench/` to its own repository and the public scoreboard all wait for that step, which is the owner's.

**Exit criteria**

- The hook server is a drop-in replacement for upstream.

- Exact-only speed is within noise of upstream on the same machine.

- The scoreboard is public with at least two detectors.

**Decisions needed before milestone 1**

- Primary audience for v0.1: internal enterprise control, or open-source accelerator. This sets the defaults below.

- Confirmation that honeyhook is free on crates.io, PyPI and GitHub.

**Decisions needed before milestone 2**

- Manifest file format: JSON, with a `version` field. Taken as the working default when milestone 2 was built, because the verdict protocol and alerts are JSON too and one parser serves all three. Still open to change before v0.1 ships.

- Whether v0.1 manifests are signed: no. Milestone 2 loads unsigned manifests; signing arrives with the hashed registry in v0.2. Also a working default.

- Signature scheme and where the verification key lives.

- How the hash key is generated and delivered to servers (needed by v0.2, but it shapes the manifest format).

- Which decoding passes are on by default. In the core crate the answer is none: a matcher runs the exact pass only until the host enables others, which keeps the upstream-equivalent path the default. The hook server follows the same rule: with no options it runs the exact pass only, so it behaves as upstream does, and `--passes` turns decoding on.

- Fail-open or fail-closed as the default, including for an exceeded decode budget. As built, the hook server has no default for an exceeded budget: turning on any decoding pass requires `--on-budget-exceeded allow` or `deny`, so the choice is always written down. Errors and timeouts are handled by the caller's own failure setting, as with upstream.

## v0.2 implementation plan

Started after v0.1 reached its release candidate. The public steps of v0.1 (final tag, signed archives, the benchmark's own repository) still wait for the repositories to be made public; v0.2 work does not depend on them.

**Milestones, in build order**

| \#  | Milestone | Done when |
|-----|-----------|-----------|
| 1   | Streaming matcher | The core scans a body handed over in chunks and finds a token split across chunks, for the exact pass and the decoding passes; property tests and a fuzz target compare it with a whole-body scan |
| 2   | Hot reload | The hook server picks up a changed tokens file or manifest without a restart; a file that fails to load leaves the old token set in force; requests in flight finish on the old matcher |
| 3   | Alerts | One OCSF event per deny and per exceeded budget, to stdout, a file or a webhook; no token text in any event |
| 4   | Signed manifest and hashed registry | A manifest carries a signature that is checked on load; hashed mode finds fixed-length tokens without the server holding their plaintext |
| 5   | Gateway layer | A Tower middleware and an Envoy external-processing filter scan request bodies, streamed, for any model vendor |
| 6   | MCP proxy | Tool results are scanned before the agent sees them; a hit quarantines the session until a person releases it |
| 7   | Python package | A wheel built from the Rust core with PyO3; the scan releases the GIL; type stubs; wheels built in CI for Linux, macOS and Windows |
| 8   | Equivalence and demo | The benchmark scores the Python and Rust entry points identically; one end-to-end demo with a non-Claude model |
| 9   | Draft open spec | The manifest format and the verdict protocol written as a standalone document |
| 10  | Release | Docs updated; tagged release |

Publishing to PyPI and crates.io stays with the owner, as with v0.1: milestone 7 builds wheels and does not upload them.

**Exit criteria**

- One end-to-end demo with a non-Claude model.

- Zero false positives on the benchmark's negative set.

- Python and Rust score identically on the benchmark.

**Working defaults taken, milestone 10 (release)**

- Version 0.2.0 across the workspace and the Python crate. `CHANGELOG.md` lists what was added, the one breaking API change, and the known limits.

- Release archives now hold four binaries: `honeyhook-server`, `honeyhook`, `honeyhook-envoy-filter`, `honeyhook-mcp-proxy`.

- Tagged `v0.2.0-rc.1` as a prerelease in the private repository. As with v0.1, the final tag, crates.io, PyPI and signed archives wait for the repositories to be made public, which is the owner's decision.

**Working defaults taken, milestone 9 (draft open spec)**

- Two documents in `docs/spec`: the manifest format (plaintext, hashed, signature file, keys) and the verdict protocol (verdicts, replies on each transport, reserved reference ids, MCP error codes, the OCSF alert). Marked draft 1, not stable.

- They describe what 0.2 does; nothing was changed in the code to suit them.

- Test vectors are in `docs/spec/vectors`, and a core test fails if the code stops producing them. The hashed vector was also recomputed from the document's text in Python.

- Left out for now: the placement file, token generation, and a textual definition of the decoding passes (the benchmark stands in).

- Open: no outside implementer has read the draft.

**Working defaults taken, milestone 8 (equivalence and demo)**

- Equivalence is checked request by request, not only by comparing totals: `bench/equivalence.py` sends the whole corpus to the Python package and to the Rust server, in exact mode and with all passes, and fails on any differing answer. The result is committed as `bench/results/latest/EQUIVALENCE.md` and CI checks it is current.

- The Python entry point is not added to the main scoreboard, which stays buildable without Python wheels.

- The non-Claude demo (`demo/gateway`) is an agent speaking the OpenAI chat completions format through a gateway built on the Python package, holding a hashed manifest. By default its model is a scripted stand-in, so that it runs in CI with no account; `MODEL_URL` points it at a real endpoint.

- Open: the demo has not been run against a real non-Claude model. No model runtime or vendor key was available where it was built.

**Working defaults taken, milestone 5 (Envoy filter)**

- Binary `honeyhook-envoy-filter`: an `ext_proc` gRPC server, using tonic for the codec and hyper's HTTP/2 server directly. Tonic is held at 0.14.5, the newest that builds on Rust 1.85.

- The Envoy and xDS protobuf files are vendored at pinned commits, and the generated Rust is checked in, so a build needs no `protoc`. NOTICE lists them.

- Enforcement needs Envoy's `BUFFERED` or `BUFFERED_PARTIAL` body mode. `STREAMED` is accepted but documented as detection with a late cut-off, because Envoy forwards chunks as they are answered.

- "Not fully screened" covers four cases, all answered by `--on-budget-exceeded`, which here defaults to deny: decode budget exceeded, a body Envoy cut short, a message over `--max-message-mib`, and an Envoy configured to send no body.

- `FULL_DUPLEX_STREAMED` and `GRPC` body modes are refused. In observability mode the filter alerts and sends no answer.

- Token echo is off unless `--echo-token` is given.

- Not built: TLS or authentication of Envoy, per-tenant token sets, a whole-stream decode budget, a container image.

- The option parsing, token loading, reloader and deny replies that were copied in three binaries (hook server, Envoy filter, MCP proxy) were moved to a shared crate, `honeyhook-enforce`, after the 0.2.0-rc.1 review. The Envoy filter gained `--manifest-key` with it.

**Working defaults taken, milestone 6 (MCP proxy)**

- Binary `honeyhook-mcp-proxy`, stdio transport only, built against MCP revision 2026-07-28 with the older message shapes still handled. No async runtime and no new dependencies.

- Every line the server writes is scanned, not only tool results, twice where it matters: as wire bytes, and as the agent would read it (JSON strings unescaped, neighbouring text items joined).

- On a hit the message is replaced by a JSON-RPC error (`-31001`), an alert is raised and the session is quarantined. Quarantined calls get `-31002`; a message withheld for an exceeded budget gets `-31003` and does not quarantine.

- Quarantine is a record at `<state-dir>/<session>.json`, read at every request, so a release needs no restart. An unreadable record counts as quarantined. `initialize`, `server/discover`, `ping` and `tools/list` still work under quarantine.

- Release is a separate command that records who and when, and asks for the session name at a terminal unless `--yes` is given. It is a speed bump: with stdio the proxy runs as the agent's user. The README says what the operator must do about it.

- Dry-run relays everything, alerts, and never quarantines.

- Accepts signed and hashed manifests (`--manifest-key`).

- Not built: Streamable HTTP, token reload, a release alert, Windows.

- Follow-ups noted for core: an alert field for the tool name (the proxy now adds it under `unmapped` itself), and alert wording that fits a tool result.

**Working defaults taken, milestone 7 (Python package)**

- PyO3 with maturin; one abi3 wheel per platform for CPython 3.11 and later. 3.11 is the first stable ABI with the buffer protocol. Free-threaded CPython and PyPy are not supported.

- `python/` is its own Cargo workspace, as `fuzz/` is, so the main workspace needs no Python headers. Its version is kept in step with the workspace by hand.

- Every scan releases the interpreter lock. `bytes` is scanned in place; other buffers are copied first, because another thread could change them meanwhile.

- Token text is reachable only through `Verdict.reveal_token()`, for a deny reason that echoes the token. It is not in `repr`, not an attribute, and not picklable. It is `None` for a hashed registry.

- A panic becomes a Python exception; this crate does not abort on panic.

- Wheels are built and tested in CI and kept as workflow artifacts. Nothing is uploaded to PyPI.

- Licence exception for this crate only: `target-lexicon` (Apache-2.0 WITH LLVM-exception), a build-time dependency of PyO3 that is not linked into the wheel.

- Not built: an sdist, a separate docs site (the examples are in `python/README.md`), `generate` from Python.

**Working defaults taken, milestone 5 (Tower middleware)**

- Crate `honeyhook-gateway`. The layer takes the budget policy as a required argument, so there is no default to get wrong.

- Replies use the hook server's deny JSON. Status: 403 for a token or an exceeded decode budget under `Deny`; 413 for a body over the limit under `Deny`; 400 for a body that cannot be read.

- Body limit 64 MiB by default, which is also the most one request can hold in memory. Under `Allow`, the first 64 MiB is still screened and the rest is forwarded unscreened.

- The scan runs inline in pieces of 64 KiB, yielding to the executor between pieces, with no dependency on an async runtime. An encoded token across a piece boundary is found under the stream scanner's window rule.

- Tenant comes from a header only; an unknown or missing tenant falls back to the all-tenants token set.

- The request reference in an alert is taken from a header (default `x-request-id`), and dropped if it contains a token.

- Dry-run forwards and reports; a fail-open result is reported as allowed, as in the hook server.

- Not built: response-body screening, route-based tenants, a whole-stream time budget, a benchmark of the middleware.

- Follow-ups noted for core: a stream scanner that owns its matcher, a finding for an oversized body (the alert now words it as a decode-budget finding), and one shared home for the deny wording.

**Working defaults taken, milestone 4**

- Signature scheme: Ed25519, detached. The signature is in a second file, `<manifest>.sig`, over the manifest's exact bytes with a fixed context prefix, so the manifest stays plain JSON and needs no canonical form. The enforcement point holds only the public key (`--manifest-key`); the secret key stays with whoever runs `honeyhook sign`. Signing is opt-in.

- A signature is checked before the manifest is read, at startup and at each reload. A manifest that fails leaves the previous token set in force.

- Not covered: replay of an older, validly signed manifest. The manifest has no sequence number yet.

- Hashed mode: a hashed manifest holds, per token, its length, a 20-bit tag and an HMAC-SHA256 under a per-manifest salt. The matcher keeps a rolling hash per token length, and computes the HMAC only for windows whose tag is listed. A match needs the full HMAC to agree, so hashed mode adds no false positives.

- The salt travels in the manifest. It is not a secret key: the protection is the tokens' own randomness. This answers "how is the hash key delivered" with "it does not need to be".

- Known leak, by design: each token's length and 20 bits about it. Hashed mode therefore refuses tokens under 20 characters, and at most 8 different token lengths per manifest.

- A hashed server cannot echo the token in a deny reason, so the parent-agent stop that the echo gives is lost in hashed mode.

- Default registry mode stays plaintext, which keeps the upstream-compatible path the default. Hashed mode is chosen by handing the server a hashed manifest.

- `Entry::token()` and `Hit::token()` now return an `Option`, because a hashed registry has no token to give. This is a breaking change to the core API, made before 1.0.

**Working defaults taken, milestone 3**

- Event format: OCSF Detection Finding (class 2004), schema version 1.3.0, with the security control profile for the action and disposition. A deny is "Denied / Blocked", a dry-run hit is "Allowed / Logged", an exceeded budget follows the fail-open or fail-closed answer. Sample events pass the public OCSF validator for 1.3.0 with no errors or warnings.

- honeyhook's own fields (token id, tenant, pass, enforcement point, dry-run) go under `unmapped`, which is where OCSF puts what it has no attribute for. The request's own id goes in `metadata.correlation_uid`.

- Placement is not in the event. The enforcement point never holds the placement file, by design; a consumer joins on the token id.

- The event is built in the core crate, which has no file or network code. Delivery is a separate crate, `honeyhook-alert`, shared by every enforcement point.

- Alerts never delay a verdict. They are written by one thread from a queue of 1,024; when the queue is full, new alerts are dropped and the drop is logged.

- Webhook targets are plain `http://` only, tried twice, optionally signed the Standard Webhooks way. A TLS client would be the largest dependency in the project, so `https://` is refused with a message that says what to do instead. This is a known limit.

- Alerts are off unless `--alerts` is given.

**Working defaults taken, milestone 2**

- Reloading is off unless `--reload-secs <n>` is given, so the server with no options still behaves as upstream does.

- The server polls the file instead of using operating-system file events or a signal. Polling needs no new dependency and no unsafe code, and works the same on every platform and on network and container-mounted files, where file events are unreliable.

- A change is loaded only when two checks in a row see the same contents. This keeps a half-written file from being loaded as a shorter token list. The file should still be replaced by rename.

- A file that does not load leaves the previous token set in force. The failure is logged once per distinct bad file, not at every check.

- The watcher keeps a SHA-256 digest of the loaded file, not its contents, so no second copy of the tokens is held.

- Only the tokens file reloads. The signing secret and the command-line options need a restart.

**Working defaults taken, milestone 1**

- The streaming scanner keeps the last part of what it has seen (the window) and scans it again together with the start of each new chunk. This reuses the whole-body matcher unchanged, so the two cannot drift apart.

- Window size: the longest token's length minus one byte for the exact pass, which is exact; with any decoding pass on, 36 times the longest token plus 64 bytes. An encoded token that straddles a chunk boundary is found if its encoded form fits in the window. 36 covers two nested layers of the most verbose encoding (`\uXXXX`, six characters per byte). The host can set a larger window.

- The decode budget applies to each chunk separately, not to the stream as a whole. A total per stream is the host's to enforce, since it knows when a stream ends.

- After a deny the scanner keeps answering deny; it does not look for further tokens.

## v0.3 implementation plan

Started after v0.2 reached its second release candidate. As before, the public steps (final tags, publishing to crates.io and PyPI, making the repositories public) wait for the owner and v0.3 work does not depend on them.

**Milestones, in build order**

| \#  | Milestone | Done when |
|-----|-----------|-----------|
| 1   | Lifecycle | The CLI plants tokens (files, Kubernetes Secrets, a user-supplied command), rotates, retires and revokes them, warns ahead of expiry, logs each action, and exports a scanner allowlist |
| 2   | Coverage | The CLI replays recorded agent runs, in a trace format defined in the open spec, against the placement file and reports hits, explainable misses and what it could not evaluate; a report on a sample trace set is committed |
| 3   | Benchmark tiers 3 and 4 | Nested and semantic transforms are in the corpus and on the scoreboard, per tier and per transform |
| 4   | Open spec 1.0 and conformance suite | The manifest, verdict, alert and trace documents are versioned 1.0; a suite of cases any implementation can run passes against honeyhook |
| 5   | Release | Docs updated; tagged release candidate |

Milestones 1 to 3 do not depend on each other and are built in parallel. Milestone 4 follows them, since it fixes the formats they add.

**As built, milestone 4**

- The spec lives in `docs/spec/`, version 1.0: manifest, verdict protocol, alert (`alert-format.md`, the OCSF mapping), trace and placement file. Under its compatibility policy a 1.x change cannot add a field to a file format, because readers refuse unknown fields; that takes version 2.

- Recall of the decoding passes is not specified. There are two conformance levels instead: exact, which every implementation must meet, and decoding, optional and defined pass by pass through cases.

- The conformance suite (418 cases) drives an implementation through one adapter program that exchanges JSON lines. honeyhook's adapter is a feature-gated command that calls the real code and is not in release builds. A small Python adapter that implements only the exact level shows the suite does not lean on honeyhook's internals.

- Not in the suite: the MCP proxy's errors and quarantine, the Envoy filter, and the hook server's signature check. They are specified in text only.

**Working defaults taken, v0.3 planning**

- Secret-manager planters are not written per cloud. One `command` planter runs a command the user supplies, with the token on its standard input; it covers cloud secret managers, databases and wikis. Kubernetes is planted through `kubectl`. This keeps cloud SDKs out of the dependency tree.

- The coverage report's trace set: no third-party trace set is vendored, because none has been checked for licence and format. The first report runs on a small synthetic set made for this project and labelled as such. The open question of which public set to use stays open.

- Tier 4 paraphrases are written once by a model and committed, as the benchmark section says.

## Risks and open questions

**Risks**

| Risk                    | Why it matters                                                                                | Mitigation                                                   |
|-------------------------|-----------------------------------------------------------------------------------------------|--------------------------------------------------------------|
| Absorption              | Model vendors and guardrail tools can add this check natively; the matcher has no moat        | Lead with the benchmark (v0.1) and a draft open spec (v0.2); coverage testing follows in v0.3 |
| False sense of security | Exact and decoded matching miss semantic transforms and unprobed reads                        | State limits in the README; report tier 4 honestly           |
| Self-inflicted blocks   | A token copied into a ticket, log or alert can block a legitimate session that later reads it | Alerts, logs and CLI output carry token ids, not token text; the deny-reason echo is the one exception and can be turned off; revoke on any leak |
| Registry compromise     | The registry lists every tripwire                                                             | Hashed mode, signed manifest, placements held in a separate restricted file |
| Benchmark credibility   | A benchmark its author always wins is ignored                                                 | Publish own misses; accept corrections; seeded regeneration  |
| Maintenance load        | Four components and a benchmark for one maintainer                                            | Release in four steps; keep v0.1 small                       |
| Employer policy         | A security tool in the author's own professional field                                        | Clear outside-activity and IP policy before the first commit |

**Open questions**

- Does honeyhook pass the availability checks on crates.io, PyPI and GitHub?

- Primary audience for v0.1: internal enterprise control, or open-source accelerator? To be closed before milestone 1.

- Default registry mode: hashed with fixed-length tokens, or plaintext?

- Which decoding passes are on by default?

- Fail-open or fail-closed as the default per enforcement point?

- Which public trace set does the coverage CLI use for its first report?

## Sources

- [Containing AI agents with honeytokens (Anthropic)](https://www.anthropic.com/research/honeytokens)

- [anthropics/honeytokens](https://github.com/anthropics/honeytokens)

- [canarytrap on docs.rs](https://docs.rs/canarytrap)

- [llm-tripwire](https://github.com/OsamaWehbi/llm-tripwire)

- [agent-canary](https://github.com/petrhromadka/agent-canary)

- [canaryhook](https://github.com/aiagentflow/canaryhook)

- [honeytokens-as-code](https://github.com/Dradradre/honeytokens-as-code)

- [HoneyMCP](https://pypi.org/project/honeymcp/)

- [rag-canary](https://github.com/anushamukka9/rag-canary)

- [HoneyShield](https://github.com/Gaurav7260/HoneyShield)

- [pipelock canary benchmark change](https://github.com/luckyPipewrench/pipelock/pull/1312)

- [open-siren-anthropic](https://github.com/Heman10x-NGU/open-siren-anthropic)
