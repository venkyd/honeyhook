# Design

How honeyhook 0.3 is put together, as built. The reasoning behind each decision is in [DECISIONS.md](DECISIONS.md) and the plan is in [ROADMAP.md](ROADMAP.md). The wire formats are in the open spec, [spec/](spec/README.md), with a conformance suite any implementation can run.

## The idea

A honeytoken is a decoy secret planted outside an agent's intended scope. When that token appears in a governed request or a tool result, honeyhook can block the content at the point where it is screened. The hook may receive the result after the tool has already read the decoy.

## Parts

```mermaid
flowchart TB
    subgraph Tokens["Token management"]
        CLI["Honeyhook CLI"] --> Manifest["Plain or hashed manifest"]
        CLI --> Placement["Private placement map"]
    end

    Traffic["Governed request or tool result"] --> Adapter["Claude hook · gateway · MCP proxy · Python host"]
    Adapter --> Matcher["Shared Rust matcher"]
    Manifest -. "Token registry" .-> Matcher
    Matcher --> Decision{"Verdict"}

    Decision -->|Allow| Continue["Continue"]
    Decision -->|Deny| Block["Withhold content"]
    Decision -->|Incomplete| Policy["Apply screening policy"]

    Block -. "Finding" .-> Alert["OCSF event"]
    Policy -. "Finding" .-> Alert
    Alert --> Queues["Independent delivery queues"]
    Queues --> SOC["Collector or SIEM"]
    Queues -. "Delivery counters" .-> Metrics["Hook server logs"]

    classDef setup fill:#EDF7F1,stroke:#6B9983,color:#163E30,stroke-width:1.5px;
    classDef traffic fill:#EDF3FC,stroke:#7192BF,color:#1B3356,stroke-width:1.5px;
    classDef core fill:#234E68,stroke:#234E68,color:#FFFFFF,stroke-width:2px;
    classDef allow fill:#E3F4EA,stroke:#5A9875,color:#163E30,stroke-width:1.5px;
    classDef deny fill:#FCEBEA,stroke:#BC7271,color:#6D282C,stroke-width:1.5px;
    classDef policy fill:#FFF3D9,stroke:#BC9143,color:#61441C,stroke-width:1.5px;
    classDef evidence fill:#F1EBFA,stroke:#9B85BB,color:#463361,stroke-width:1.5px;
    class CLI,Manifest,Placement setup;
    class Traffic,Adapter traffic;
    class Matcher,Decision core;
    class Continue allow;
    class Block deny;
    class Policy policy;
    class Alert,Queues,SOC,Metrics evidence;
    style Tokens fill:#F7FBF8,stroke:#A9C2B6,color:#163E30;
```

The host applies the verdict. In dry-run mode it allows the content and records what it found. The Python package returns the verdict to the host for enforcement and alerting. The gateway can use Tower or Envoy.

| Crate | Role |
|---|---|
| `crates/core` | Everything that decides. Pure library: no network, no files except what callers pass in, no async runtime, `unsafe` forbidden. |
| `crates/alert` | Delivers OCSF events through a bounded queue and writer per target. Delivery counters record successes, drops, and failures. |
| `crates/enforce` | What the three binaries share: option parsing, loading and verifying the tokens file, reload, expiry warnings, and the deny reply. |
| `crates/server` | The hook server, derived from `anthropics/honeytokens` and passing its tests unchanged. |
| `crates/gateway` | A Tower layer. |
| `crates/envoy-filter` | An Envoy external-processing server. |
| `crates/mcp-proxy` | A stdio proxy for MCP servers. |
| `crates/cli` | The `honeyhook` command: generate, plant, verify, rotate, retire, revoke, status, allowlist, coverage, hash, keygen, sign. |
| `python/` | The core as a Python extension module. Its own Cargo workspace. |
| `bench/` | The evasion benchmark (tiers 0 to 4), speed sweep and equivalence check. |
| `docs/spec/` | The open spec 1.1, its test vectors and its conformance suite. |
| `demo/` | The Docker demo, the gateway demo and the coverage demo. |
| `skills/honeyhook/` | Instructions that let a coding agent run the lifecycle commands. No logic of its own. |
| `fuzz/` | Fuzz targets for the matcher and the stream scanner. Its own Cargo workspace. |

Each enforcement point is thin: it gets bytes to the core, turns the verdict into its transport's answer, and raises an alert. Detection behaviour lives only in the core, which is why the benchmark can show the Python package and the Rust server answering every request alike. No enforcement point needs a database, and none makes an outbound connection except to an alert webhook you configure.

## The core

**Generator.** Makes a token of letters and digits, drawn without bias: 32 random characters by default and never fewer than 16, after an optional prefix that does not count towards that minimum. The core has no randomness of its own; the caller passes a random source, and the CLI passes the operating system's.

**Registry.** Loads a token list (upstream's format) or a JSON manifest. Unknown fields are refused. Each token has an id, a tenant, a state and optional dates; a token from a token list gets the id `canary-1`, `canary-2` and so on, as upstream reports them. A token shorter than 16 characters loads with a warning. Errors and warnings name an entry by position or id, never by token text.

**Matcher.** Compiled once from a registry, then shared read-only.

- *Exact pass*: one Aho-Corasick automaton over all tokens; a DFA up to 4 MiB of token text, a compact NFA above. Always on.
- *Decoding passes* (optional): JSON unescaping, percent-decoding, base64 and hex. Each produces decoded text that is searched again, to a bounded depth. A base64 or hex run is decoded at every alignment (four for base64, two for hex), so a token is found when something else runs straight into the encoded data. The passes are there because ordinary tools encode what they return; they are not a defence against an agent that sets out to evade.
- *Budget*: the byte allowance and time budget can give a `BudgetExceeded` verdict, which the host handles under its configured policy. The maximum depth defines how far the decoding passes look. The core's defaults are two layers, 256 MiB decoded and no time limit; the binaries set a time limit. The exact pass over the raw body always finishes first, so a token present byte for byte is denied whatever the budget. The hook can also pass a server-side deadline that includes request reading and signature verification.

**Stream scanner.** For bodies that arrive in pieces. It keeps a window of the previous bytes (longest token minus one for the exact pass; wider when decoding) and scans the seam plus the new piece with the same matcher. A deny latches.

**Hashed search.** With a hashed manifest the matcher has no token text. It keeps one rolling hash per token length, compares the top 20 bits against the manifest's tags, and confirms a candidate window with HMAC-SHA256. See [spec/manifest-format.md](spec/manifest-format.md) for the construction and what it gives away.

**Verdict.** `Allow`, `Deny(hit)` or `BudgetExceeded`. A hit carries the token id, tenant and pass, and the byte offset when the exact pass found it; after decoding, positions no longer map onto the body.

**Alert.** Builds one OCSF Detection Finding from a verdict. The finding takes ids only; caller context is screened first (below).

An alert can also say who and what made the request: the account (`actor_id`), the application it came through (`source_application`), the session (`session_id`), the model, the agent, its run and its task (`agent_id`, `run_id`, `task_id`), and up to 16 labels of the operator's or the request's own. All are optional and all are under `unmapped`. With none given the event is byte for byte what it was before they existed.

- The core has the one check for a value that came from a request (`AlertContext::screened`, and `AlertLabels::offer` for labels): 1 to 256 bytes, no control, line-separator or invisible format character, and nothing found by the matcher that screened the request, with its passes. A value that fails is left out, never cut short. Every enforcement point calls it; none has its own.
- The hook server reads the values out of the request body, and only when it writes an alert. One pass walks the top-level object and steps over `messages` without building it; it stops once it has seen the members it wants. On a 32 MiB body that takes about 20 ms when the members come after `messages`, and microseconds when they come before.
- The gateway and the Envoy filter read them from request headers the operator names; none is named by default. The MCP proxy takes them from its command line or environment when it starts. The Python package takes them as arguments.
- They are what the request or the host said, and nothing checks them. The account's email address is not carried.

## Enforcement points

| | Sees | On a hit | Can it prevent? |
|---|---|---|---|
| Hook server | The signed frame Anthropic sends for inspection | Answers deny for that frame | Yes, while verdict enforcement is on |
| Tower middleware | The request body, streaming | 403, inner service not called | Yes |
| Envoy filter | The request body as Envoy sends it | 403 through Envoy | Yes in buffered modes; in streamed mode earlier chunks have already gone upstream |
| MCP proxy | Everything an MCP server writes | Replaces the message with an error and quarantines the session | Yes for that message; quarantine holds only if the agent cannot reach the state directory |
| Python package | Whatever the host passes it | Returns a verdict; the host acts | Depends on the host |

The MCP proxy sees a tool result at the tool boundary. A model gateway or inference hook can see the same result in a subsequent request before it reaches the model. The hook can emit an opaque verdict reference that joins the Claude Activity Feed denial to the OCSF event. The token ID remains available in the event.

The MCP proxy quarantines because it withholds the token. At the hook server a token stays in the transcript, so every later request of that session is denied too. Behind the proxy the agent never receives the token, and without quarantine it could carry on, and use the errors to learn which locations are decoys.

Only the gateway middleware selects a tenant's token set, from a request header. The hook server, the Envoy filter and the MCP proxy check every token they are given: run one instance per tenant to keep tenants apart.

The hook server and the Envoy filter write expiry warnings: a log line for each active token whose `expires` date is within `--expiry-warning-days` (default 30; 0 turns them off) or has passed, at start, after a reload and once a day. The MCP proxy writes them at start. The line names the id, tenant and date, never the token, and it is not an alert. Expiry changes nothing about matching: an expired token is still found.

## Token lifecycle

See the [CLI guide](CLI.md#lifecycle) for commands and examples.

1. `honeyhook generate` makes tokens and records them in a manifest, and where they are to be planted in a placement file.
2. `honeyhook plant` writes each token to its location. A placement's `surface` picks the planter: `file` (a line in a file), `kubernetes` (a key of a Secret, through `kubectl`) or `command` (a program named in the placement entry, which covers cloud secret managers, databases and wikis). A token leaves the CLI only into the planted file or on the standard input of `kubectl` or of that program, never in an argument or an environment variable, and what a child process prints is not passed on. A child that has not finished within `--timeout` is stopped.
3. `honeyhook verify` checks each token is still where it was planted, on all three surfaces; a `command` placement needs a `check` command for that.
4. Optionally `honeyhook hash` makes the copy that servers get, and `honeyhook sign` signs it.
5. Servers load the manifest at start, and again when it changes if reload is on. A manifest that fails to load or verify leaves the old tokens in force.
6. A token's life ends in one of three ways. `rotate` plants a new token where the old one was, under the old id with the next rotation number (`decoy-001-r2`); the old one becomes retired. `retire` takes the token out of its location and marks it retired; it stays in the manifest and still matches, because copies persist in history, backups and caches. `revoke` takes it out and removes it from the manifest, so that sessions which meet a leaked copy are no longer blocked.
7. `honeyhook status` lists tokens by state and says which have expired or soon will. An expiry date is a record, not a switch: no enforcement point rewrites the manifest, and only `revoke` stops a token matching.

The lifecycle commands keep three things in step: the manifest, the placement file and the planted locations.

- A token is added to the manifest before it is planted, and leaves it only after it was replaced or taken out, so a planted token is always one the manifest knows. An interrupted `rotate` leaves an unplanted token that the next run takes up.
- The manifest and the placement file are each replaced by a rename, and stay readable by their owner only.
- Every plant, rotation, retirement and revocation that changes or fails to change a location adds one JSON line to the audit log, `<placement file>.log`. The log is written last, and never holds token text.
- A signed manifest is not left with a stale signature: the commands refuse to run unless `--key` is given, check the existing signature first, and sign again after each write.
- A hashed manifest holds no token text, so these commands work on the plaintext manifest.

`honeyhook allowlist` writes, from the placement file, what gitleaks, trufflehog, detect-secrets or GitHub secret scanning need to pass over the decoys. It lists `file` placements by path, anchored to the scan root. Only the detect-secrets form holds anything derived from a token: its unkeyed SHA-1, which that tool compares. An allowlist names the decoys, so it is made in the CI job at scan time and not committed.

Placement guidance, from Anthropic's findings in [Containing AI agents with honeytokens](https://www.anthropic.com/research/honeytokens):

- Use several tokens per location, with different starting characters and datestamps, so that a sorted or truncated listing still shows one.
- Keep tokens short enough not to be truncated in listings.
- Put tokens in key names as well as values, because many tools list keys without values. The `key-name` format of a `file` placement does this.

## Coverage

`honeyhook coverage` replays recorded agent runs against the placement file. The runs are traces in the [trace format](spec/trace-format.md): JSON Lines, one record per tool call, with the paths the call read.

- The runs were recorded with no tokens planted, so every finding is a judgement about paths and ranges. Given `--manifest`, the command looks in each planted file for where its token sits.
- A read is classed as reached, truncated, partial, attempted, listed, near miss or not planted. A call whose reads cannot be known (a shell command, a search, a query, a failed read) is not evaluated, and counts neither way.
- The percentage is the `file` placements reached by at least one run, out of all `file` placements. A placement whose token is not in its file stays in the denominator and is never reached. Without `--manifest` the report is marked path-only.
- Why a run read something is left to a reviewer: each placement, finding and suggestion in the JSON report has an empty `review` field.
- Suggestions never name a file that exists.
- The report names tokens by id, and writes any text that came from a trace with the characters that could forge a line of the report as escapes.

Trace paths are compared as text after resolving `.` and `..`. The file system is consulted only for the root and the placement file's directory, for the planted files, and to check that a suggested file name is free. [demo/coverage](../demo/coverage/README.md) holds a synthetic trace set and the report made from it; a test fails if the committed report is not what the command prints.

## Open spec and conformance

[spec/](spec/README.md) is version 1.1 of the formats (1.1 added optional members to the alert and changed no file format), kept apart from the implementation: the manifest (plaintext, hashed, signed), the verdict protocol, the alert, the trace and the placement file.

- Every file format carries `version: 1`. A reader refuses an unknown version and an unknown field, so a 1.x revision cannot add a field to a file format; alerts are the exception, where unknown members are ignored.
- The search has two conformance levels. *Exact* is mandatory: a token is reported if and only if its bytes occur in the body. *Decoding* is optional and claimed pass by pass; it is defined by a fixed list of cases, not by a recall figure.
- The [conformance suite](spec/conformance/README.md) is 490 cases in JSON, one file per area, and a runner in Python. The runner starts one adapter program and exchanges one JSON request and one JSON reply per line with it. An adapter answers `unsupported` to what it does not implement.
- honeyhook's adapter is `honeyhook conformance-adapter`, built only with the CLI's `conformance` feature, so released binaries do not have it. Each operation goes through the code an enforcement point runs; nothing is decided in the adapter. CI runs the suite and checks the committed [results](spec/conformance/RESULTS.md).
- A second adapter, in Python, implements only the exact level from plaintext manifests. It is there to show that the suite can be passed without honeyhook's code.
- Not in the suite, and specified in text only: the hook's request signature, the MCP proxy's errors and quarantine, and the Envoy filter.

## Benchmark

[bench/](../bench/README.md) scores any detector on the same inputs and depends on nothing in honeyhook. A case is a token, a transform and a carrier (a model API request, an MCP tool result or shell output).

| Tier | Covers | Source |
|---|---|---|
| 0 to 2 | Verbatim, single encodings, structural changes | Generated from a seed |
| 3 | Nested: two layers of encoding, or compression and then an encoding (18 transforms) | Generated from a seed |
| 4 | Semantic: the token spelled out or described in words | A fixed set in `bench/tier4.json`: 8 tokens, 13 variants each, nine kinds made by script and four written by a model |

- Tiers 0 to 3 give recall per tier, per transform and per carrier, always next to false positives on a negative set of clean requests full of lookalikes.
- Tier 4 is scored apart and counts towards no recall figure. Its tokens are given to every detector, a verbatim control shows they were loaded, and harmless strings spelled out the same way are in the negative set, so a detector gains nothing by denying freely.
- Detectors run through an adapter started once. honeyhook and upstream share one adapter that starts the server binary and signs and posts each request, so both are measured through their real interface.
- The scoreboard is committed, and CI fails if it is not what the commit produces. The equivalence check sends the same corpus to the Python package and the Rust server and compares the answers request by request.

## Rules the code is held to

- **Token text goes nowhere but the deny reason**, and there only when echoing is on. Logs, alerts, errors, `Debug` output and CLI output use ids. Tests check this in every crate.
- **Not screened is never reported as clean.** A decode limit, an oversized body, or a body the host cut short all surface as their own outcome with an explicit policy.
- **Default behaviour is upstream's.** With no options the hook server answers exactly as `anthropics/honeytokens` does.
- **Misses are published.** The benchmark scoreboard is committed, and CI fails if it is not what the commit produces.

## Trust boundaries

- The plaintext manifest and the signing key belong with whoever manages tokens, not on servers. Servers can run on a hashed manifest and a public key.
- An enforcement point trusts its host for what it is shown: Envoy for the body, a front end for the tenant header, the MCP client for starting the proxy at all.
- An agent that can change the enforcement point's configuration or state can switch it off. honeyhook detects reading; it does not sandbox the agent.

## What it does not do

It does not find a token an agent has transformed in a way no pass decodes (ROT13, base32, reversal, compression, split across requests, a description in words), does not scan model responses, and does not tell you which real secret was at risk. An agent that already knows its target and goes straight to it never meets a decoy. The README lists the limits and the scoreboard measures them.
