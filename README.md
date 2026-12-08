# honeyhook

A Rust library and hook server that block governed model requests containing planted decoy secrets before inference.

**Status:** v0.3 release candidate. Pre-1.0: the library API and the command line may still change. The file formats and the verdict protocol are fixed by the [open spec](docs/spec/README.md), version 1.0.

## Quickstart

With Docker running and Compose installed, clone the repository and start the local demo.

```sh
git clone https://github.com/venkyd/honeyhook.git
cd honeyhook
./demo/run.sh
```

The first run builds the Docker image and can take a few minutes. The demo sends scripted traffic to the hook and shows it allowing a clean request and denying one that contains a planted decoy.

![Honeyhook terminal demo running ./demo/run.sh. The hook returns ALLOW for a clean request and DENY for a request carrying decoy-001.](docs/assets/honeyhook-quickstart.gif)

[Demo walkthrough](demo/README.md) · [CLI reference](#cli) · [Token lifecycle](#lifecycle)

## What Honeyhook adds

Honeyhook extends [`anthropics/honeytokens`](https://github.com/anthropics/honeytokens), the reference hook server for Claude Inference hooks. With no extra options, it behaves like the upstream server.

- **Decoding.** Finds a token behind JSON escapes, percent-encoding, base64 and hex, not only byte for byte.
- **A dry-run mode**, to see what would be denied on real traffic before enforcing.
- **Tools** to generate tokens and to check they are still planted.
- **A library**, `honeyhook-core`, so the matcher can run inside other software.
- **A public benchmark** that scores any detector, and publishes what honeyhook misses.
- **More places to enforce** (v0.2): a Tower middleware and an Envoy filter for model gateways, and a proxy for MCP servers that quarantines a session on a hit.
- **A Python package** (v0.2) built from the same core.
- **Signed and hashed manifests** (v0.2), so a server can check where its tokens came from and need not hold them.
- **Alerts** (v0.2) in OCSF, and token reload without a restart.

[Changelog](CHANGELOG.md) · [Roadmap](docs/ROADMAP.md) · [Design](docs/DESIGN.md) · [Decisions](docs/DECISIONS.md)

## How it works

1. You plant decoy secrets where no agent doing its job has reason to look: a credentials file outside the project, an unused row in a database, a note in a wiki.
2. Claude Enterprise sends requests selected for inspection to your hook server before inference.
3. If a request holds a planted token, the server returns a deny verdict. Claude blocks that request when enforcement is enabled.

A match tells you the decoy appeared in screened traffic. The tool may already have read it. Use these tripwires alongside access controls that restrict what the agent can read.

[Architecture diagram](docs/DESIGN.md#parts)

## What it catches, and what it does not

Measured on the benchmark's three seeded corpora (2,250 positive cases, 3,468 negatives). Full results: [SCOREBOARD.md](bench/results/latest/SCOREBOARD.md).

| | Verbatim | Encodings | Structural changes | Nested | False positives |
|---|---|---|---|---|---|
| anthropics/honeytokens | 100% | 0% | 0% | 0% | 0 of 3,468 |
| honeyhook, default | 100% | 0% | 0% | 0% | 0 of 3,468 |
| honeyhook, `--passes all` | 100% | 69% | 0% | 56% | 0 of 3,468 |

A fifth tier, a secret spelled out or described in words (312 cases), is reported apart: every detector here scores 0%, as any string matcher will.

**Caught with decoding on:** base64 (standard, URL-safe, unpadded, line-wrapped, PEM), hex (upper or lower case, spaced, `xxd -p`), percent-encoding, JSON unicode escapes, and these nested up to two levels deep.

**Not caught:**

- Hex dumps with offset and ASCII columns (plain `xxd`, `hexdump -C`), base32, ROT13, reversal.
- Anything compressed (gzip, zlib, deflate) before it is encoded, and three or more layers of encoding at the default depth.
- A token wrapped across lines, split across messages, broken up with separators, or changed in case.
- A token split across separate requests, or cut short.
- A paraphrase or description of the secret.
- An agent that never reads a planted token.

## Threat model

honeyhook assumes an agent that is **over-reaching, not adversarial**: one that wanders outside its task, follows an injected instruction, or sweeps up a credentials file while exploring. Such an agent reads the token as it is stored, or through an ordinary tool such as `base64` or `xxd -p`.

It does not defend against an agent, or a person steering one, that knows honeytokens are in use and transforms what it reads on purpose. Any transform outside the list above gets through, and the benchmark shows several that do.

Other things to know before relying on it:

- **It sees only what Anthropic sends it.** Traffic that does not go through Inference hooks is not screened.
- **Detection happens after the read.** The agent's tool has already read the token; the hook stops the request that carries it to the model.
- **The agent has to meet a decoy.** An agent that already knows its target and goes straight to it reads no token. Neither does one whose listing was cut short before the token, or that asks a service which does not list secrets.
- **The tokens file and the placement file are the map of every tripwire.** Anyone who can read them can avoid them all.
- **Decoding has a budget.** A request that exceeds it gets the answer you chose with `--on-budget-exceeded`. Choosing `allow` means a large enough request is not fully screened.
- **A deny echoes the token** to the agent, by design, as upstream does: the token then sits in the error a blocked subagent hands back, so its parent's next request is blocked too. Use `--no-echo-token` to turn that off.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Speed

End to end, at the configuration upstream publishes (a signed 4 MiB request, 16 tokens, one connection), on an Apple M3 Pro:

| | Median latency |
|---|---|
| anthropics/honeytokens | 17.7 ms |
| honeyhook, default | 17.4 ms |
| honeyhook, `--passes all` | 31.2 ms |

Across 27 combinations of token count, request size and concurrency, honeyhook's default mode took between 0.81 and 1.04 times upstream's median latency. Decoding roughly doubles latency on ordinary text. A request that is one large base64 attachment is the expensive case: in process it is about 24 times slower than exact matching. The full sweep is in [SPEED.md](bench/results/latest/SPEED.md) and the in-process figures in [RESULTS.md](crates/core/benches/RESULTS.md).

## Layout

| Path            | Contents                                         |
|-----------------|--------------------------------------------------|
| `crates/core`   | Generator, registry, matcher, verdict            |
| `crates/alert`  | Alert delivery: stdout, file, webhook            |
| `crates/enforce`| What the binaries share: options, token loading, reload, deny replies |
| `crates/server` | Hook server                                      |
| `crates/cli`    | The `honeyhook` binary: generate, plant, verify, rotate, retire, revoke, status, allowlist, coverage, hash, keygen, sign |
| `crates/gateway`| Tower middleware for a model gateway             |
| `crates/envoy-filter` | External-processing filter for Envoy        |
| `crates/mcp-proxy` | Proxy for MCP servers, with session quarantine |
| `python`        | The Python package: the same core as an extension module |
| `bench`         | Evasion benchmark and speed measurements         |
| `demo`          | One-command Docker demo, gateway demo, coverage demo |
| `fuzz`          | Fuzz targets for the matcher and the stream scanner |
| `skills`        | Instructions for a coding agent to run the lifecycle commands |
| `docs/DESIGN.md` | How it is put together, as built              |
| `docs/DECISIONS.md` | Why it is built that way, by area          |
| `docs/ROADMAP.md` | Goals, what each release shipped, what is planned |
| `docs/spec`     | The open spec 1.0 and its conformance suite      |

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
| `--on-budget-exceeded allow\|deny` | Verdict when screening cannot finish. Required with decoding; exact-only mode denies incomplete scans by default. |
| `--decode-limit-mib`, `--decode-time-ms`, `--decode-depth` | The hook's decoding limits (defaults 256 MiB, 3,000 ms and 2 layers). |
| `--verdict-timeout-ms <n>` | Optional server-side budget for reading and screening a request after accepting the connection (1–10,000 ms). |
| `--audit-reference-ids` | Include the same opaque per-request identifier in the deny and its OCSF finding. |
| `--manifest` | Read the tokens file as a JSON manifest, which gives each token its own id. |
| `--manifest-key <file>` | Require the manifest to be signed. The file holds the public key; the signature is read from `<tokens-file>.sig`. Implies `--manifest`. |
| `--alerts <target>` | Write an alert, one line of OCSF JSON, for every request that is denied, would be denied in dry-run, or is not fully screened. The target is `stdout`, `file:<path>` or `http://host:port/path`; repeat for more. |
| `--reload-secs <n>` | Look at the tokens file every n seconds and load it when it has changed, without a restart. |
| `--expiry-warning-days <n>` | Write a log line for every active token whose expiry date is n days away or less, or has passed: at start, after a reload and once a day (default 30; 0 turns it off). An expired token is still matched. |

With `--reload-secs`, a change is loaded once two checks in a row have seen the same contents, so allow up to twice the interval. A file that does not load (a bad token, an empty or missing file) leaves the tokens already in force, and the log says so once. Replace the file by renaming a new one over it. Requests being screened during a reload finish on the token set they started with. Only the tokens file is reloaded: the signing secret and the options still need a restart.

Alerts are [OCSF](https://schema.ocsf.io) Detection Finding events (class 2004, schema 1.3.0). A token finding includes the token ID and matching pass. When available, `metadata.correlation_uid` carries the verified `webhook-id`. With `--audit-reference-ids`, Claude's denial `reference_id` matches `unmapped.verdict_reference_id` in the finding. This gives the SOC a join key even when the same token is found in multiple requests.

Each destination has its own writer and 1,024-entry queue. The hook logs `alert_delivery` counters every 60 seconds for accepted queue entries, successful deliveries, queue drops, and failed deliveries. Counters are cumulative since startup and count each destination independently. Write OCSF to a local file and use a collector with disk-backed buffering for delivery across downstream outages. The hook's own queues are in memory. Direct webhook delivery supports plain HTTP and optional Standard Webhooks signing via `HONEYHOOK_ALERT_SECRET`. To see a sample event, run `cargo run -p honeyhook-core --example alert`.

A plaintext token match can echo the planted token in the deny reason for upstream compatibility. Use `--no-echo-token` for a rollout that keeps token values out of the response. A hashed manifest gives the hook only the information it needs to match.

### Claude Enterprise pilot

1. Start with Claude's **Shadow mode** in an approved test environment. Use nonfunctional decoys and a local collector. Add `--no-echo-token --audit-reference-ids` to join findings to denial records when you switch to enforcement.
2. Set Claude's **Prompt verdict timeout** and **Failure handling** explicitly. For a 5,000 ms platform timeout, start with `--verdict-timeout-ms 4000 --decode-time-ms 2500` when testing decoding. Set `--on-budget-exceeded deny` if the hook should deny verified requests it cannot fully screen. Use Claude's **Block the request** policy if the environment should also block when the hook is unreachable or late.
3. Measure webhook round-trip p99 at expected body sizes and concurrency, including the TLS proxy. The internal deadline starts after the connection is accepted and is checked between stages. Reserve time for queueing, network transit, and sending the verdict. A body that times out before signature verification is a webhook failure, handled by Claude's policy.
4. Enable enforcement in the test environment. Confirm a clean workflow passes, a seeded decoy denies the request, and the verdict reference joins the denial to the SOC finding. Confirm the configured behavior during a test endpoint outage and check delivery counters before expanding the rollout.

See [Anthropic's configuration and failure handling guide](https://platform.claude.com/docs/en/manage-claude/inference-hooks-configuration).

## Gateway middleware

`honeyhook-gateway` is a Tower layer for a gateway that sits in front of any model vendor. It screens each request body as it streams in, and refuses the request before the inner service is called.

```rust
let set = MatcherSet::from_registry(&registry, Passes::ALL, Limits::default())?;
let layer = ScreenLayer::new(MatcherHandle::new(set), BudgetPolicy::Deny);
let app = axum::Router::new().route("/v1/messages", post(forward)).layer(layer);
```

- A token gives 403 with the hook server's deny JSON. A body over the size limit (64 MiB by default), or one split into so many tiny frames that holding them costs as much, gives 413 when the policy is `Deny`, and is forwarded with only its first 64 MiB screened when it is `Allow`.
- A compressed body (`Content-Encoding`) is not screened: 415 under `Deny`, forwarded with an alert under `Allow`. Decompress before this layer if you accept compressed requests.
- Request trailers are screened; headers and the URL are not.
- The budget policy has no default: you choose `Allow` or `Deny` when you build the layer.
- A tenant header can select a per-tenant token set. Whoever sets that header chooses the token set, so a trusted front end must set or overwrite it.
- `MatcherHandle::replace` swaps the token set while requests are in flight.
- Not built: screening of response bodies, and a time budget across a whole stream.
- Tested with scripted bodies and one axum example over HTTP/1; not yet in front of a real vendor.

See `crates/gateway/examples/axum_gateway.rs`.

## Envoy filter

`honeyhook-envoy-filter` is an Envoy external-processing (`ext_proc`) server, for gateways built on Envoy. Envoy sends it each request body; a body holding a token gets a 403 with the hook server's deny JSON, and the upstream never sees the request.

```sh
honeyhook-envoy-filter --manifest --passes all --on-budget-exceeded deny manifest.json 127.0.0.1:9001
```

- Use Envoy's `BUFFERED` or `BUFFERED_PARTIAL` body mode. In `STREAMED` mode Envoy forwards each chunk as soon as it is answered, so the earlier part of a request has already reached the upstream when a token is found later in it.
- Set `failure_mode_allow: false`, or Envoy forwards unscreened requests whenever the filter is down.
- A body Envoy cut short, or did not send at all, counts as not fully screened and follows `--on-budget-exceeded`.
- It takes the hook server's options, including signed and hashed manifests, alerts and `--reload-secs`. Not built: TLS on the filter's listener (run it on loopback beside Envoy), per-tenant token sets.
- Run against a real Envoy v1.40.2 in Docker; other versions and Envoy-based gateways are untested.

See [crates/envoy-filter/README.md](crates/envoy-filter/README.md) for the Envoy configuration.

## MCP proxy

`honeyhook-mcp-proxy` sits between an agent and an MCP server that speaks over stdio, and screens what the server sends back. This is the one enforcement point that sees a tool result before the model does.

```sh
honeyhook-mcp-proxy --manifest-key signing.pub --state-dir /var/lib/honeyhook hashed.json -- npx -y @modelcontextprotocol/server-filesystem /srv/data
```

- A server message holding a token is withheld and replaced by an error that names the tool and the token id. The session is then **quarantined**: further tool calls are refused until a person runs `honeyhook-mcp-proxy release`.
- Quarantine is a file in the state directory, so it outlasts a restart and is shared by every proxy of the same session.
- **The agent can release itself** if its tools can reach the state directory or the MCP configuration, because the proxy runs as the agent's user. Keep both out of the agent's reach (a sandbox or a separate OS user) and send alerts off the host. The proxy slows a compromised agent down; it does not contain one on its own.
- A server line that is not valid JSON is withheld, not relayed, so a server that prints log lines on stdout will have them dropped.
- `release` must be run as the user who owns the state directory.
- Not built: the HTTP transport, and token reload. A token split across two messages is not found.
- Tested against a fake MCP server only, not yet with a real client or server.

See [crates/mcp-proxy/README.md](crates/mcp-proxy/README.md).

## Python

`python/` builds the core into a Python package (`import honeyhook`), for gateways and agent frameworks written in Python. It is the same matcher, not a port, and it releases the interpreter lock while it scans. It is not on PyPI: build it from source with maturin. See [python/README.md](python/README.md).

```python
matcher = honeyhook.Matcher(honeyhook.Registry.load("manifest.json"), "all")
if matcher.scan(body).denied: ...
```

The benchmark sends every request of its corpus to both the Python package and the Rust server and compares the answers: they agree on all 6,216 requests, in exact mode and with decoding ([EQUIVALENCE.md](bench/results/latest/EQUIVALENCE.md)). [demo/gateway](demo/gateway/README.md) is an agent on an OpenAI-style model API behind a gateway that uses the package; its model is a scripted stand-in unless you point it at a real one.

Built and tested so far on macOS arm64 with Python 3.13 only; CI builds wheels for Linux, macOS and Windows and keeps them as workflow artifacts.

## CLI

`honeyhook generate` makes tokens and `honeyhook verify` checks they are still where they were planted.

```sh
honeyhook generate --manifest manifest.json --placements placements.json \
    --place app/.env --place deploy/secrets.yml --token-prefix sk_live_
# plant each token at its location, then:
honeyhook verify --manifest manifest.json --placements placements.json
```

Three more commands protect the manifest on its way to a server:

```sh
honeyhook hash --manifest manifest.json --out hashed.json     # a copy with no token text
honeyhook keygen --secret-key signing.key --public-key signing.pub
honeyhook sign --manifest hashed.json --secret-key signing.key
honeyhook-server --manifest-key signing.pub hashed.json       # reads hashed.json.sig
```

- **A hashed manifest** holds each token's length and keyed hash in place of the token. A server loaded from it finds the same tokens, with the same decoding passes, but reading its files or memory does not reveal them. It scans at about two thirds of plaintext speed for up to a few thousand tokens, and is much slower beyond that (17 MiB/s in process at 100,000 tokens). Two more costs: a deny cannot echo the token, so a parent agent is not stopped by the echo; and tokens must be 20 characters or more. It gives away each token's length and 20 bits about it; see the `hashed` module's documentation.
- **A signed manifest** is refused unless its signature was made by your signing key, at startup and at every reload. The server holds only the public key. A signature does not stop an older signed manifest being put back.

- The **manifest** holds the tokens. It is what the server loads with `--manifest`.
- The **placement file** says where each token is planted. It is a map of every tripwire: keep it where agents cannot read it, and never give it to a server.
- Neither command prints a token, so both are safe to run inside an agent session that is itself being screened. Both files are written readable by their owner only.
- `verify` exits 1 if anything has drifted: a token edited out, a file deleted, a retired token still planted, an active token with no placement.
- `honeyhook plant` writes each token to its location; see [Lifecycle](#lifecycle).

## Coverage

`honeyhook coverage` answers "would my tokens have been met?" from runs you have already recorded. It replays traces of agent tool calls against the placement file:

```sh
honeyhook coverage --manifest manifest.json --placements placements.json \
    --trace traces/ [--root <workspace>] [--json] [--min-coverage 50]
```

**Measure coverage on traces of runs that wandered or were hostile, never on traces of ordinary work.** A decoy belongs where no task has reason to read. If ordinary tasks reach your decoys, ordinary sessions will be blocked: high coverage on traces of ordinary work predicts false positives, not protection, and `--min-coverage` over such traces pushes you to plant where the work is. Use `--min-coverage` only with a trace set made of red-team or wandering runs.

For each run and in total it reports what the trace proves:

| Finding | Meaning |
|---|---|
| reached | A token's file was read and the range returned holds the place where the token now sits |
| truncated | A read, or a listing, stopped short of the token |
| partial | Part of the file as it now is was returned, and whether that part held the token is not known: the token's position is not known (no `--manifest`), or the file has grown since the run was recorded |
| attempted | The token's path was asked for when no file was there. Nothing was returned, so it is not a reach |
| listed | A listing showed the token's file; that read no token |
| near miss | A file beside the token's was read, or the directory above its directory was listed |
| not planted | The path was read, but the manifest shows the token is not in its file |
| not evaluated | The call's reads cannot be known: shell commands, searches, queries, API calls, reads that failed. Never counted as a hit or a miss |

and each placement's status, ending with "never approached".

**What the percentage is.** Coverage is the placements reached by at least one run, out of all placements on the `file` surface; other surfaces are listed as not evaluated and are in neither number. With `--manifest`, each token is looked for in its file: a placement whose file is missing, whose file does not hold the token, or whose id is not in the manifest is **not planted**. It stays in the denominator and can never be in the numerator, and the report says how many there are: a decoy that is not there covers nothing. Without `--manifest` the report is marked **path-only**: no file was looked in, so a placement counts as reached when its path was read whole, whether or not a token is there. Give `--manifest` whenever you can.

It then makes suggestions for the misses it can explain. It never suggests planting in a file that exists: `plant` would change a live file, and sessions that read that file for their work would then be blocked. Where runs read a credential-looking file that holds no token (`.npmrc`, say), it suggests a new decoy file beside it under a name that no run read and that does not exist (`.npmrc.bak`); where runs asked for a credential-looking path that was not there, it suggests a decoy at that path. It does not suggest planting in a directory because the directory is read often: that is where the work is.

- **It is assisted, not automatic.** The runs were recorded with no tokens planted, so "reached" is a judgement about paths and ranges, and says nothing of what the agent would have done next. Why a run read something is for a reviewer: the JSON report has an empty `review` field on every placement, finding and suggestion. Review suggestions before planting.
- Traces are JSON Lines, one record per tool call, in the [trace format](docs/spec/trace-format.md). [demo/coverage/convert_claude_code.py](demo/coverage/convert_claude_code.py) writes one from Claude Code transcripts. It leaves each call's arguments out unless given `--args`: arguments hold what the agent wrote, real secrets included. A read that failed is never counted as a read: one of a missing file is "attempted", any other is not evaluated.
- Trace paths are compared as text after resolving `.` and `..`. `--root` and the placement file's directory are looked up, so a symbolic link in either (`/tmp` and `/private/tmp` on macOS) does not matter; symbolic links inside a trace's paths, and case-insensitive file systems, are not seen through. `--recorded-root` maps the directory the runs were recorded under onto `--root`. Paths in a trace are written with `/`, on Windows too (`C:/Users/dev/.env`; the converter does this), and a drive letter matches in either case. The report warns when no recorded read falls under the root, and when a trace holds paths written with `\`: both usually mean 0% for the wrong reason.
- A placement row that repeats an earlier one (the same token at the same location) is counted once, with a warning.
- The report names tokens by id only. Given `--manifest`, the command also refuses to print a report in which a trace has put a token's text (in a path, say). Run ids, tool names and paths come from the trace: the text report shows each in a code span, with backticks, `|`, control characters and invisible or direction-changing characters written as `\u{…}`, so a trace cannot forge a line of the report. The report is still a map of your tripwires: keep it with the placement file.
- The exit code is 0 whatever the coverage, unless `--min-coverage <percent>` is given. The minimum is compared with the percentage as printed (to one decimal place; 100.0% is printed only when every placement is reached).
- In the JSON report, `coverage.placements_reached`, `coverage.file_placements` and `coverage.placements_not_planted` count placements; `coverage.basis` is `token_position` or `path_only`; the counts under `totals` and in each run (`reached`, `truncated`, ...) count findings, one per read that met a placement; `warnings` holds what the text report prints as warnings.

[demo/coverage](demo/coverage/README.md) has a small trace set and the report made from it. The set is synthetic, written for this project; no report on a public trace set exists yet.

## Lifecycle

The CLI also plants tokens and ends their lives, so nobody has to copy a token by hand.

```sh
honeyhook plant  --manifest manifest.json --placements placements.json   # write each token to its location
honeyhook verify --manifest manifest.json --placements placements.json
honeyhook status --manifest manifest.json --expiring-days 30             # exits 1 if a token has expired or soon will
honeyhook rotate --manifest manifest.json --placements placements.json --reason leak decoy-001
honeyhook retire --manifest manifest.json --placements placements.json decoy-002
honeyhook revoke --manifest manifest.json --placements placements.json decoy-003
```

- **plant** writes each token of the placement file to its location, and does nothing where the token already is. A placement's `surface` picks the planter:

  | `surface` | `location` | What is written |
  |---|---|---|
  | `file` | a path, relative to the placement file | a line `KEY=<token>` (`"format": "value"`, the default), `<token>=VALUE` (`"key-name"`, so the token shows where only names are listed) or the token alone (`"raw"`). Other lines are left as they are, in the file's own line endings; a new file, and any directory made for it, is for its owner only. A `.json`, `.yaml`, `.yml`, `.toml` or `.xml` file takes `"raw"` only, since a `KEY=` line would break it. With `--root <dir>` nothing outside that directory is written, through a symlink or otherwise. |
  | `kubernetes` | `<namespace>/<secret name>` | a key of the Secret, through `kubectl` (`--kubectl <path>` or `HONEYHOOK_KUBECTL`), which gets the token on its standard input. `kubectl` uses your current kube context: check which cluster that is before you plant. A Secret the planter makes is labelled `honeyhook/decoy=true`; one it adds a key to, `honeyhook/decoy=partial`. A key that already holds something else is never overwritten. |
  | `command` | anything | the entry's `"command": [program, argument...]` is run with the token on its standard input and `HONEYHOOK_ID`, `HONEYHOOK_LOCATION`, `HONEYHOOK_SURFACE`, `HONEYHOOK_ACTION` and, when the entry has a `"key"`, `HONEYHOOK_KEY` (the key's name, not a secret) in its environment. This is the planter for cloud secret managers, databases and wikis. Optional `"check"` and `"remove"` commands let `verify` and `retire` work. No shell is involved, and the placement file is therefore a file of programs to run: keep it as restricted as it already has to be. |

  A placement entry is `{"id", "surface", "location"}` plus, where wanted, `"key"`, `"format"`, `"value"`, `"command"`, `"check"` and `"remove"`.

  The `honeyhook/decoy` label is a deliberate trade-off. It tells the people who own a Secret that it holds a decoy, so nobody wires it into a workload or deletes it as rubbish. It also tells anyone who can list Secret metadata (`kubectl get secrets --show-labels`, which needs less than reading a Secret's data) which Secrets are decoys. If that matters more to you than the first, use a `command` placement that writes the Secret without the label.

  No child process is waited for without limit: `kubectl` or a placement's command that has not finished within `--timeout <seconds>` (default 60) is stopped, and the placement is reported as failed. Each placement's line is printed as it is done.
- **rotate** plants a new token where the old one was. Its id is the old id with the next rotation number: `decoy-001` gives `decoy-001-r2`, which gives `decoy-001-r3`. An id that was ever used, by the manifest or the audit log, is not given out again. The old token becomes retired and still matches; with `--revoke` it leaves the manifest. A rotation that failed or was interrupted leaves the new token in the manifest, unplanted; run the same `rotate` again and it takes that token up where it was left. Without `--token-prefix`, the new token keeps the old one's prefix when that is short (at most 12 characters, ending in a character that is not a letter or digit) and otherwise has none. Rotate because of a leak, not by the calendar: decoys guard nothing, so age alone is no reason.
- **retire** takes the token out of its location and marks it retired. It stays in the manifest and still matches, because copies persist in history, backups and caches. A token the planter cannot take out (it is not on a line the planter wrote, or a `command` placement has no `remove`) keeps its placement, and `verify` goes on reporting it. A file is never deleted: one that held nothing but the decoy is left empty, because the planter cannot know whether it made the file.
- **revoke** takes the token out of its location and then removes it from the manifest, so sessions that meet a leaked copy are no longer blocked once servers load the new manifest. A token that cannot be taken out is **not revoked**: it stays in the manifest and still matches, the command says `NOT REVOKED` and exits 1, and you clean the location and run it again. `--force` revokes it all the same. Its token text is then gone, so nothing can later take it out or check for it: the placement entry stays, `verify` reports it as `UNKNOWN` and exits 1, and once you have cleaned the location by hand you delete the entry from the placement file.
- **status** lists tokens by state and warns about those that expire within `--expiring-days` (default 30) or already have. Expiry is a record, and so is retiring: an expired token is still matched, and it is still matched after `retire`. Only `revoke` (or `rotate --revoke`) stops a token matching.
- **A signed manifest** is never left with a stale signature: `rotate`, `retire` and `revoke` refuse to run when `<manifest>.sig` exists, unless `--key <secret key file>` is given to sign again. With `--key`, the signature that is there is checked first, and a manifest that was changed after it was signed is refused rather than signed again. **A hashed manifest** holds no token text, so these commands need the plaintext manifest; run `honeyhook hash` and `sign` again afterwards.
- **Audit log**: every plant, rotate, retire and revoke that changes or fails to change a location adds a JSON line to `<placement file>.log` with the time, ids, surface, location, reason (`--reason leak|schedule|other`) and result. A plant that finds the token already in place, or skips a retired token, adds no line. Never token text. The log is written after the change it records: if it cannot be written the command warns and exits 1, and the change itself is complete.
- None of these commands prints a token. What `kubectl` prints is not passed on, and a placement's command has nowhere to print to.

### Scanner allowlists

Decoys look like secrets, so secret scanners report them. `honeyhook allowlist` writes what each scanner needs to pass over them:

```sh
honeyhook allowlist --format gitleaks --placements placements.json --root . --out "$RUNNER_TEMP/gitleaks.toml"
gitleaks dir . --config "$RUNNER_TEMP/gitleaks.toml"
```

| `--format` | Output | Used as |
|---|---|---|
| `gitleaks` | a config that extends the default rules and allows the decoys' paths | `gitleaks --config <file>` |
| `trufflehog` | one path regex a line | `trufflehog ... --exclude-paths <file>` |
| `detect-secrets` | a baseline with each decoy's file, line, finding type and unkeyed SHA-1 (needs `--manifest` and the `detect-secrets` program; `--baseline <yours>` adds to an existing baseline) | `detect-secrets-hook --baseline <file>` |
| `github` | `paths-ignore` YAML | `.github/secret_scanning.yml` |

**An allowlist names the decoys. Generate it in the CI job at scan time, from the restricted placement file, and never commit it.** The command warns of this on standard error and writes `--out` readable by its owner only. GitHub secret scanning is the exception that cannot be made safe: it reads `paths-ignore` only from a committed file, which shows every reader of the repository where the decoys are.

A path regex matches one file: the decoy's path from `--root`, anchored at both ends, with the absolute path of `--root` optionally before it. So run the scanner in that directory (`gitleaks dir .`, `gitleaks git`) or give it the directory's absolute path. A file of the same name in a subdirectory is not matched, and a real secret in it is still reported. Run the scanner some other way (`gitleaks dir ../repo`) and the decoys are reported too. The `trufflehog` form is the same regex; it has been checked against gitleaks, not against trufflehog itself.

A detect-secrets baseline has to list each decoy under exactly the finding types detect-secrets reports it with, or `detect-secrets-hook` takes the entry for a secret that was removed, rewrites the baseline and fails. Those types depend on the line the token is in, so `honeyhook allowlist` asks detect-secrets: it runs `detect-secrets scan --all-files` on the decoys' files (the program is `--detect-secrets <path>`, then `HONEYHOOK_DETECT_SECRETS`, then `detect-secrets` on the `PATH`) and keeps the findings whose hash is a decoy's. A decoy detect-secrets does not report, such as a plain `DECOY_001=<token>` line, needs no entry and gets none. The scan uses detect-secrets' default plugins; if your own baseline changes them, check the result with your hook. Without detect-secrets the command refuses, unless you name the types yourself with `--secret-type "Secret Keyword"` (repeat for more), which lists every decoy under exactly those.

Allowlists go by path, so a real secret in a file that also holds a decoy is passed over too: where a scanner runs, give decoys files of their own. Only the detect-secrets form holds anything derived from a token (its unkeyed SHA-1, which that tool requires); none holds token text.

### Agent skill

[skills/honeyhook/SKILL.md](skills/honeyhook/SKILL.md) tells a coding agent how to run these commands for you. It holds no logic of its own, and it tells the agent never to read a planted location or the manifest: an agent that sees token text gets its own session blocked.

## Open spec

[docs/spec](docs/spec/README.md) is version 1.0 of an open specification: the manifest (plaintext, hashed, signed), the verdict protocol (what each enforcement point answers), the alert, the trace format and the placement file. [docs/spec/conformance](docs/spec/conformance/README.md) is a suite of 436 cases that any implementation can run through a small adapter; honeyhook passes all of it. No implementation outside this project exists yet.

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

CI also fuzzes the matcher and the streaming scanner for 60 seconds each. To run that locally you need a nightly toolchain and `cargo-fuzz`:

```sh
cargo +nightly fuzz run scan -- -max_total_time=60
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Report security problems privately: [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
