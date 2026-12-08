# Decisions

Why honeyhook is as it is: the choices made while building 0.1, 0.2 and 0.3, what each left out, and why. Entries are grouped by area, and each says which release it dates from. Where a later release changed a decision, the entry says so. How the parts fit together is in [DESIGN.md](DESIGN.md); what is planned is in [ROADMAP.md](ROADMAP.md).

"Upstream" is [`anthropics/honeytokens`](https://github.com/anthropics/honeytokens), the reference hook server that honeyhook's hook server derives from.

## Core matcher

**Tokens and the generator (0.1)**

- Token rules are upstream's: 8 to 256 printable ASCII characters, with the same excluded characters, so that a token survives JSON without escaping.
- The generator's random part is letters and digits only, drawn without bias, 32 characters by default. An optional prefix makes a token look like the key that belongs where it is planted; the prefix does not count towards the entropy floor.
- Entropy floor: a generated token carries at least 16 random characters (about 95 bits). Upstream's 8-character minimum is still accepted on load, for compatibility, with a warning. The reason for the floor is an estimate made at design time: at 100,000 tokens and a 64 MB body, 8-character tokens would give roughly one false hit per 1,000 requests on random printable data, and more on base64-heavy bodies.
- The core has no randomness of its own. The caller passes in a random source, and the CLI passes the operating system's.
- Not built: token shapes that look like a JWT or a hostname.

**Passes (0.1)**

- No decoding pass is on by default. A matcher runs the exact pass only until the host enables others, and the hook server with no options does the same, so the default path is upstream's. `--passes` turns decoding on.
- The passes are JSON string unescaping, percent-decoding, base64 (standard and URL-safe) and hex. They were chosen by how often each encoding occurs naturally in agent traffic, not by what an evading agent could do: every request body is JSON and tool results are often JSON nested in JSON; Kubernetes Secrets, attachments and JWT segments are base64; `xxd -p`, byte lists and fingerprints are hex; query strings and form bodies are percent-encoded.
- Hex is decoded when contiguous, space-separated, colon-separated or line-wrapped. Dump layouts that add an offset column and an ASCII column (plain `xxd`, `hexdump -C`) are not decoded.
- Base64 and hex runs are decoded at every alignment (four for base64, two for hex), so a token is found when the run's true start is ambiguous, for example when a path or an identifier runs straight into the encoded data.
- Not built: reversal, separator stripping and case folding.

**Limits and the third outcome (0.1)**

- Decoding is nested to a set depth with a budget on bytes decoded and on time spent, so that a crafted body cannot stall the matcher. The core's defaults are two layers and 256 MiB, with no time limit unless the host sets one, because the core has no clock on every target.
- The hook server and the Envoy filter set a time limit themselves. After the `v0.3.0-rc.1` tag the hook server's default became 3,000 ms (it was 5,000 ms; the Envoy filter's still is), and it accepts an optional deadline for the whole request, `--verdict-timeout-ms`.
- The exact pass over the raw body always runs to completion first. A token present byte for byte is denied whatever the budget.
- An exhausted budget is a third outcome, not a silent allow. Otherwise junk padding placed ahead of a token would be an evasion. The enforcement point applies its own policy, and an alert is raised either way.
- The hook server has no default policy for an exceeded decode budget: turning on any decoding pass requires `--on-budget-exceeded allow` or `deny`, so the choice is always written down. With no decoding pass on, an incomplete scan is denied.
- When the hook server is unreachable or late, the caller's own failure setting decides, as with upstream.

**Matcher and verdict (0.1)**

- A matcher is compiled from one registry snapshot. On reload the host compiles a new matcher and swaps it in; scans in flight finish on the old one.
- The exact pass builds the same full DFA as upstream up to 4 MiB of token text, which covers 100,000 tokens of 32 characters, and a compact automaton above that.
- A deny carries the token id and the pass that matched. A deny from the exact pass also carries the byte offset; after decoding, positions no longer map onto the body.
- Echoing the token text in the deny reason is on by default at the hook server, as upstream does, so that a blocked subagent's error also blocks its parent. It can be turned off. This is the one place token text leaves the matcher: alerts, logs and metrics carry token ids only.

**Manifest and placement file (0.1)**

- Both files are JSON with a `version` field. The verdict protocol and the alerts are JSON too, so one parser serves all three.
- They are two files, joined by token id, because a list of placements is a map of every tripwire even when the tokens are hashed. The manifest holds no placements; the placement file is never given to a server.
- Both are written readable by their owner only. A relative location is relative to the placement file.
- Manifests were unsigned in 0.1; signing came in 0.2 (see below).
- Tokens loaded from upstream's tokens file get the ids `canary-1`, `canary-2` and so on, which is what upstream returns as `reference_id`.

## Streaming

All from 0.2.

- The streaming scanner keeps the last part of what it has seen (the window) and scans it again together with the start of each new chunk. This reuses the whole-body matcher unchanged, so the two cannot drift apart.
- Window size: the longest token's length minus one byte for the exact pass, which is exact; with any decoding pass on, 36 times the longest token plus 64 bytes. An encoded token that straddles a chunk boundary is found if its encoded form fits in the window. 36 covers two nested layers of the most verbose encoding (`\uXXXX`, six characters per byte). The host can set a larger window.
- The decode budget applies to each chunk separately, not to the stream as a whole. A total per stream is the host's to enforce, since it knows when a stream ends.
- After a deny the scanner keeps answering deny; it does not look for further tokens.
- The hook server receives whole bodies and does not use the scanner.

## Hot reload

All from 0.2.

- Reloading is off unless `--reload-secs <n>` is given, so the server with no options still behaves as upstream does.
- The server polls the file instead of using operating-system file events or a signal. Polling needs no new dependency and no unsafe code, and works the same on every platform and on network and container-mounted files, where file events are unreliable.
- A change is loaded only when two checks in a row see the same contents. This keeps a half-written file from being loaded as a shorter token list. The file should still be replaced by rename.
- A file that does not load leaves the previous token set in force. The failure is logged once per distinct bad file, not at every check.
- The watcher keeps a SHA-256 digest of the loaded file, not its contents, so no second copy of the tokens is held.
- Only the tokens file reloads. The signing secret and the command-line options need a restart.

## Alerts

From 0.2 unless marked.

- Event format: OCSF Detection Finding (class 2004), schema version 1.3.0, with the security control profile for the action and disposition. A deny is "Denied / Blocked", a dry-run hit is "Allowed / Logged", and an exceeded budget follows the fail-open or fail-closed answer. Sample events pass the public OCSF validator for 1.3.0 with no errors or warnings.
- honeyhook's own fields (token id, tenant, pass, enforcement point, dry-run) go under `unmapped`, which is where OCSF puts what it has no attribute for. The request's own id goes in `metadata.correlation_uid`.
- Placement is not in the event. The enforcement point never holds the placement file, by design; a consumer joins on the token id.
- The event is built in the core crate, which has no file or network code. Delivery is a separate crate, `honeyhook-alert`, shared by every enforcement point.
- Alerts never delay a verdict. They are written from a queue of 1,024; when the queue is full, new alerts are dropped and the drop is logged. In 0.2 one thread wrote to every target from one queue. After the `v0.3.0-rc.1` tag each target got its own queue and writer, and the hook server logs cumulative delivery, drop and failure counts.
- Webhook targets are plain `http://` only, tried twice, optionally signed the Standard Webhooks way. A TLS client would be the largest dependency in the project, so `https://` is refused with a message that says what to do instead. This is a known limit.
- Alerts are off unless `--alerts` is given.
- Outputs are stdout, a file and a webhook. There is no message-bus dependency.
- Caller context (after 0.3.0). An alert can say who and what made the request: `actor_id`, `source_application`, `session_id`, `model`, `agent_id`, `run_id`, `task_id`, and `labels`. Every one is optional, and with none the event is byte for byte the 0.3.0 event. The hook server takes the first four and the labels from the request body without being asked, so its alerts changed for requests that carry them; there is no option to turn that off, because an option nobody sets is one more state to test and the members are what a responder asks for first.
- They go under `unmapped`, beside honeyhook's other members. OCSF has `actor` and `user` objects, but filling them means choosing among several attributes for values that are only claims, and a consumer already reads `unmapped.token_id`. One flat place, with names a query can use, was worth more than a fuller mapping. The spec lists the mapping as an open point.
- Names: a member that ends in `_id` holds an identifier, opaque or chosen by the host; a bare word holds a name. This is the convention `token_id`, `verdict_reference_id` and `tenant` already had. `source_application` is what the request came through and `agent_id` is which agent.
- `session_id` is a new member and `session` is not renamed. `unmapped.session` is the MCP proxy's own session name and is in spec 1.0; changing its meaning is not allowed in 1.x.
- No email address. The inference hook's request carries one, and the hook server does not read it. Alerts go to log pipelines that many people and some agents can read, and the opaque account id is enough to find the person where that is allowed. There is no option to turn it on: an option would be one more thing to get wrong.
- A value is left out, never cut short. A cut session id looks like a whole one and joins to the wrong record or to none; an absent one is plainly absent. The limit is 256 bytes, the limit the Envoy filter already had for a request id.
- A value from a request is screened with the request's matcher and passes, like the request id and the MCP tool name before it. The check is one function in the core, so that five enforcement points cannot drift apart. A value from the operator's command line is checked for form at start and not screened per alert, as the proxy's session name is not.
- The values that pass are screened once more joined together, in a fixed order, and all left out if that finds anything. Screened one at a time, a token cut in two across `session_id` and `model` was written in two pieces. All of them go, not only the two that met: which two is not known without more scans, and an alert without its caller context is still an alert. Labels the operator set stay. The check finds pieces that are next to each other in that order and no others; pieces further apart are in separate members and are both written. The price is that under small decode limits a set of clean values that joined looks like base64 can go over the budget and be left out.
- At the gateway the values, and the request reference, must pass two matchers when a tenant has its own: the one for every tenant and the request's. Nothing makes the first cover the second, since a `MatcherSet` can be built by hand with other tokens or passes for a tenant.
- A value may not hold a control character, U+2028 or U+2029, or an invisible format character (zero-width characters, directional marks, overrides and isolates, the byte order mark). Some log shippers, and Python's `splitlines`, end a line at the first group, and the second can hide or reorder what a terminal shows. The list is given by code point and is fixed, so that two implementations agree and a new Unicode version changes nothing.
- Only the first label with a given key from a request is looked at, whether it is kept or dropped. The other way round, a request could send a bad value and then a good one and choose what is written.
- No agent, run or task at the hook server. Claude's request does not carry them, and inventing them from other fields would be a guess written down as a fact. `source.application` is the nearest thing and has its own member. A host that runs its own agents says which at the gateway, the MCP proxy or in Python.
- The hook server reads the caller's members only when it writes an alert, so an allowed request pays nothing, and only after it has sent the verdict, so no reply waits for it. The alert keeps the time of the verdict. The work stays on the thread that served the request: handing the body to the alert writer would let 1,024 queued alerts hold 1,024 bodies of up to 64 MiB.
- It does not parse the body into a tree: a body can be 64 MiB. One pass over the top-level object steps over every value without decoding it, takes the five wanted members as the text they have in the body, and stops when it has seen all five. Only a short JSON string among them is decoded, so a long or escaped value costs no copy, and a bad value in one member (a number too large to hold, half a surrogate pair) loses that member and no other. Measured on Apple Silicon: about a microsecond when the members come before `messages`; about 20 ms for a 32 MiB body when they come after; and for the worst 64 MiB bodies a request can be made into, 75 to 190 ms (eight million members in `actor`, one member name of 64 MiB written in escapes, which the parser decodes before it can be compared). The cost is `serde` as a direct dependency of the server, and `serde_json`'s `raw_value` feature; both crates were already in the tree.
- Labels are bounded: at most 16, keys of 64 characters from a small alphabet, values of 256 bytes. An alert is written while a request waits, and a request must not be able to make it large or slow. The hook server looks at no more than the first 64 members of `metadata` for the same reason.
- Label values are strings only. A consumer can then index every label the same way, and there is no question of how a number or a nested object is compared.
- A label that breaks a rule is dropped, not cut short and not an error, when it came from a request: a request must not be able to stop an alert. The same label on the command line is an error at start: the operator should hear of a mistake.
- The operator's labels are all written and the request's fill what room is left, in order of key. A request cannot push out a label the operator set.
- `ScreenLayer::alert_label` returns a `Result`, unlike the layer's other settings, which take values that are already valid by their type. A label has rules, and dropping a bad one in silence would hide a mistake.
- Still open in the core: an alert field for the tool name (the MCP proxy adds it under `unmapped` itself), alert wording that fits a tool result, and a finding of its own for an oversized body (the gateway words it as a decode-budget finding).

## Signed and hashed manifests

All from 0.2.

- Signature scheme: Ed25519, detached. The signature is in a second file, `<manifest>.sig`, over the manifest's exact bytes with a fixed context prefix, so the manifest stays plain JSON and needs no canonical form. The enforcement point holds only the public key (`--manifest-key`); the secret key stays with whoever runs `honeyhook sign`. Signing is opt-in.
- A signature is checked before the manifest is read, at startup and at each reload. A manifest that fails leaves the previous token set in force.
- Not covered: replay of an older, validly signed manifest. The manifest has no sequence number.
- Hashed mode: a hashed manifest holds, per token, its length, a 20-bit tag and an HMAC-SHA256 under a per-manifest salt. The matcher keeps a rolling hash per token length, and computes the HMAC only for windows whose tag is listed. A match needs the full HMAC to agree, so hashed mode adds no false positives.
- The salt travels in the manifest. It is not a secret key: the protection is the tokens' own randomness. So no key has to be delivered to servers.
- Known leak, by design: each token's length and 20 bits about it. Hashed mode therefore refuses tokens under 20 characters, and takes at most 8 different token lengths per manifest.
- A hashed server cannot echo the token in a deny reason, so the parent-agent stop that the echo gives is lost in hashed mode.
- The default registry mode stays plaintext, which keeps the upstream-compatible path the default. Hashed mode is chosen by handing the server a hashed manifest.
- `Entry::token()` and `Hit::token()` return an `Option`, because a hashed registry has no token to give. This was a breaking change to the core API, made before 1.0.

## Gateway middleware

All from 0.2.

- Crate `honeyhook-gateway`, a Tower layer. The layer takes the budget policy as a required argument, so there is no default to get wrong.
- Replies use the hook server's deny JSON. Status: 403 for a token or an exceeded decode budget under `Deny`; 413 for a body over the limit under `Deny`; 400 for a body that cannot be read. After review, a compressed body (`Content-Encoding`) is not screened: 415 under `Deny`, forwarded with an alert under `Allow`.
- Body limit 64 MiB by default, which is also the most one request can hold in memory. Under `Allow`, the first 64 MiB is still screened and the rest is forwarded unscreened.
- The scan runs inline in pieces of 64 KiB, yielding to the executor between pieces, with no dependency on an async runtime. An encoded token across a piece boundary is found under the stream scanner's window rule.
- Tenant comes from a header only; an unknown or missing tenant falls back to the all-tenants token set.
- The request reference in an alert is taken from a header (default `x-request-id`), and dropped if it contains a token.
- Dry-run forwards and reports; a fail-open result is reported as allowed, as in the hook server.
- Not built: response-body screening, route-based tenants, a whole-stream time budget, a benchmark of the middleware.
- Still open in the core: a stream scanner that owns its matcher, and one shared home for the deny wording.

## Envoy filter

All from 0.2.

- Binary `honeyhook-envoy-filter`: an `ext_proc` gRPC server, using tonic for the codec and hyper's HTTP/2 server directly. Tonic is held at 0.14.5, the newest that builds on Rust 1.85.
- The Envoy and xDS protobuf files are vendored at pinned commits, and the generated Rust is checked in, so a build needs no `protoc`. NOTICE lists them.
- Enforcement needs Envoy's `BUFFERED` or `BUFFERED_PARTIAL` body mode. `STREAMED` is accepted but documented as detection with a late cut-off, because Envoy forwards chunks as they are answered.
- "Not fully screened" covers four cases, all answered by `--on-budget-exceeded`: decode budget exceeded, a body Envoy cut short, a message over `--max-message-mib`, and an Envoy configured to send no body. The option is required when a decoding pass is on; otherwise it defaults to deny.
- `FULL_DUPLEX_STREAMED` and `GRPC` body modes are refused. In observability mode the filter alerts and sends no answer.
- Token echo is off unless `--echo-token` is given.
- Not built: TLS or authentication of Envoy, per-tenant token sets, a whole-stream decode budget, a container image.

## MCP proxy

All from 0.2.

- Binary `honeyhook-mcp-proxy`, stdio transport only, built against MCP revision 2026-07-28 with the older message shapes still handled. No async runtime and no new dependencies.
- Quarantine is required, not optional. The hook server stops a session because the token stays in the transcript. The proxy withholds the token, so without quarantine the agent would simply continue, and could use the errors to learn which locations are decoys.
- Every line the server writes is scanned, not only tool results, twice where it matters: as wire bytes, and as the agent would read it (JSON strings unescaped, neighbouring text items joined).
- On a hit the message is replaced by a JSON-RPC error (`-31001`), an alert is raised and the session is quarantined. Quarantined calls get `-31002`; a message withheld for an exceeded budget gets `-31003` and does not quarantine.
- Quarantine is a record at `<state-dir>/<session>.json`, read at every request, so a release needs no restart. An unreadable record counts as quarantined. `initialize`, `server/discover`, `ping` and `tools/list` still work under quarantine.
- Release is a separate command that records who and when, and asks for the session name at a terminal unless `--yes` is given. It is a speed bump: with stdio the proxy runs as the agent's user. The [proxy's README](../crates/mcp-proxy/README.md) says what the operator must do about it.
- Dry-run relays everything, alerts, and never quarantines.
- Accepts signed and hashed manifests (`--manifest-key`).
- One tenant per proxy instance.
- Not built: Streamable HTTP, token reload, a release alert, Windows.

## Shared enforcement crate

- The option parsing, token loading, reloader and deny replies that were copied in three binaries (hook server, Envoy filter, MCP proxy) were moved to one crate, `honeyhook-enforce`, after the review of `v0.2.0-rc.1`. The Envoy filter gained `--manifest-key` with it. (0.2)

## Python package

All from 0.2.

- The package is a thin wrapper around the Rust core, not a second matcher. Both languages then give the same answers at the same scan speed, and a detection bug is fixed once: two matchers that disagreed on an encoded token would mean one was silently missing detections.
- PyO3 with maturin; one abi3 wheel per platform for CPython 3.11 and later. 3.11 is the first stable ABI with the buffer protocol. Free-threaded CPython and PyPy are not supported.
- `python/` is its own Cargo workspace, as `fuzz/` is, so the main workspace needs no Python headers. Its version is kept in step with the workspace by hand.
- Every scan releases the interpreter lock. `bytes` is scanned in place; other buffers are copied first, because another thread could change them meanwhile.
- Token text is reachable only through `Verdict.reveal_token()`, for a deny reason that echoes the token. It is not in `repr`, not an attribute, and not picklable. It is `None` for a hashed registry.
- A panic becomes a Python exception; this crate does not abort on panic.
- Wheels are built and tested in CI on every change. Since 0.3.0 the manual publish workflow uploads them, with a source package, to PyPI.
- Licence exception for this crate only: `target-lexicon` (Apache-2.0 WITH LLVM-exception), a build-time dependency of PyO3 that is not linked into the wheel.
- Not built: an sdist, a separate documentation site (the examples are in [python/README.md](../python/README.md)), `generate` from Python.

## Benchmark

**Harness and speed (0.1)**

- An adapter is a program started once with the path of the token list. It prints `ready`, then reads request file paths from stdin, one per line, and prints one answer for each. One long-lived process lets a server detector start once, and passing paths keeps binary request bodies out of the protocol.
- honeyhook and upstream are both tested through their real interface: one shared adapter starts the server binary, then signs and posts each request as Anthropic would. A third, twenty-line reference adapter is the example to copy.
- The transform catalogue is not the matcher's decoder list. It deliberately includes transforms honeyhook does not decode.
- Speed is measured in two layers that are never mixed: `bench/speed.py` is the end-to-end load tool (Python standard library, raw sockets, requests signed before the clock starts), and `crates/core/benches/scan.rs` is the in-process `criterion` benchmark. Results are committed in `bench/results/latest/SPEED.md` and `crates/core/benches/RESULTS.md`.
- The end-to-end sweep's largest body is 32 MiB, because both servers refuse bodies over 64 MiB; the in-process benchmark goes to 64 MB.
- The scoreboard is the committed `bench/results/latest/SCOREBOARD.md`; CI regenerates it and fails if the committed copy is out of date.
- Not built: a chart of recall against throughput. The scoreboard and the speed table stand in for it.

**Equivalence (0.2)**

- Equivalence of the Python package and the Rust server is checked request by request, not only by comparing totals: `bench/equivalence.py` sends the whole corpus to both, in exact mode and with all passes, and fails on any differing answer. The result is committed as `bench/results/latest/EQUIVALENCE.md` and CI checks it is current.
- The Python entry point is not added to the main scoreboard, which stays buildable without Python wheels.

**Tiers 3 and 4 (0.3, corpus 0.2.0)**

- Tier 3 has 18 transforms.
- Tier 4 has 8 fixed tokens with 13 variants each, nine made by script and four written once by a model, all committed in `bench/tier4.json`. No person has reviewed the model-written ones.
- Tier 4 tokens are given to every detector, a verbatim control shows they were loaded, and harmless strings spelled out the same way join the negative set.
- Tier 4 is scored apart and reaches no recall figure: it is beyond any string matcher, and is included as a known limit.

## Demos

- The five-minute demo is `demo/run.sh`: Docker, with a scripted agent session that posts signed requests to the real server. There is no model in it. (0.1)
- The non-Claude demo (`demo/gateway`) is an agent speaking the OpenAI chat completions format through a gateway built on the Python package, holding a hashed manifest. By default its model is a scripted stand-in, so that it runs in CI with no account; `MODEL_URL` points it at a real endpoint. It has not been run against a real non-Claude model. (0.2)

## Open spec

- The first version of the spec, in 0.2, was two documents in `docs/spec`: the manifest format (plaintext, hashed, signature file, keys) and the verdict protocol (verdicts, replies on each transport, reserved reference ids, MCP error codes, the OCSF alert). It was marked as not stable. It described what 0.2 did; nothing was changed in the code to suit it. (0.2; superseded by 1.0 in 0.3)
- Test vectors are in `docs/spec/vectors`, and a core test fails if the code stops producing them. The hashed vector was also recomputed from the document's text in Python. (0.2)
- Version 1.0 has five documents: manifest, verdict protocol, alert (`alert-format.md`, the OCSF mapping), trace and placement file. Under its compatibility policy a 1.x change cannot add a field to a file format, because readers refuse unknown fields; that takes version 2. (0.3)
- Recall of the decoding passes is not specified. There are two conformance levels instead: exact, which every implementation must meet, and decoding, optional and defined pass by pass through cases. (0.3)
- Spec 1.1 (after 0.3.0) adds the caller context and labels to the alert, under the policy's rule that a 1.x revision may add members to the alert. No file format changed. The suite gained a claim, `alert-context`, and 54 cases that need it, so an adapter written for 1.0 still passes; the reference adapter was left as it is to show that.
- The conformance suite (490 cases; 436 in 0.3) drives an implementation through one adapter program that exchanges JSON lines. honeyhook's adapter is a feature-gated command that calls the real code and is not in release builds. A small Python adapter that implements only the exact level shows the suite does not lean on honeyhook's internals. (0.3)
- Not in the suite: the MCP proxy's errors and quarantine, the Envoy filter, and the hook server's signature check. They are specified in text only. (0.3)
- Not specified: how tokens are generated. (0.2, unchanged in 1.0)
- No outside implementer has read or implemented the spec. (0.2, still true)

## Lifecycle

All from 0.3.

- A placement entry is `{"id", "surface", "location"}` and may also carry `key`, `format` (`value`, `key-name` or `raw`), `value`, and three commands given as argument lists: `command`, `check` and `remove`. In 0.1 only the `file` surface existed, and planting was manual.
- Three surfaces are planted and verified: `file`, `kubernetes` (location `<namespace>/<secret>`, through `kubectl`) and `command`.
- Secret-manager planters are not written per cloud. The one `command` planter runs a command the user supplies, with the token on its standard input, never in its arguments or environment; it covers cloud secret managers, databases and wikis. This keeps cloud SDKs out of the dependency tree.
- A rotated token's id is `<id>-r2`, `-r3` and so on.
- Rotation is triggered by a leak (a token copied into a ticket, log or chat), not by a schedule. Decoys guard nothing, so age alone is no reason to replace them.
- Retiring is the default end state: the placement is removed, but the token stays in the manifest and still matches, because copies persist in git history, backups and caches. Revoking removes the token from the manifest, so that sessions that meet a leaked copy are not blocked.
- Each plant, rotation, retirement and revocation is one JSON line in `<placement file>.log`.
- The lifecycle commands refuse a hashed manifest (work on the plaintext one and hash again) and refuse to leave a stale signature (pass `--key` to sign again).
- The scanner allowlist is path-based for all four scanners; the detect-secrets form adds unkeyed SHA-1 hashes, which that tool requires. The manifest's keyed hashes are not usable for this. An allowlist identifies the decoys, so it is meant to be generated in the CI job at scan time and not committed.
- The agent skill holds no logic of its own. The CLI prints token ids only and writes tokens to their locations itself, because an agent that sees token text gets its own session blocked.

**Expiry (0.3)**

- Expiry is never silent, and it is a record, not a switch. An expired token stays in the manifest and stays matched, as a retired one does.
- The warning is a log line, not an OCSF alert, written once per day for each active token inside the window (`--expiry-warning-days`, default 30) and for each expired one.
- No enforcement point rewrites the manifest: a person records the change with `honeyhook retire` or `rotate`, and `honeyhook status` lists what is due.

## Coverage

All from 0.3.

- `honeyhook coverage` reads the trace format in `docs/spec/trace-format.md`: one record per tool call, with the tool, its arguments and the paths read.
- It judges file reads identified by path. The recorded runs had no tokens planted, so it can only judge reads it can map to a location; shell commands, database queries and API calls are reported as not evaluated, never as hits or misses. It cannot model how the agent would have behaved after seeing a token.
- Classification is assisted, not automatic. The command labels what the trace proves. Categories that depend on intent are left for a reviewer to assign.
- Each placement ends as reached, truncated, partial, listed, near miss, never approached or not evaluated. Two more outcomes were added after review, before the 0.3 tag: attempted (the path was asked for when no file was there) and not planted (the manifest shows the token is not in its file).
- `--manifest` lets it find where a token sits in its file, to judge partial reads; `--recorded-root` re-bases traces recorded on another machine.
- No third-party trace set is vendored, because none has been checked for licence and format. The committed report (`demo/coverage/`) runs on a small synthetic set made for this project and labelled as such. Which public set to use is still open.

## Release and packaging

- Release archives are built by a workflow on a version tag, with SHA-256 checksums. (0.1)
- Archives are signed with GitHub build attestations (`gh attestation verify`). GitHub offers these only to public repositories, so signing applies to archives built since the repository became public. (0.1 design; in effect since 0.3)
- Archives hold four binaries: `honeyhook-server`, `honeyhook`, `honeyhook-envoy-filter`, `honeyhook-mcp-proxy`. (0.2)
- One version number across the workspace and the Python crate. (0.2)
- Code is under Apache-2.0, the same as upstream. A NOTICE file credits the upstream server that the hook server derives from. (0.1)
- Nothing was published to crates.io or PyPI before 0.3.0. From 0.3.0 the eight crates and the Python package are published by a workflow that runs only by hand and defaults to a dry run; the first upload to crates.io uses an API token, and PyPI uses trusted publishing.
