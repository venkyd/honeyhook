# Deploy the Claude Enterprise hook

Start in a test organization with Claude Enterprise Inference hooks enabled. You need a TLS endpoint for the hook and the webhook signing secret from the organization settings. Follow the [upstream deployment guide](https://github.com/anthropics/honeytokens#connecting-it-to-your-organization) for the endpoint, network allowlist, and secret rotation.

## Start in shadow mode

Install [release binaries](INSTALL.md) or build from source. The pilot commands below use the audit references and deadline options on `main`. For a published archive, use the options documented at its release tag.

```sh
cargo build --release -p honeyhook-server
```

Create a `tokens.txt` file with one decoy per line. The server also accepts JSON registries from the [token CLI](CLI.md) when you pass `--manifest`. Set `HONEYTOKENS_SECRET` through your deployment's secret mechanism before starting the server.

```sh
./target/release/honeyhook-server --no-echo-token --audit-reference-ids --alerts stdout tokens.txt
```

For an extracted archive, run `./honeyhook-server` from its directory. Configure the endpoint in Claude and select **Shadow mode** so you can observe verdicts before enforcing them. Honeyhook's `--dry-run` option returns allow for verified requests and records what it would have denied.

## Claude Enterprise pilot

1. Run an ordinary workflow and one that carries a planted synthetic decoy. Check that the hook allows the ordinary request and returns a deny verdict for the decoy request.
2. Choose Claude's **Prompt verdict timeout** and **Failure handling** explicitly. With a 5,000 ms platform timeout, start with `--verdict-timeout-ms 4000 --decode-time-ms 2500` when testing decoding. Use `--on-budget-exceeded deny` if the hook should deny verified requests it cannot fully screen.
3. Measure webhook round-trip p99 at the expected body sizes and concurrency, including the TLS proxy. The server deadline starts after it accepts the connection and is checked between stages. Leave time for queueing, network transit, and returning the verdict.
4. Enable enforcement in the test environment and repeat both requests. Join the Claude denial's `reference_id` to `unmapped.verdict_reference_id` in the SOC finding.
5. Simulate an endpoint outage and verify the configured failure behaviour. Claude's **Block the request** setting covers cases where the hook is unreachable or late. A timeout before signature verification counts as a webhook failure.

[Anthropic’s configuration and failure handling guide](https://platform.claude.com/docs/en/manage-claude/inference-hooks-configuration)

## Hook options

| Option | Effect |
|---|---|
| `--no-echo-token` | Omit plaintext decoy values from deny reasons |
| `--dry-run` | Allow verified requests and report would-be denials |
| `--passes json,percent,base64,hex` or `all` | Enable decoding before matching |
| `--on-budget-exceeded allow\|deny` | Choose a verdict for incomplete screening. Required with decoding. Exact-only mode denies incomplete scans by default |
| `--decode-limit-mib`, `--decode-time-ms`, `--decode-depth` | Set decoding limits. Defaults are 256 MiB, 3,000 ms, and two layers |
| `--verdict-timeout-ms <n>` | Set a server-side reading and screening budget from 1 to 10,000 ms |
| `--audit-reference-ids` | Put the same opaque request reference in a denial and its OCSF finding |
| `--manifest` | Load a JSON token manifest |
| `--manifest-key <file>` | Load a signed manifest with the supplied public key and a detached `.sig` file |
| `--alerts <target>` | Send alerts to `stdout`, `file:<path>`, or `http://host:port/path`. Repeat for multiple destinations |
| `--alert-label <key=value>` | Add a label of your own to every alert, under `unmapped.labels`: `env=prod`. Repeat for up to 16. The hook refuses to start on a label that breaks the rules |
| `--reload-secs <n>` | Check the token file for changes at this interval |
| `--expiry-warning-days <n>` | Log expiry warnings at startup, after reload, and daily. Defaults to 30 days. Zero disables warnings, and expired tokens still match |

## Reload and alert delivery

Publish token-file changes by renaming a complete file into place. With `--reload-secs`, the hook loads a change after two checks see identical contents. A failed reload leaves the last usable token set in service. In-flight requests finish with their original set. Changing the webhook signing secret or CLI options requires a restart.

A plaintext token match can echo the decoy in its deny reason for upstream compatibility. A parent request that carries the denial from a subagent can trigger the same decoy. Use `--no-echo-token` to omit the plaintext value. A hashed manifest holds no plaintext token values. See [manifest formats](spec/manifest-format.md) and [CLI signing steps](CLI.md#prepare-a-server-manifest).

The hook emits [OCSF Detection Findings](spec/alert-format.md), including the verified `webhook-id` as `metadata.correlation_uid` when available. Each destination has an independent 1,024-entry queue. The hook logs `alert_delivery` counters every 60 seconds for queued entries, deliveries, queue drops, and failures. Counters accumulate from startup and count delivery to each destination separately.

## What an alert says

An alert is one line of JSON. Its members fall into groups; [the alert format](spec/alert-format.md#what-is-in-an-alert) has the rules and a full example.

| Group | Members | At the Claude hook |
|---|---|---|
| Classification, the same in every alert | `class_*`, `category_*`, `activity_*`, `type_*`, `status*`, `metadata.version`, `metadata.profiles`, `metadata.product`, `finding_info.types`, `finding_info.analytic.name` and `.type*` | Always |
| This finding | `time`, `finding_info.created_time`, `severity*`, `message`, `finding_info.title` and `.desc`, `finding_info.uid` and `metadata.uid` | Always |
| What was done | `action*`, `disposition*`, `unmapped.dry_run` | Always |
| Which decoy, and how it was found | `unmapped.token_id`, `unmapped.tenant`, `unmapped.pass`, `finding_info.analytic.uid` | When a token was found |
| Where | `unmapped.enforcement_point`, `metadata.correlation_uid`, `unmapped.verdict_reference_id` | The `webhook-id`; the reference with `--audit-reference-ids` |
| Who | `unmapped.actor_id`, `unmapped.source_application`, `unmapped.session_id`, `unmapped.model` | From the request body, when it has them |
| Which agent run | `unmapped.agent_id`, `unmapped.run_id`, `unmapped.task_id` | Never: Claude's request does not carry them |
| Your own labels | `unmapped.labels` | `--alert-label`, and the request's `metadata` |

### What the alert says about the caller

The hook takes four values from the request body: `actor.id` becomes `unmapped.actor_id`, `source.application` becomes `unmapped.source_application` (`claude-code`, `claude-ai`, `cowork`), `session_id` becomes `unmapped.session_id`, and `model` becomes `unmapped.model`. A value that is missing or null is left out, and so is `model` on a file frame, which has none. The string members of the request's `metadata` map become labels; Anthropic sends that map empty today.

- **No agent, run or task.** Claude's request does not name them, so `agent_id`, `run_id` and `task_id` are absent here. Add what you know yourself with `--alert-label`. A host that runs its own agents supplies them at the gateway, the MCP proxy or through the Python package.
- **No email address.** The request has the account's email address. The hook does not read it. Look the person up from `actor_id` where your records allow it.
- **Claims, not proof.** These are what the request said. Claude Code asserts `session_id` itself, and `source.application` is advisory. Use them to find the record, and trust the record.
- **Safe to log.** Each value is screened as the request was, and left out if it holds a token, is over 256 bytes, is empty or has a control, line-separator or invisible format character. The values that pass are screened once more joined together, and all left out if that finds a token, so a token cut in two across values is not written either. A value is never cut short. The verdict is sent before the alert is made, so none of this delays the reply.
- **No cost to an allowed request.** The body is read for these values only when an alert is written.

Dry-run alerts carry the same members. After a week of `--dry-run`, group the alerts by `unmapped.session_id` to see how many conversations would have been stopped, by `unmapped.source_application` to see which product they came through, and by `unmapped.actor_id` to see whose. With `jq`, over a file of alerts:

```sh
jq -r 'select(.unmapped.dry_run) | .unmapped.session_id // "(none)"' alerts.jsonl | sort | uniq -c | sort -rn
jq -r 'select(.unmapped.dry_run) | [.unmapped.source_application // "(none)", .unmapped.actor_id // "(none)", .unmapped.token_id // "(not fully screened)"] | @tsv' alerts.jsonl | sort | uniq -c | sort -rn
```

To join an alert to Claude's own records, use `metadata.correlation_uid` (the `webhook-id`, which [Anthropic documents](https://platform.claude.com/docs/en/manage-claude/inference-hooks-endpoint) as equal to the request's `request_id`), or with `--audit-reference-ids` the `unmapped.verdict_reference_id` that the denial also shows.

For downstream outages, write the findings to a local file and use a collector with persistent buffering. The hook queues are in memory. Direct webhook delivery uses HTTP and supports optional Standard Webhooks signing through `HONEYHOOK_ALERT_SECRET`. For a sample event, run `cargo run -p honeyhook-core --example alert` from the source checkout.
