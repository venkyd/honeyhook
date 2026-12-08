# Verdict protocol (draft 1)

An **enforcement point** is anything that sees content on its way to a model and can stop it: a hook, a gateway, a proxy in front of a tool server. This document says what an enforcement point decides, how it answers, and what it reports.

## The verdict

Screening one body gives one of three verdicts.

| Verdict | Meaning |
|---|---|
| `allow` | The whole body was screened and no token was found. |
| `deny` | A token was found. The verdict carries the token's `id` and `tenant`, the pass that found it, and for the exact pass the byte offset. |
| `budget-exceeded` | A limit was reached before screening finished, so part of the body was not checked. No token was found in the part that was. |

Rules:

- A token found in the part that was screened is a `deny`, even if a limit was also reached.
- `budget-exceeded` is not a finding. The enforcement point must be configured with what to do about it, **allow or deny, and there is no default** when decoding is enabled. The same policy applies to any other case where the enforcement point knows it did not see the whole body (a body over its size limit, a body its host cut short).
- **Dry run**: the enforcement point reports what it would have done and lets the content through.

### Passes

The pass names are fixed strings, used in logs and alerts:

| Name | Finds a token |
|---|---|
| `exact` | Present byte for byte. Always on. |
| `json` | Behind JSON string escapes. |
| `percent` | Behind percent-encoding. |
| `base64` | Inside base64, standard or URL-safe, at any alignment. |
| `hex` | Inside hex. |

A conforming exact pass must report a token if and only if its bytes occur in the body. What each decoding pass must find is not yet specified beyond the benchmark corpus in `bench/`.

### Streaming

A body may be screened in pieces. The exact pass must give the same verdict however the body is split. A `deny` is final: later pieces do not change it.

## What must never contain token text

Logs, alerts, error messages, debug output and command-line output identify a token by `id`. The one exception is the deny reason, and only when the operator has turned echoing on (next section). An enforcement point loaded from a hashed manifest has no token text to give.

Any name taken from the request for use in a log or alert (a request id, a tool name) must be dropped or replaced if it contains a token.

## Answers, by transport

### Deny reply body

Where the transport lets the enforcement point return a body, a refusal is this JSON object:

```json
{"action":"deny","deny_reason":"This request contains a string your organization has blocked.","reference_id":"env-prod-01"}
```

- In the default reply, `reference_id` is the token's `id` or one of the reserved values below. The Claude hook also supports an opaque audit reference.
- With echoing on, `deny_reason` ends with `: ` and the token as planted (not as encoded in the request), in place of the full stop. The purpose: when a subagent's request is refused, its error text reaches the parent agent's next request, which is then refused as well.

Reserved `reference_id` values:

| Value | Meaning |
|---|---|
| `budget-exceeded` | A screening limit was reached and the policy is deny |
| `body-too-large` | The body was over the enforcement point's size limit |
| `body-encoded` | The body has a `content-encoding` (it is compressed), so it was not screened |
| `body-not-fully-seen` | The host did not give the enforcement point the whole body |
| `body-unreadable` | The body could not be read |

A token `id` should not be one of these.

### Inference hook (Claude Enterprise)

The hook is called over HTTPS with a signed request (Standard Webhooks: `webhook-id`, `webhook-timestamp`, `webhook-signature`). The enforcement point must verify the signature before screening.

- Allow: status 200, body `{"action":"allow"}`.
- Deny: status 200, the deny reply body.
- A request without a valid signature: status 401, and nothing is screened.

This is the protocol of `anthropics/honeytokens`; honeyhook's server passes that project's tests unchanged.

The optional server-side deadline starts when honeyhook accepts the connection. If a verified body exhausts the screening budget, honeyhook applies its screening policy. If the request cannot be received and verified, the platform's webhook failure policy applies.

With `--audit-reference-ids`, the hook derives a compact, opaque `reference_id` from the signed `webhook-id` for each denial. Retries with the same delivery ID get the same reference. Claude records it in the Activity Feed, and honeyhook includes it in the finding to support a join.

### HTTP gateway

| Case | Status | Body |
|---|---|---|
| Allow | the upstream's own response | |
| Token found | 403 | deny reply |
| Not fully screened, policy deny (decode limit) | 403 | deny reply, `budget-exceeded` |
| Body over the size limit, policy deny | 413 | deny reply, `body-too-large` |
| Body with a `content-encoding` other than `identity`, policy deny | 415 | deny reply, `body-encoded` |
| Body unreadable | 400 | deny reply, `body-unreadable` |

A compressed body must not be passed off as screened: an enforcement point that does not decompress treats it as not fully screened. (The Envoy filter answers 403 with `body-not-fully-seen` for this case and for an oversized message, since Envoy carries the answer.) Request trailers are part of the body and are screened; headers and the URL are not.

On a refusal the upstream must not receive the request. A gateway that has already forwarded part of a body when it finds a token (Envoy's streamed mode) must say so in its documentation: that is detection with a late cut-off, not prevention.

### MCP proxy (stdio)

A server message that holds a token is replaced by a JSON-RPC error, or dropped if it has no `id`.

The error carries the `id` exactly as the client wrote it, but only if it is a string or a number, at most 128 bytes, and holds no token; otherwise the `id` is `null`. Nothing else from the withheld message is sent on.

A server line the proxy cannot parse as JSON is never relayed, whatever the policy: a client may parse what the proxy could not, and read an escaped token out of it. It is answered with `-31003` if its `id` can be recovered, and dropped otherwise.

| Code | Meaning |
|---|---|
| `-31001` | A token was found in this message |
| `-31002` | The session is quarantined; the call was not forwarded |
| `-31003` | This message could not be fully screened, or could not be parsed, and was withheld |

After `-31001` the session is **quarantined**: requests other than `initialize`, `server/discover`, `ping` and `tools/list` are answered with `-31002` until a person releases the session. From the client, only those requests, responses, and notifications whose method starts with `notifications/` are forwarded; any other message without an `id` is dropped. Quarantine must outlast a restart of the proxy. `-31003` does not quarantine.

## Alerts

For every verdict that is not `allow`, the enforcement point raises one alert: a single line of JSON, an OCSF 1.3.0 **Detection Finding** (class 2004) with the `security_control` profile.

Fields that carry honeyhook's meaning:

| Field | Value |
|---|---|
| `time`, `finding_info.created_time` | When the verdict was reached, in milliseconds since 1970 |
| `finding_info.uid`, `metadata.uid` | An identifier unique to this alert |
| `metadata.correlation_uid` | The request's own identifier, if it has one |
| `severity_id` | 4 (High) for a token; 3 (Medium) for not fully screened |
| `action_id` / `disposition_id` | 2 / 2 (Denied, Blocked); 1 / 1 (Allowed); 1 / 17 (Allowed, Logged) for dry run |
| `finding_info.analytic.uid` | The pass name, or `decode-budget` |
| `unmapped.token_id`, `unmapped.tenant`, `unmapped.pass` | For a token |
| `unmapped.verdict_reference_id` | The hook's opaque verdict reference when audit references are enabled |
| `unmapped.enforcement_point` | `hook-server`, `gateway`, `envoy-filter` or `mcp-proxy` |
| `unmapped.dry_run` | `true` or `false` |

An enforcement point may add further members under `unmapped` (the MCP proxy adds `tool_name`, `mcp_method`, `session`, `quarantined`).

Delivery is best effort. Each target has an independent bounded queue. The hook reports cumulative delivery counts, including queue drops and failed deliveries.

## Open points in this draft

- The alert's wording says "agent request" for every enforcement point, and calls every not-fully-screened case a decode-budget finding. Both need a field.
- There is no alert for a quarantine release.
- The decoding passes are defined by the benchmark, not by text.
