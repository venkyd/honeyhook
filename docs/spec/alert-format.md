# Alert format (1.0)

Part of the [honeyhook open spec](README.md), version 1.0. The versioning policy is in the README. In draft 1 this was a section of the verdict protocol.

An alert is what an enforcement point reports when it finds a token, or cannot fully screen something. It is one line of JSON: an [OCSF](https://schema.ocsf.io) 1.3.0 **Detection Finding** (class 2004) with the `security_control` profile, so that a SIEM that reads OCSF needs no parser of its own. This document says which OCSF attributes carry honeyhook's meaning.

## When an alert is raised

One alert for each verdict that is not `allow` (see [verdict-protocol.md](verdict-protocol.md)):

- A token was found: whether the content was stopped, let through in a dry run, or let through by an enforcement point that only observes.
- The content was not fully screened: whether the policy stopped it or let it through.

No alert is raised for an `allow`, and none for a refusal that is not a verdict. In honeyhook those are: the hook server's 4xx answers (a bad signature, an oversized or encoded body); and the MCP proxy's `-31002`, which refuses a call because of a quarantine that already raised its alert.

The honeyhook gateway, Envoy filter and MCP proxy also raise the not-fully-screened alert for a body that was too large, encoded, cut short by the host, unreadable, or not JSON. The Envoy filter raises at most one alert of each kind for a request, so one request can raise two.

## The event

```json
{"class_uid":2004,"class_name":"Detection Finding","category_uid":2,"category_name":"Findings","activity_id":1,"activity_name":"Create","type_uid":200401,"type_name":"Detection Finding: Create","time":1796000000000,"severity_id":4,"severity":"High","status_id":1,"status":"New","action_id":2,"action":"Denied","disposition_id":2,"disposition":"Blocked","message":"Honeytoken found in an agent request","metadata":{"version":"1.3.0","uid":"hook-server-1796000000000-1","profiles":["security_control"],"product":{"name":"honeyhook","vendor_name":"honeyhook","version":"0.3.0"},"correlation_uid":"msg_2f9c"},"finding_info":{"uid":"hook-server-1796000000000-1","title":"Honeytoken found in an agent request","desc":"A request held a planted decoy secret. An agent read a location it had no reason to read.","types":["Honeytoken"],"created_time":1796000000000,"analytic":{"name":"honeyhook matcher","uid":"exact","type_id":1,"type":"Rule"}},"unmapped":{"enforcement_point":"hook-server","dry_run":false,"token_id":"env-prod-01","tenant":"payments","pass":"exact"}}
```

The event is a single line: it holds no line break. The order of its members is not fixed.

### Constant members

These are the same in every alert. A producer must write them; they are what makes the event a Detection Finding.

| Member | Value |
|---|---|
| `class_uid`, `class_name` | `2004`, `"Detection Finding"` |
| `category_uid`, `category_name` | `2`, `"Findings"` |
| `activity_id`, `activity_name` | `1`, `"Create"` |
| `type_uid`, `type_name` | `200401`, `"Detection Finding: Create"` |
| `status_id`, `status` | `1`, `"New"` |
| `metadata.version` | `"1.3.0"`, the OCSF version |
| `metadata.profiles` | `["security_control"]` |
| `metadata.product` | `name`, `vendor_name` and `version` of the producer. honeyhook writes `"honeyhook"`, `"honeyhook"` and its own version |
| `finding_info.types` | `["Honeytoken"]` |
| `finding_info.analytic.type_id`, `.type` | `1`, `"Rule"` |
| `finding_info.analytic.name` | The producer's name for its matcher. honeyhook writes `"honeyhook matcher"` |

### Members that carry the meaning

| Member | Value |
|---|---|
| `time`, `finding_info.created_time` | When the verdict was reached, in milliseconds since 1970, as a number |
| `finding_info.uid`, `metadata.uid` | An identifier for this alert; see "Identifiers" |
| `metadata.correlation_uid` | The request's own identifier, if it has one that may be shown; otherwise absent |
| `severity_id`, `severity` | `4`, `"High"` for a token; `3`, `"Medium"` for not fully screened |
| `action_id`, `action`, `disposition_id`, `disposition` | What was done; see the table below |
| `finding_info.analytic.uid` | For a token, the name of the pass that found it: `exact`, `json`, `percent`, `base64` or `hex`. For not fully screened, `decode-budget` |
| `message`, `finding_info.title`, `finding_info.desc` | Text for a person. Required; the wording is not fixed |
| `unmapped.enforcement_point` | Which enforcement point raised it. honeyhook's are `hook-server`, `gateway`, `envoy-filter` and `mcp-proxy` |
| `unmapped.verdict_reference_id` | The hook's opaque verdict reference, when audit references are enabled (`--audit-reference-ids`); otherwise absent |
| `unmapped.dry_run` | `true` if the content went through only because of a dry run, otherwise `false` |
| `unmapped.token_id`, `unmapped.tenant`, `unmapped.pass` | For a token: its id, its tenant, and the pass, the same string as the analytic's `uid`. Absent when no token was found |

What was done:

| Outcome | `action_id` | `disposition_id` | `unmapped.dry_run` |
|---|---|---|---|
| Stopped | `2` Denied | `2` Blocked | `false` |
| Let through: the policy for content not fully screened is allow, or the enforcement point only observes | `1` Allowed | `1` Allowed | `false` |
| Let through because of a dry run; it would have been stopped | `1` Allowed | `17` Logged | `true` |

Content that the allow policy lets through while a dry run is on was not going to be stopped: it is the second row, with `dry_run` `false`.

honeyhook's text for a token is the `message` and `desc` in the example. For not fully screened it is `Agent request not fully screened for honeytokens`, and `The decoding passes reached their limit before they finished, so part of the request was not checked.`

### Further members

An enforcement point may add members under `unmapped`. A consumer must ignore members it does not know, there and anywhere else in the event.

honeyhook's MCP proxy adds:

| Member | Value |
|---|---|
| `unmapped.session` | The proxy's session name |
| `unmapped.mcp_message` | What was withheld: `response`, `request`, `notification`, `batch` or `not-json-rpc` |
| `unmapped.mcp_method` | The method of the client's request the message answers |
| `unmapped.tool_name` | The tool, when that method is `tools/call` |
| `unmapped.quarantined` | `true` on the alert for a token that was stopped |

## No token text

An alert must never hold token text, in any member. It names the token by `unmapped.token_id`. This is the reason an alert can be sent to a log pipeline that agents may later read.

A value taken from the request must not carry a token in by the back door. Before a request's identifier, a tool name or a method name goes into an alert, it is screened; if the verdict is anything but `allow` it is left out or replaced.

| Enforcement point | `metadata.correlation_uid` comes from | If it holds a token | Other limits |
|---|---|---|---|
| Hook server | The `webhook-id` header | Left out | |
| Gateway | `x-request-id`, or the header the operator names | Left out | Left out unless visible ASCII |
| Envoy filter | `x-request-id` | Left out | Left out unless visible ASCII of at most 256 bytes |
| MCP proxy | The JSON-RPC `id` as written | Replaced by `(withheld)` | The same if over 128 bytes; control characters and backticks become `?` |

The MCP proxy treats tool and method names as it treats the `id`.

## Identifiers

`finding_info.uid` and `metadata.uid` are the same string. honeyhook makes it from the enforcement point's name, the time in milliseconds and a count kept by the process: `hook-server-1796000000000-1`. It is unique within one process. Two replicas, or two MCP proxies, can produce the same one in the same millisecond; a consumer that needs a global key should add where the alert came from.

## Delivery

Delivery is best effort and must not delay the verdict: if alerts cannot be delivered they are dropped and the drop is logged, without the alert. In honeyhook each target has its own bounded queue, so a slow target does not hold back the others, and the hook server reports cumulative delivery counts, including queue drops and failed deliveries. honeyhook writes alerts to standard output, to a file, one line each, or to an HTTP address, one POST each, optionally signed the Standard Webhooks way. How alerts are carried is not part of this spec.

## Open points

- honeyhook's wording says "agent request" for every enforcement point, the MCP proxy included, and calls every not-fully-screened case a decode-budget finding: an oversized body and a line that is not JSON get `decode-budget` and the same text. A member for the cause is needed. Adding one is allowed in 1.x.
- There is no alert for the release of a quarantine.
- An expiry warning is a log line, not an alert.
- `uid` is not globally unique.
