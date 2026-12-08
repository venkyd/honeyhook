# Alert format (1.1)

Part of the [honeyhook open spec](README.md), version 1.1. The versioning policy is in the README. In draft 1 this was a section of the verdict protocol.

Spec 1.1 adds optional members to the event: the [caller context](#caller-context) and [labels](#labels). Nothing that was in 1.0 has changed. An event without the new members is a 1.0 event, and a reader of 1.0 accepts a 1.1 event, because it ignores members it does not know.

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

### What is in an alert

The members fall into eight groups. The tables after this section are the rules; this is the map.

1. **Classification.** The same in every honeyhook alert: `class_uid` and `class_name`, `category_uid` and `category_name`, `activity_id` and `activity_name`, `type_uid` and `type_name`, `status_id` and `status`, `metadata.version`, `metadata.profiles`, `metadata.product`, `finding_info.types`, and `finding_info.analytic.name`, `.type_id` and `.type`. They say that this is a new Detection Finding from honeyhook.
2. **This finding.** `time` and `finding_info.created_time`; `severity_id` and `severity`; `message`, `finding_info.title` and `finding_info.desc`; and the alert's identifier, `finding_info.uid` and `metadata.uid`.
3. **What was done.** `action_id` and `action`, `disposition_id` and `disposition`, and `unmapped.dry_run`.
4. **Which decoy, and how it was found.** `unmapped.token_id`, `unmapped.tenant`, `unmapped.pass` and `finding_info.analytic.uid`.
5. **Where.** `unmapped.enforcement_point`, `metadata.correlation_uid` and `unmapped.verdict_reference_id`. The MCP proxy adds `unmapped.session`, `unmapped.mcp_message`, `unmapped.mcp_method`, `unmapped.tool_name` and `unmapped.quarantined`.
6. **Who.** The account and what it came through: `unmapped.actor_id`, `unmapped.source_application`, `unmapped.session_id` and `unmapped.model`.
7. **Which agent run.** `unmapped.agent_id`, `unmapped.run_id` and `unmapped.task_id`.
8. **Your own labels.** `unmapped.labels`.

Groups 6, 7 and 8 are optional, member by member, and new in 1.1. An example with every caller-context member and two labels; the values are made up:

```json
{"class_uid":2004,"class_name":"Detection Finding","category_uid":2,"category_name":"Findings","activity_id":1,"activity_name":"Create","type_uid":200401,"type_name":"Detection Finding: Create","time":1796000000000,"severity_id":4,"severity":"High","status_id":1,"status":"New","action_id":2,"action":"Denied","disposition_id":2,"disposition":"Blocked","message":"Honeytoken found in an agent request","metadata":{"version":"1.3.0","uid":"gateway-1796000000000-1","profiles":["security_control"],"product":{"name":"honeyhook","vendor_name":"honeyhook","version":"0.3.0"},"correlation_uid":"req_made_up_2f9c"},"finding_info":{"uid":"gateway-1796000000000-1","title":"Honeytoken found in an agent request","desc":"A request held a planted decoy secret. An agent read a location it had no reason to read.","types":["Honeytoken"],"created_time":1796000000000,"analytic":{"name":"honeyhook matcher","uid":"exact","type_id":1,"type":"Rule"}},"unmapped":{"enforcement_point":"gateway","dry_run":false,"token_id":"env-prod-01","tenant":"payments","pass":"exact","actor_id":"user_made_up_01","source_application":"claude-code","session_id":"session-made-up-41","model":"example-model","agent_id":"build-fixer","run_id":"run-0007","task_id":"nightly-triage","labels":{"env":"prod","team":"payments"}}}
```

As always the event is one line, and the order of its members means nothing. No one enforcement point of honeyhook's fills in all of these from a request: the table under "Caller context" says which takes what from where.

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

### Caller context

New in 1.1. These members say who and what made the request. Each is optional: a producer writes a member when it knows the value and may show it, and leaves the member out otherwise. A producer that writes none of them conforms.

| Member | Value |
|---|---|
| `unmapped.actor_id` | The account that made the request, as an opaque identifier |
| `unmapped.source_application` | The product or application the request came through, as it names itself: `claude-code`, `claude-ai`, `cowork` |
| `unmapped.session_id` | The conversation or session the request belongs to, as an opaque identifier taken from the request |
| `unmapped.model` | The model the request was going to |
| `unmapped.agent_id` | Which agent made the request, as the host names it: `build-fixer` |
| `unmapped.run_id` | One run of that agent |
| `unmapped.task_id` | The task the run is for |

Names follow the rule the alert already had. A member that ends in `_id` holds an identifier: an opaque one (`actor_id`, `session_id`, `verdict_reference_id`) or one the operator or host chose (`token_id`, `agent_id`, `run_id`, `task_id`). A bare word holds a name: one of honeyhook's own (`pass`, `enforcement_point`) or the name a thing goes by (`tenant`, `model`, `source_application`).

`unmapped.session_id` is not `unmapped.session`. `session` is the MCP proxy's own session name, which the operator gives it, and has been in the alert since 1.0. `session_id` is an identifier taken from a request. The MCP proxy does not write `session_id`.

**A value is a string of 1 to 256 bytes of UTF-8 that holds none of the characters listed here.** A value that is empty, longer, or holds one of them is left out. A value is never cut short to fit: a cut value looks like a whole one, and joins to the wrong record or to none. The length is counted in bytes of the value's UTF-8 text, not in characters and not in the bytes of its JSON form. A value that is not Unicode text at all does not fit and is left out: in a language whose strings can hold half of a surrogate pair (as the JSON escape `\udc80` decodes to in some), such a string is left out like any other bad value, and the alert is still written. An implementation must never fail to write an alert because of a value it was given.

The characters a value may not hold are exactly these, and no others:

| Code points | What they are |
|---|---|
| U+0000 to U+001F, U+007F to U+009F | The control characters (Unicode category Cc), which include tab, line feed, carriage return, escape, DEL and NEL |
| U+2028, U+2029 | The line separator and the paragraph separator |
| U+061C, U+200B to U+200F, U+202A to U+202E, U+2060 to U+2069, U+FEFF | Invisible format characters: zero-width characters and joiners, directional marks, embeddings, overrides and isolates, and the byte order mark |

The first two rows are characters at which some reader of a file of alerts ends a line. The third is characters that hide part of a value or reorder what a terminal shows. The list is fixed: it does not grow with a later Unicode version. A no-break space (U+00A0), a soft hyphen (U+00AD) and letters of any script are allowed.

**What is taken from a request is screened** before it goes into the alert, in two steps.

1. **Each value alone.** The value's UTF-8 text (the string itself, not its JSON-escaped form) is screened with the tokens, passes and limits the request was screened with. If the verdict is anything but `allow`, the member is left out. This is the rule of "No token text" below, applied to every one of these members.
2. **The values together.** The values that are left are joined into one text with nothing between them, and that text is screened in the same way. The order is fixed: the members in the order `actor_id`, `source_application`, `session_id`, `model`, `agent_id`, `run_id`, `task_id`; then every [label](#labels) that came from the request and is left, in order of key by code point, each as its key followed by its value. A member that is not given or was left out is not part of the text. If the verdict is anything but `allow`, **every** member and every label that came from the request is left out of that alert. Without this step a token cut in two across `session_id` and `model`, or across a label's key and its value, would reach the alert in two pieces that a reader need only put together.

   Step 2 finds pieces that are next to each other in the joined text, and no others. Two pieces with another value between them (halves in `session_id` and `agent_id` with a `model` between, say) are both written. In every case the pieces are in separate members, so the token's text is never in one piece on the line; a reader that joins values in some other order is not protected.

"Anything but `allow`" includes a verdict of not fully screened. With small decoding limits, a clean value that looks like base64 or hex (a 48-character hexadecimal trace id, say), or the joined text of several such values, can itself exceed the budget when it is screened, and is then left out.

Where an enforcement point screens a request against one tenant's tokens and holds the tokens of others, both steps are done twice: with the request's tokens, and with all the tokens it holds. Another tenant's token must not reach the alert either.

A value the operator gave on a command line or in configuration is not taken from a request. It is checked for its form when the program starts, and the program refuses to start if it is wrong; it is not screened with every alert, and step 2 neither includes it nor removes it.

**These are claims, not authentication.** The alert repeats what the request or the host said. The hook's `session_id` is asserted by the client when the request comes from Claude Code. `source.application` is advisory. A gateway header is whatever the caller sent, unless the operator's own front end sets or overwrites it. Use these members to find the record to look at, and take that record's word for who it was.

**No email address.** The alert does not carry the account's email address, though the inference hook's request has one. Alerts go to log pipelines, and the opaque `actor_id` is enough to look the person up where that is allowed.

Where honeyhook takes each from:

| Member | Hook server | Gateway | Envoy filter | MCP proxy | Python package |
|---|---|---|---|---|---|
| `actor_id` | `actor.id` in the request body | The header named by `actor_header` | `--actor-header` | Not written | `actor_id=` |
| `source_application` | `source.application` in the body | `source_application_header` | `--source-application-header` | Not written | `source_application=` |
| `session_id` | `session_id` in the body | `session_header` | `--session-header` | Not written; the proxy has `unmapped.session` | `session_id=` |
| `model` | `model` in the body | `model_header` | `--model-header` | Not written | `model=` |
| `agent_id` | Absent | `agent_header` | `--agent-header` | `--agent`, or `HONEYHOOK_AGENT` | `agent_id=` |
| `run_id` | Absent | `run_header` | `--run-header` | `--run`, or `HONEYHOOK_RUN` | `run_id=` |
| `task_id` | Absent | `task_header` | `--task-header` | `--task`, or `HONEYHOOK_TASK` | `task_id=` |

- **At the hook server `agent_id`, `run_id` and `task_id` are absent**, because Claude's inference hook request does not carry them. Only the operator's own labels (`--alert-label`) and whatever Anthropic later puts in the request's reserved `metadata` map can say more there. A host that runs its own agents supplies the three at the gateway, at the MCP proxy or through the Python package.
- The hook server reads the body for these members only when it writes an alert, and after it has sent the verdict: the reply does not wait for it. A member that is missing, null or not a string is absent, and never fails the request; so is a string that cannot be decoded, such as one with half of a surrogate pair. One bad member does not lose another. When a member is there twice, the first is the one looked at, whether or not it gives a value. The body is still screened whole: a token in `session_id` is found like any other.
- At the gateway and the Envoy filter no header is named by default, so the members are absent. A header's value is used only if the request has the header exactly once and the value is UTF-8. The Envoy filter needs `request_header_mode: SEND`, which is Envoy's default.
- The MCP proxy's values are the operator's own, checked when the proxy starts.
- The Python package treats what it is given as taken from a request, and screens it as above unless the host says the values are its own. Its README has the details.

### Labels

New in 1.1. `unmapped.labels` is an object whose members are the operator's or the request's own key and value pairs: `{"env":"prod","team":"payments"}`. It is optional, and absent when there are no labels.

- **Strings only.** Each value is a string. There is no nesting and there are no numbers, so that every consumer can index a label the same way.
- **A key** is 1 to 64 characters from `a-z`, `0-9`, `_`, `.` and `-`, and starts with a letter or a digit.
- **A value** follows the rule for caller context: 1 to 256 bytes of UTF-8, with none of the characters listed there.
- **At most 16 labels.** The bound keeps an alert small and its cost to write fixed, whatever a request holds.
- **A label that breaks a rule is dropped**, with the rest kept. A value is never cut short, and a dropped label takes none of the 16 places.
- **A label taken from a request is screened**, key and value, as caller context is. If the verdict for either is anything but `allow`, the label is dropped. The labels that are left are then part of the joined text of step 2 under "Caller context", and are all left out if that text does not pass.
- **A key given twice by a request.** Only the first label with a given key is looked at. If that one is dropped, for its value or for a token, a later one with the same key is dropped too: a request cannot offer two values and have the second written. (A JSON parser that keeps the last of two members with one name has already chosen; the rule applies to what the producer is handed.)
- **A bound on the work.** An implementation looks at no more than the first 64 labels a request offers, in the order it offers them; the rest are dropped unseen. The hook server reads the first 64 members of `metadata`, and the Python package the first 64 entries of `labels`. (In honeyhook's core the number is `MAX_LABELS_OFFERED`.)
- **A label the operator configured** is checked when the program starts, which refuses to start if the label breaks a rule, if a key is given twice, or if there are more than 16.
- **Which 16.** Labels the operator configured are all written. Labels taken from the request fill the places that are left, in order of key (by code point); the rest are dropped. When both have a label with the same key, the operator's is written.

honeyhook writes the labels in order of key, so that the same labels give the same line. A consumer must not depend on the order.

| Enforcement point | Configured by the operator | Taken from the request |
|---|---|---|
| Hook server | `--alert-label key=value` | The members of `metadata` in the request body that have a string value. Anthropic sends `metadata` empty today and reserves it. Only its first 64 members are looked at, as they are written in the body |
| Gateway | `ScreenLayer::alert_label` | The header named with `ScreenLayer::alert_label_header`, under the rules for a caller-context header |
| Envoy filter | `--alert-label key=value` | `--alert-label-header key=header-name` |
| MCP proxy | `--alert-label key=value` | None |
| Python package | | `labels=`, a mapping of strings to strings. Only its first 64 entries are looked at |

### Further members

An enforcement point may add members under `unmapped`. A consumer must ignore members it does not know, there and anywhere else in the event.

honeyhook's MCP proxy adds:

| Member | Value |
|---|---|
| `unmapped.session` | The proxy's session name. Not `unmapped.session_id`; see "Caller context" |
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

The same holds for every member of the caller context and every label that came from a request: see "Caller context" and "Labels". honeyhook has one check for them, used by every enforcement point (`AlertContext::screened` and `AlertLabels::offer` in the core).

## Identifiers

`finding_info.uid` and `metadata.uid` are the same string. honeyhook makes it from the enforcement point's name, the time in milliseconds and a count kept by the process: `hook-server-1796000000000-1`. It is unique within one process. Two replicas, or two MCP proxies, can produce the same one in the same millisecond; a consumer that needs a global key should add where the alert came from.

## Delivery

Delivery is best effort and must not delay the verdict. Nor may making the alert: honeyhook's hook server sends its verdict first and reads the caller context out of the request afterwards. If alerts cannot be delivered they are dropped and the drop is logged, without the alert. In honeyhook each target has its own bounded queue, so a slow target does not hold back the others, and the hook server reports cumulative delivery counts, including queue drops and failed deliveries. honeyhook writes alerts to standard output, to a file, one line each, or to an HTTP address, one POST each, optionally signed the Standard Webhooks way. How alerts are carried is not part of this spec.

## Open points

- honeyhook's wording says "agent request" for every enforcement point, the MCP proxy included, and calls every not-fully-screened case a decode-budget finding: an oversized body and a line that is not JSON get `decode-budget` and the same text. A member for the cause is needed. Adding one is allowed in 1.x.
- There is no alert for the release of a quarantine.
- An expiry warning is a log line, not an alert.
- `uid` is not globally unique.
- The caller context is under `unmapped`, as honeyhook's other members are. OCSF has `actor` and `user` objects; mapping onto them is left for a later version, since it would move members and so needs care.
