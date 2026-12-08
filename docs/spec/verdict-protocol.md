# Verdict protocol (1.0)

Part of the [honeyhook open spec](README.md), version 1.0. The versioning policy is in the README.

An **enforcement point** is anything that sees content on its way to a model and can stop it: a hook, a gateway, a proxy in front of a tool server. This document says what an enforcement point decides, how well it must search, and how it answers. What it reports is in [alert-format.md](alert-format.md).

## The verdict

Screening one body gives one of three verdicts.

| Verdict | Meaning |
|---|---|
| `allow` | The whole body was screened and no token was found. |
| `deny` | A token was found. The verdict carries the token's `id` and `tenant`, the pass that found it, and for the exact pass the byte offset at which the token starts. |
| `budget-exceeded` | A limit was reached before screening finished, so part of the body was not checked. No token was found in the part that was. |

Rules:

- A token found in the part that was screened is a `deny`, even if a limit was also reached.
- The body is bytes. It is not parsed, and it need not be text.
- **Which token.** When a body holds more than one occurrence, the verdict names the one that *ends* first, and the offset is where that occurrence starts. This is what `anthropics/honeytokens` reports. When two tokens end at the same byte (one is the end of the other), which is named is not specified.
- `budget-exceeded` is not a finding, and it is never reported as clean. The enforcement point acts on it by a policy, **allow or deny**. See "Policy" below.
- **Dry run**: the enforcement point reports what it would have done and lets the content through. See "Policy" for what a dry run does not let through.

### Tenants

Every token belongs to a tenant. An enforcement point may screen a request against one tenant's tokens only, when it knows which tenant the request is for.

- A request for a tenant is screened against the tokens of that tenant and no others. Tokens in either state count.
- A request that names no tenant, or a tenant that has no tokens in the manifest, is screened against every token.
- Whoever names the tenant chooses which tokens the request is checked against. It must come from something the enforcement point trusts, never from the client unchanged.

In honeyhook only the HTTP gateway selects by tenant, from a request header its operator names; a request with that header more than once is screened against every token. The hook server, the Envoy filter and the MCP proxy screen everything against every token.

### Policy

What happens to content that could not be fully screened is the operator's decision, because failing open lets unscreened content through and failing closed stops content that may be harmless. An enforcement point should not choose for the operator when a decoding pass is on.

What honeyhook does:

- The gateway library has no default: the code that builds it must say allow or deny.
- The hook server, the Envoy filter and the MCP proxy refuse to start with a decoding pass enabled and no `--on-budget-exceeded allow` or `--on-budget-exceeded deny`. With the exact pass alone and no option, they deny. That matters for the hashed search, which can give up on a body with no decoding enabled, and for the Envoy filter, which also applies the policy to bodies Envoy did not give it whole.
- The same policy covers other cases in which the enforcement point knows it did not see the whole body, with these exceptions, which are refused whatever the policy and in a dry run too: a body the gateway could not read (400); a body the hook server finds too large or encoded (413, 415); and a line from an MCP server that is not JSON, which the proxy withholds (in a dry run it is passed on).
- A dry run changes a refusal into an alert marked as a dry run. Content that the allow policy lets through was not going to be refused, so its alert says "allowed" with or without a dry run.

## Conformance levels

How well an enforcement point must search is stated as two levels. The [conformance suite](conformance/README.md) checks both.

### Level exact

Mandatory. An enforcement point that does not meet it does not conform.

- **A token is reported if and only if its bytes occur in the body**, one after another, anywhere: at the start, at the end, inside a JSON string, directly between other letters, among bytes that are not text. Matching is by byte. Case matters, and nothing is normalised.
- The token named is the one whose occurrence ends first, as above.
- This holds from a plaintext manifest and from a hashed one. From a hashed manifest the search is the one in [manifest-format.md](manifest-format.md#tag), and the verdict is the same as from the plaintext manifest it was made from, except when the search gives up on a body built to be expensive.
- A token is matched whatever its `state` and dates.
- When no decoding pass is enabled, an encoded form of a token is not a finding.

Optional at this level: **streaming**. An enforcement point that screens a body in pieces must give, for the exact pass, the verdict, the token and the offset that the whole body gives, however the body is split, empty pieces included. A `deny` is final: later pieces do not change it.

### Level decoding

Optional, and claimed pass by pass. The pass names are fixed strings, used in logs and alerts:

| Name | Finds a token |
|---|---|
| `exact` | Present byte for byte. Always on. |
| `json` | Behind JSON string escapes. |
| `percent` | Behind percent-encoding. |
| `base64` | Inside base64, standard or URL-safe, at any alignment. |
| `hex` | Inside hex. |

**The level does not specify recall.** Text in the wild is encoded in more ways than any list covers, and this document does not pretend otherwise. An implementation conforms at level decoding for a pass when, with that pass enabled, it gives the verdict of every case in that pass's group in [conformance/cases/verdict-decoding.json](conformance/cases/verdict-decoding.json). The groups are `json`, `percent`, `base64` and `hex`, each with only its own pass enabled, and `combined`, for an implementation that claims all four. What the cases cover:

| Group | Must be found | Must not be found |
|---|---|---|
| `json` | Every character as `\uXXXX`, in either case of hex digit; one character escaped; `=`, `+` and `'` escaped as an HTML-safe encoder does; the same inside a whole request; JSON carried as a string inside JSON, two and three levels deep | An escape of a different character; an escape cut short; a token split by `\n` |
| `percent` | Every byte as `%XX`; only reserved characters; lower-case hex digits; in a URL's query; encoded twice; one byte | An escape of a different byte; `%` with one hex digit; `%5G` |
| `base64` | Standard with padding; the token at each of the three byte alignments; in a line of text; in a JSON request; URL-safe without padding; lines wrapped at 76 with LF and at 64 with CR LF; a run joined to letters before it; a padded value directly before; base64 of base64 | Base64 of a token with one byte changed |
| `hex` | Lower case, capitals, mixed; in a sentence; bytes separated by spaces or by colons; lines wrapped at 60; after `0x`; one extra digit before | Hex of a token with one byte changed |
| `combined` | Base64 whose `+`, `/` and `=` are JSON-escaped or percent-encoded; base64 of text in which the token is JSON-escaped or percent-encoded; hex of base64; base64 of hex | An ordinary request with every pass on |

In every group the token as planted is found by the `exact` pass, and an ordinary body is allowed. The pass reported for a finding is the last decoding step applied before the token appeared byte for byte; the suite checks it when the implementation reports one.

An implementation may find more than the cases require. It must not report a token that no decoding of the body holds.

### What honeyhook's passes do

This is the reference behaviour. It is given so that the cases can be understood and another implementation can match them; only the cases are binding.

The exact pass runs first over the body as it is. Then, if any decoding pass is enabled:

1. **Normalise.** `json` and `percent` each rewrite the whole text. They are applied in turn, `json` first, each to the output of the one before, for up to four rounds or until a round changes nothing. Every text produced is searched by the exact search.
   - `json`: wherever they appear, with no regard to the JSON around them, `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r` and `\t` become their characters, and `\uXXXX` (four hex digits, either case) becomes that character in UTF-8. A high surrogate escape directly followed by a low one becomes one character. Any other backslash stays. The text is read left to right, and what an escape produced is not read again in the same round: `\\u0041` becomes `\u0041`, and `A` in the next round.
   - `percent`: every `%` followed by two hex digits, either case, becomes that byte. `+` is left alone.
2. **Extract.** `base64` and `hex` look for runs in the last text normalising produced, decode each, search the result, and then treat it as a new text from step 1.
   - `base64`: a run is consecutive characters from `A-Z a-z 0-9 + / - _`. CR and LF inside a run are skipped, so wrapped lines are one run. Anything else ends the run, `=` included. `-` counts as `+` and `_` as `/`, and the two alphabets may be mixed in one run. A run is decoded four times, starting from its first, second, third and fourth character, so that a token is found wherever the run really began. Bits left over at the end are dropped.
   - `hex`: a run is consecutive hex digits, either case. Spaces, CR, LF and `:` inside a run are skipped. A run is decoded twice, from its first and from its second digit. A digit left over is dropped.
   - A run too short to hold the shortest token is not decoded.
3. **Depth.** Extraction is nested to a limit, by default two layers: base64 inside base64 is found, a third layer is not.

Decoding is bounded in the bytes it may produce, optionally in time, and in depth. Reaching the byte or time limit ends the scan as `budget-exceeded`. Reaching the depth limit does not: what lies deeper is not looked at, and the verdict can be `allow`.

### Streaming with decoding

For the decoding passes, screening in pieces is weaker than screening whole, and an implementation that streams must say how. In honeyhook:

- An encoded token that lies inside one piece is found. One that straddles a boundary is found only if its encoded form is no longer than the scanner's window, by default 36 times the longest token plus 64 bytes. A longer one gives `allow`, with no sign that anything was missed.
- The limits apply to each piece, not to the body.
- `budget-exceeded` stays for the rest of the body unless a later piece holds a token.
- The gateway scans a body in pieces of at most 64 KiB whatever size the frames are.

## What must never contain token text

Logs, alerts, error messages, debug output and command-line output identify a token by `id`. The one exception is the deny reason, and only where echoing is on (next section). An enforcement point loaded from a hashed manifest has no token text to give.

Any name taken from the request for use in a log or alert (a request id, a tool name) must be dropped or replaced if screening it gives anything but `allow`.

## Answers, by transport

### Deny reply body

Where the transport lets the enforcement point return a body, a refusal is a JSON object with exactly three members:

```json
{"action":"deny","deny_reason":"This request contains a string your organization has blocked.","reference_id":"env-prod-01"}
```

- `action` is `"deny"`.
- `reference_id` is the token's `id`, or one of the reserved values below. The Claude hook also supports an opaque audit reference; see the inference hook section.
- `deny_reason` for a token is exactly `This request contains a string your organization has blocked.` With echoing on it is `This request contains a string your organization has blocked: ` followed by the token as planted (not as encoded in the request), with no full stop. The purpose of echoing: when a subagent's request is refused, its error text reaches the parent agent's next request, which is then refused as well.
- From a hashed manifest there is no token to echo, and the reason is the one without it.
- The order of the members and the white space are not fixed. honeyhook writes them in the order shown, on one line.

Echoing is the operator's choice. In honeyhook the hook server echoes unless told not to (`--no-echo-token`), as `anthropics/honeytokens` does; the gateway and the Envoy filter do not echo unless told to; the MCP proxy never does.

Reserved `reference_id` values, for a refusal with no token:

| Value | Meaning | honeyhook's `deny_reason` |
|---|---|---|
| `budget-exceeded` | A screening limit was reached (a decoding limit, the hashed search giving up, or the hook's optional server-side deadline) and the policy is deny | `This request could not be fully screened for strings your organization has blocked.` |
| `body-too-large` | The body was over the enforcement point's size limit | `This request is larger than can be screened for strings your organization has blocked.` |
| `body-encoded` | The body has a `content-encoding` (it is compressed), so it was not screened | `This request has a Content-Encoding, so it cannot be screened for strings your organization has blocked. Send the body uncompressed.` |
| `body-not-fully-seen` | The host did not give the enforcement point the whole body | The same as for `budget-exceeded` |
| `body-unreadable` | The body could not be read | `The request body could not be read.` |

For these the reason must be a string that says why; its wording is not fixed, and a client must go by `reference_id`. A token `id` should not be one of these values. Nothing in the manifest format stops it, and honeyhook does not check.

### Inference hook (Claude Enterprise)

The hook is called over HTTPS with a signed request (Standard Webhooks: `webhook-id`, `webhook-timestamp`, `webhook-signature`). The enforcement point must verify the signature before screening. The body is screened as bytes; it is not parsed.

| Case | Status | Body |
|---|---|---|
| Allow | 200 | `{"action":"allow"}` |
| Token found | 200 | the deny reply |
| Not fully screened, policy deny | 200 | the deny reply, `budget-exceeded` |
| Not fully screened, policy allow | 200 | `{"action":"allow"}` |
| No valid signature | 401 | text; nothing is screened |

This is the protocol of `anthropics/honeytokens`; honeyhook's server passes that project's tests unchanged. Its replies with status 200 are `application/json`.

honeyhook's hook server also answers the following, as plain text, before it checks the signature. None is a deny reply, none depends on the policy or on a dry run, and none raises an alert:

| Case | Status |
|---|---|
| A malformed request, or a body that stops short | 400 |
| A method other than POST | 405 |
| `Transfer-Encoding` present, or no usable `Content-Length` | 411 |
| A body over 64 MiB | 413 |
| A `Content-Encoding` other than `identity` | 415 |

The optional server-side deadline starts when honeyhook accepts the connection. If a verified body exhausts the screening budget, honeyhook applies its screening policy. If the request cannot be received and verified, the platform's webhook failure policy applies.

With `--audit-reference-ids`, the hook derives a compact, opaque `reference_id` from the signed `webhook-id` for each denial. Retries with the same delivery ID get the same reference. Claude records it in the Activity Feed, and honeyhook includes it in the finding to support a join.

### HTTP gateway

| Case | Status | Body |
|---|---|---|
| Allow | the upstream's own response | |
| Token found | 403 | deny reply |
| Not fully screened, policy deny (a decoding limit, or the hashed search gave up) | 403 | deny reply, `budget-exceeded` |
| Body over the size limit, policy deny | 413 | deny reply, `body-too-large` |
| Body with a `content-encoding` other than `identity`, policy deny | 415 | deny reply, `body-encoded` |
| Body unreadable, whatever the policy | 400 | deny reply, `body-unreadable` |

A refusal has `content-type: application/json`.

- A compressed body must not be passed off as screened: an enforcement point that does not decompress treats it as not fully screened.
- On a refusal the upstream must not receive the request. Nothing is forwarded until the whole body has a verdict.
- The request's headers and URL are not screened. honeyhook's gateway screens request trailers, each name and each value on its own. Its Envoy filter does not screen trailers.
- When a request is let through after screening stopped early (an oversized or encoded body under the allow policy, or a finding in a dry run), the rest of the body is passed on unscreened.
- The gateway does not forward data frames that hold no bytes. Nothing else about an allowed request changes.

**The Envoy filter** answers through Envoy, always with 403 and the deny reply as `application/json`. It uses `body-not-fully-seen` for every case in which Envoy did not give it the whole body: a body with a `content-encoding`, a message over its size limit, a body Envoy cut short, and a route on which Envoy sends no body. It uses `budget-exceeded` as the gateway does. Two things an operator must know, and that honeyhook's documentation states:

- In Envoy's streamed mode, earlier pieces of a body have gone upstream by the time a token is found. That is detection with a late cut-off, not prevention. A gateway that has already forwarded part of a body when it finds a token must say so in its documentation.
- In Envoy's observability mode nothing is stopped. A token found raises an alert whose outcome is "allowed".

### MCP proxy (stdio)

The proxy sits between an MCP client and a server and screens every line the server writes. A server message that holds a token is withheld. What the client gets in its place depends on what the message was:

| Server message | Client gets |
|---|---|
| A response | A JSON-RPC error with the response's `id` |
| A response whose `id` cannot be echoed (see below) | A JSON-RPC error with `"id": null` |
| A batch | An array of errors, one for each response in it |
| A notification, or JSON that is not a JSON-RPC message | Nothing |
| A request to the client | Nothing. The server is sent an error for its own request |

| Code | Meaning |
|---|---|
| `-31001` | A token was found in this message |
| `-31002` | The session is quarantined; the call was not forwarded, or its result was withheld |
| `-31003` | This message could not be fully screened, or could not be parsed, and was withheld |

The error sent to the client is:

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-31001,"message":"...","data":{"honeyhook":{"reason":"token","session":"...","token_id":"env-prod-01"}}}}
```

- `data.honeyhook.reason` is `token`, `not-fully-screened` or `quarantined`. `token_id` is present only with `-31001`. `session` names the proxy's session.
- `message` is for a person. It names the token by id, the session, and the tool or method the client called; with `-31001` and `-31002` it says how a person releases the session. Its wording is not fixed.
- Nothing from the withheld message is sent on.
- The error sent back to a server for a request of its own carries the code and a fixed message, and no `data`.

**The `id`.** The error carries the `id` as the client wrote it in its request, but only if it is a string or a number, at most 128 bytes as written, and screening it gives `allow`, both as written and with its escapes undone. Otherwise the `id` is `null`.

**Lines that are not JSON.** A server line the proxy cannot parse is not relayed: a client may parse what the proxy could not, and read an escaped token out of it. It is answered with `-31003` if it has the outline of a single response whose `id` can be recovered, and dropped otherwise. If its bytes hold a token as they are, it is treated as a message with a token. In a dry run it is relayed.

**Quarantine.** After `-31001` the session is quarantined until a person releases it:

- From the client, requests other than `initialize`, `server/discover`, `ping` and `tools/list` are answered with `-31002` and not forwarded. Responses, and notifications whose method starts with `notifications/`, are forwarded. Any other message without an `id` is dropped. A batch with any request in it that would be refused has every request in it refused.
- From the server, a response to anything but those four methods is replaced with `-31002`, a notification is dropped, and a request is answered to the server with `-31002`. A message that holds a token or cannot be screened also gets `-31002`, not `-31001` or `-31003`.
- Quarantine must outlast a restart of the proxy. A record of it that cannot be read counts as quarantined.
- `-31003` does not quarantine.
- A dry run never quarantines, and ignores a quarantine already recorded.

## Open points

- The MCP error's `message` wording, and the hook server's plain-text bodies, are not fixed.
- A token `id` equal to a reserved `reference_id` is not refused.
- The decoding level is a list of cases. It says nothing about encodings no case covers.
- A streamed scan can miss an encoded token longer than its window and report `allow`.
- What an Envoy that does not tell the filter its body mode sends cannot always be told from a whole body; honeyhook's Envoy documentation says which versions are affected.
