# Conformance suite

The suite for the [honeyhook open spec](../README.md), version 1.1. It is a set of case files, a contract for a small program you write (an **adapter**), and a runner that puts every case to your adapter and reports what passed.

It is meant to be run by any implementation, in any language. Nothing in it needs honeyhook, Rust, or anything beyond Python's standard library for the runner.

So far two things pass it: honeyhook, and the reference adapter in this directory. Nobody outside the project has run it.

| File | What it is |
|---|---|
| [cases/](cases/) | The cases, as JSON, one file for each area |
| [run.py](run.py) | The runner. Python 3.8 or later, standard library only |
| [reference_adapter.py](reference_adapter.py) | A second, small implementation: level exact from plaintext manifests, and nothing else |
| [RESULTS.md](RESULTS.md) | What honeyhook scores, written by the runner and checked by a test |

## Running it

```
python3 run.py -- <your adapter> [its arguments]
```

```
python3 run.py -- python3 reference_adapter.py
cargo build -p honeyhook-cli --features conformance
python3 run.py --require exact --require decoding -- ../../../target/debug/honeyhook conformance-adapter
```

The runner prints one row for each group of cases, then each failure, and exits with 0 if nothing failed, 1 if something did, and 2 if it could not run the suite.

| Option | Effect |
|---|---|
| `--require exact`, `--require decoding` | Count `unsupported` at that level as a failure. Without it, an adapter fails only on what it claims. |
| `--json` | Print the report as JSON: the adapter's description, a row for each group, and the status of each case. |
| `--results FILE` | Write the report in Markdown. |
| `--check-results FILE` | Fail unless `FILE` is what `--results` would write now. |
| `--cases DIR` | Use other case files. |
| `--timeout SECONDS` | How long to wait for one reply. 30 by default. |

A case is **passed**, **failed** or **unsupported**. A failure is any of: a reply that is not what the case expects; a reply that holds token text; an error of the adapter's own; `unsupported` for something the adapter claims; `unsupported` in a group of a level given with `--require`, unless the group is marked optional.

## What is covered

| Area | Group | Level | Needs | What the cases are |
|---|---|---|---|---|
| manifest | plaintext-valid, plaintext-invalid | exact | `manifest` | Manifests to load, with what must be read from them, and manifests to refuse: bad JSON, versions, unknown fields, ids, tenants, states, dates, tokens, duplicates |
| manifest | hashed-valid, hashed-invalid | exact | `manifest-hashed` | The same for hashed manifests: the `hashed` object, lengths, tags, hashes in capitals, too many lengths, mixed forms |
| signature | valid, refused | | `signature` | The signed vectors; changed manifests, other keys, malformed keys and signature files, a signature without the prefix, a non-canonical signature, a small-order key |
| verdict | exact, tenant | exact | `scan` | A body and a plaintext manifest: allow, or deny with the token's id and offset |
| verdict | hashed | exact | `scan-hashed` | The same from a hashed manifest |
| verdict | stream | exact, optional | `scan-stream` | A body in pieces |
| verdict | json, percent, base64, hex | decoding | `scan` and `pass-<name>` | One group for each pass, with only that pass on |
| verdict | combined | decoding | `scan` and all four | One encoding inside another |
| deny-reply | hook, http | | `deny-reply-hook`, `deny-reply-http` | The reply body, with and without echoing, and for HTTP the status |
| alert | event, event-decoding | | `alert` (and `pass-base64`) | The event for each finding and outcome; no token text |
| alert | context, context-decoding, context-hashed | | `alert` and `alert-context` (and `pass-base64`, `scan-hashed`) | New in 1.1. The caller context and labels: written when given; left out when a value holds a token, is too long, empty or has one of the characters a value may not hold; all left out when the values joined hold a token; at most 16 labels, by order of key; screened with the request's passes, for its tenant and the others, and with a hashed manifest |
| trace | valid, refused | | `trace` | Traces to accept, with their counts, and traces to refuse, with the line |
| placement | valid, refused | | `placement` | Placement files to load and to refuse |

Not covered, and so not shown by a pass: the hook's request signature and its other statuses; the MCP proxy's errors and quarantine; the Envoy filter; `budget-exceeded` as a verdict of the search, since where the limits sit is each implementation's own; the token list; planters; delivery of alerts; and the reports of `coverage`.

Levels are defined in [verdict-protocol.md](../verdict-protocol.md#conformance-levels). In the runner's words: the groups marked `exact` that are not optional are level exact, and the groups marked `decoding` are level decoding.

## The adapter contract

An adapter is one program. The runner starts it once, writes requests to its standard input and reads replies from its standard output.

- One request is one line of JSON, an object. One reply is one line of JSON, an object. Lines end with a line feed. Both are UTF-8.
- The adapter answers each request before it reads the next, in order, and flushes its output after each reply.
- Every request has `id`, a number, and `op`, the operation. The reply must carry the same `id`, and `result`, a string.
- The adapter must write nothing else to its standard output. Its standard error is discarded.
- When its input ends, the adapter exits.
- **Bytes travel in base64.** A manifest, a body, a signature file, a trace and a placement file are bytes, and are not always text. In a request each is a string in standard base64 with padding.
- **No reply may hold token text**, in any member, including an error message. The runner looks for the text of every token in the case's manifest in every reply. The one exception is the `body` of a deny reply when the request has `"echo": true`.

Three results mean the same for every operation:

| `result` | Meaning |
|---|---|
| `unsupported` | The adapter does not implement this operation, or this request's use of it. Always allowed, and counted. Answer it to any `op` you do not know: later versions of the suite may add some. |
| `error` | The adapter itself failed. With `message`. Always a failed case. |
| anything else | The operation's own result, below. |

A reply may carry a `message` for a person with any result. The runner does not read it, but does check it for token text.

### `describe`

Sent first. Says who the adapter is and what it claims.

```json
{"id":1,"op":"describe"}
{"id":1,"result":"ok","name":"my-gateway","version":"2.1","spec":"1.0","claims":["manifest","scan"]}
```

`claims` lists what the adapter implements, from: `manifest`, `manifest-hashed`, `signature`, `scan`, `scan-hashed`, `scan-stream`, `pass-json`, `pass-percent`, `pass-base64`, `pass-hex`, `deny-reply-hook`, `deny-reply-http`, `alert`, `alert-context`, `trace`, `placement`. Each group of cases says which claims it needs. An adapter that makes every claim a group needs must not answer `unsupported` to a case in it.

### `load-manifest`

```json
{"id":2,"op":"load-manifest","manifest":"<base64>"}
{"id":2,"result":"loaded","hashed":false,"tokens":[{"id":"env-prod-01","tenant":"default","state":"active","created":"2026-12-07"}]}
{"id":2,"result":"refused"}
```

`tokens` has one object for each entry, in manifest order, with `id`, `tenant` and `state` as read, defaults applied, and `created` and `expires` when the entry has them. Nothing else, and never the token.

### `verify-signature`

```json
{"id":3,"op":"verify-signature","manifest":"<base64>","signature":"<base64 of the .sig file>","key":"hhpk_..."}
{"id":3,"result":"valid"}
{"id":3,"result":"refused"}
```

`key` is the contents of a public key file, as text. `refused` covers a signature that does not fit, a signature file that is malformed and a key that is.

### `scan`

```json
{"id":4,"op":"scan","manifest":"<base64>","body":"<base64>","passes":["json","base64"],"tenant":"payments","split":[10,25]}
{"id":4,"result":"allow"}
{"id":4,"result":"deny","token_id":"env-prod-01","tenant":"payments","pass":"exact","offset":17}
{"id":4,"result":"budget-exceeded"}
```

- `passes` lists the decoding passes to enable. Empty or absent means the exact pass alone. The adapter must enable exactly these: a case at level exact expects an encoded token not to be found.
- `tenant`, when present, is the tenant the request is for.
- `split`, when present, means the body arrives in pieces: it lists, in order, the offsets at which each piece after the first starts. Two equal offsets make an empty piece.
- A `deny` must carry `token_id`. `tenant`, `pass` and `offset` are optional, and are checked when the reply has them and the case expects them.
- The manifest in a `scan` always loads. If it does not, that is an `error`.

### `deny-reply`

```json
{"id":5,"op":"deny-reply","transport":"http","manifest":"<base64>","body":"<base64>","passes":[],"echo":false}
{"id":5,"result":"deny","status":403,"body":"{\"action\":\"deny\",\"deny_reason\":\"...\",\"reference_id\":\"env-prod-01\"}"}
{"id":5,"result":"allow"}
```

The adapter screens the body as its enforcement point for that transport would, and returns the answer it would send.

- `transport` is `hook` or `http`.
- `echo` says whether echoing is on. Absent means off.
- `tenant` is as in `scan`.
- `condition`, when present, names a state the enforcement point is in, and the policy for content not fully screened is deny: `budget-exceeded` (the search cannot finish on this body), `body-too-large` (the body is over the size limit), `body-encoded` (the request has a `content-encoding`). The adapter must bring that state about in its implementation, however it can (a tiny limit, a header), and not just write the answer. The body of such a case holds no token.
- The reply's `body` is the reply body as a string, exactly as it would be sent. The runner parses it and checks its three members. `status` is the HTTP status, for `http`; it is checked when the reply has it.

### `alert`

```json
{"id":6,"op":"alert","manifest":"<base64>","body":"<base64>","passes":[],"outcome":"denied","time_ms":1796000000000,"uid":"hook-server-1796000000000-1","enforcement_point":"hook-server","request_reference":"msg_2f9c"}
{"id":6,"result":"alert","event":"{\"class_uid\":2004, ...}"}
{"id":6,"result":"none"}
```

The adapter screens the body and returns the alert for the verdict, or `none` when the verdict is `allow`.

- `outcome` is what the enforcement point did: `denied`, `allowed` or `dry-run`.
- `time_ms`, `uid`, `enforcement_point` and `request_reference` (optional) are what the event must carry.
- `condition` is as in `deny-reply`; only `budget-exceeded` is used.
- `event` is the event as a string, exactly as it would be written: one line.
- `context`, when present, is what the request said about its caller (new in 1.1; only sent to an adapter that claims `alert-context`). It is an object with any of `actor_id`, `source_application`, `session_id`, `model`, `agent_id`, `run_id` and `task_id`, and `labels`, an object. The adapter treats every value in it as taken from the request: it screens each, and then all of them joined, with the manifest and passes of this request (and, when the request names a `tenant`, with every token of the manifest too), and writes the alert's caller context and labels as [alert-format.md](../alert-format.md#caller-context) says. A value that is not a string is left out.

  Three rules of the alert format cannot be put to an adapter through this contract, and no case tests them. Every value in `context` counts as the request's, so there is no label the operator configured: that such a label is always written, wins over a request's label with the same key and is untouched by the joined screening is not tested. `labels` is a JSON object, so a key cannot be given twice and the order in which labels are offered is whatever the adapter's JSON parser makes of it: the rule for a repeated key, and the bound of 64 labels looked at in the order offered, are not tested. And the order of the members in the event is not significant, so no case looks at it.

```json
{"id":6,"op":"alert","manifest":"<base64>","body":"<base64>","passes":[],"outcome":"denied","time_ms":1796000000000,"uid":"gateway-1796000000000-1","enforcement_point":"gateway","context":{"actor_id":"user_made_up_0001","session_id":"session-made-up-41","labels":{"env":"prod"}}}
```

### `parse-trace`

```json
{"id":7,"op":"parse-trace","traces":["<base64>","<base64>"]}
{"id":7,"result":"accepted","calls":12,"reads":9,"opaque":2}
{"id":7,"result":"refused","file":2,"line":14}
```

`traces` is the files given to one reader, in order. `calls` is the number of records, `reads` the number of elements of `reads` over all of them, `opaque` the number of opaque records. A refusal must carry `line`, counted from 1 in its file; `file`, counted from 1, is checked when the reply has it.

### `load-placements`

```json
{"id":8,"op":"load-placements","placements":"<base64>"}
{"id":8,"result":"loaded","count":3}
{"id":8,"result":"refused"}
```

## The case files

Each file is one area:

```json
{
  "spec": "1.0",
  "area": "verdict",
  "about": "...",
  "manifests": { "main": { "json": { "version": 1, "tokens": [ ... ] } } },
  "groups": [
    {
      "group": "exact",
      "level": "exact",
      "needs": ["scan"],
      "about": "...",
      "request": { "op": "scan", "manifest": "main", "passes": [] },
      "cases": [
        { "name": "at-the-end", "about": "...", "request": { "body": { "text": "KEY=..." } }, "expect": { "result": "deny", "token_id": "fixture-2", "offset": 4 } }
      ]
    }
  ]
}
```

- A case's request is the group's `request` with the case's own laid over it.
- `level` is `exact` or `decoding`, or absent for areas that have no levels. `optional` marks a group that `--require` does not demand.
- In a case file, bytes are written as a **source**, an object with one member: `text` (the bytes of the string in UTF-8), `base64`, `json` (the value, serialised by the runner), or `file` (a path, from the case file's directory). `manifest` may also be the name of an entry in the file's `manifests`. The runner turns every source into base64 before the adapter sees it, so an adapter never opens a file.
- `expect` is compared with the reply as each operation above says. For an `alert`, `contains` is a tree of members the event must have with those values, `present` lists members that must be there, `absent` members that must not, and `equal` maps a member to the value it must be exactly (an object must then have those members and no others).
- `secrets` lists further strings the reply must not hold.

The signed vectors are not copied into the cases. Cases that need signed bytes refer to the files in [../vectors/](../vectors/), which Git is told not to convert (`.gitattributes`), or give the bytes in base64.

Every token in the cases is made up and says so in its text. None is a credential for anything.

## honeyhook's adapter

`honeyhook conformance-adapter`, in `crates/cli/src/conformance.rs`. It exists only in a build with the `conformance` feature, so released binaries do not have it. Each operation goes through the code an enforcement point runs: the core's registry, matcher and stream scanner; the gateway's choice of matcher for a tenant; `honeyhook-enforce`'s deny reply for the hook; the gateway layer itself, given one request, for HTTP; the core's alert; and the CLI's own readers for traces and placement files.

Its results are in [RESULTS.md](RESULTS.md). The test `crates/cli/tests/conformance.rs` runs the suite against it at both levels, fails if `RESULTS.md` is out of date, and runs the reference adapter as well:

```
cargo test -p honeyhook-cli --features conformance --test conformance
HONEYHOOK_WRITE_RESULTS=1 cargo test -p honeyhook-cli --features conformance --test conformance
```

The second line writes `RESULTS.md` again.

## The reference adapter

[reference_adapter.py](reference_adapter.py) is under 200 lines of Python, written from the spec's text. It loads plaintext manifests and gives the verdict at level exact, with tenants, and answers `unsupported` to everything else. It passes every case it claims. It describes itself as an adapter for spec 1.0 and was not changed for 1.1: it shows that an adapter which knows nothing of a later revision keeps passing. It is not a conforming enforcement point, since level exact also requires hashed manifests; it is here to show that the cases can be passed without honeyhook's code, and it is the place to start reading if you are writing an adapter.

## Adding a case

Add it to the group it belongs to, run both adapters, and write `RESULTS.md` again. A case must follow from the text of the spec; if honeyhook passes it and the text does not say why, fix the text first. Under the [versioning policy](../README.md), a case is never reversed, and a case may be added to an existing group in 1.x only for behaviour a 1.0 implementation already had to have. For something a 1.x revision adds, the policy lets the revision add a claim, groups of cases that need it, and optional request members sent only to adapters that make the claim: so those cases go in groups of their own, as the `context` groups need `alert-context`, and an adapter written before the revision is not held to them.
