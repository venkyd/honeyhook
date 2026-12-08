# honeyhook open spec 1.1

Status: **1.1.** Spec 1.0 shipped with honeyhook 0.3. Spec 1.1 adds optional members to the alert and changes nothing else; it is what the code in this repository does, and is not in a release yet. Only [alert-format.md](alert-format.md) and the conformance suite changed, so the other documents still say 1.0. These documents describe what honeyhook reads and writes, so that another tool can produce a manifest honeyhook will load, answer a request the way honeyhook does, or consume its alerts. The formats are stable under the policy below.

**Nobody outside this project has implemented the spec yet.** The only implementations are honeyhook itself and a small reference adapter in this repository, written from these documents to check that the conformance suite can be passed by something else. If you implement any part of it, please open an issue with what was unclear: that is how a later revision will be written.

| Document | What it defines |
|---|---|
| [manifest-format.md](manifest-format.md) | The token manifest (plaintext and hashed), the signature file, and key encodings |
| [verdict-protocol.md](verdict-protocol.md) | What an enforcement point decides, the conformance levels of the search, and what it answers on each transport |
| [alert-format.md](alert-format.md) | The alert an enforcement point raises: an OCSF Detection Finding, and how honeyhook's meaning maps onto it |
| [trace-format.md](trace-format.md) | The trace of agent tool calls that `honeyhook coverage` replays |
| [placement-format.md](placement-format.md) | The placement file, which says where each token is planted, and the audit log beside it |
| [conformance/](conformance/README.md) | The conformance suite: case files, the adapter contract, the runner, and honeyhook's results |
| [vectors/](vectors/) | Signed test vectors and example traces. The suite uses them, and so do `crates/core/tests/spec_vectors.rs` and the tests in `crates/cli/src/coverage/tests.rs` |

The words "must", "should" and "may" are used in their ordinary sense: "must" marks what an implementation needs to do to interoperate. Where a sentence starts "honeyhook" it describes this implementation and binds nobody else.

**The code is the reference.** Where a document and honeyhook's behaviour disagree, that is a defect in the document; report it.

## Conformance

An implementation claims conformance by area, and says which it claims:

| Area | Document | What it covers |
|---|---|---|
| manifest | manifest-format.md | Loading plaintext and hashed manifests, and refusing malformed ones |
| signature | manifest-format.md | Checking a signature file |
| verdict | verdict-protocol.md | Finding tokens in a body, at one of two levels |
| deny-reply | verdict-protocol.md | The reply body, and the HTTP status |
| alert | alert-format.md | The alert event |
| alert-context | alert-format.md | Caller context and labels in the alert (spec 1.1). Claimed besides `alert`; an implementation of 1.0 does not claim it |
| trace | trace-format.md | Reading traces |
| placement | placement-format.md | Reading a placement file |

The verdict area has two **levels**, defined in [verdict-protocol.md](verdict-protocol.md#conformance-levels):

- **exact** is mandatory for anything that calls itself an enforcement point. A token is reported if and only if its bytes occur in the body, from a plaintext manifest and from a hashed one.
- **decoding** is optional, and is claimed pass by pass (`json`, `percent`, `base64`, `hex`). It is defined by a fixed list of cases, not by a recall figure.

The suite in [conformance/](conformance/README.md) checks each area. Passing it is necessary for a claim and is not proof of one: it is a finite list of cases.

## Versions and compatibility

The spec has a version of its own, `MAJOR.MINOR`. It is not honeyhook's version.

Every file format carries a `version` member, which is the number `1` in all of spec 1.x: the manifest, the signature file, each trace record and the placement file.

How a reader treats what it does not know. This is what honeyhook does, and what a conforming reader must do:

- **An unknown `version` is refused.** A reader of version 1 refuses a file that says anything else, and a file that does not say.
- **An unknown field is refused, not ignored**, in the manifest, the signature file, a trace record and the placement file. A misspelt field must not silently drop a setting.
- **An unknown member of an alert is ignored.** Alerts are read by other people's tools, and enforcement points add members under `unmapped`.
- **An unknown `reference_id`, pass name or enforcement point name is treated as an opaque string.**

It follows that a field cannot be added to a file format without readers of 1.0 refusing the file. So:

A 1.x revision **may**:

- Clarify text, and fix text that disagrees with the reference implementation where the implementation's behaviour was already in a released 1.x.
- Add conformance cases for behaviour a 1.0 implementation already had to have.
- Add a decoding pass, with its name and its cases. An existing pass's cases may be added to; a case is not removed or reversed.
- Add members to the alert, reserved `reference_id` values, enforcement point names, placement surfaces, and members to an audit log line.
- Add an operation to the suite's adapter contract. An adapter answers `unsupported` to what it does not know, so an old adapter keeps working.
- Add a claim, with groups of cases that need it and optional request members sent only to an adapter that makes it. An adapter that does not make the claim is not sent those cases, so an old adapter keeps working and its results do not change.

A 1.x revision **may not**:

- Add, remove, rename or change the meaning of a field in the manifest, the signature file, a trace record or the placement file. That takes `version: 2` of that format and spec 2.0.
- Change the token rules, the tag construction, the hashed manifest's parameters, the signature's prefix, or the key encodings.
- Change the three members of the deny reply body, the wording of the reason for a token, the HTTP statuses, or the JSON-RPC error codes.
- Change the alert's class, the meaning of an existing member, or a pass name.
- Make the exact level report anything but exact occurrences.

A 2.0 would say how readers of both versions live side by side. Nothing in 1.0 promises that a version 1 reader can read a version 2 file.

## Not specified

- How tokens are generated. Any token that meets the token rules is a token.
- Recall of the decoding passes on text in the wild. The level is its cases. honeyhook's measured recall is the benchmark in `bench/`.
- The limits of decoding (how deep, how many bytes, how long) and of the hashed search. A limit must exist and reaching it must be reported; where it sits is the implementation's choice.
- The inference hook's request, which is Anthropic's, and the signing of it (Standard Webhooks).
- The MCP proxy's quarantine record on disk, and the reports of `honeyhook coverage`, `verify` and `status`.
- Expiry warnings. honeyhook's enforcement points write a log line for a token near or past its `expires` date. The line is not an alert, and its form is not fixed here.

## Change log

### 1.1 (not yet in a release of honeyhook)

An addition to the alert, under the rule that a 1.x revision may "add members to the alert". No file format changed, and every `version` is still `1`.

- Alert: new optional members under `unmapped` that say who and what made the request: `actor_id`, `source_application`, `session_id`, `model`, `agent_id`, `run_id` and `task_id`; and `labels`, an object of at most 16 string values. See [alert-format.md](alert-format.md#caller-context). An event without them is a 1.0 event. A reader of 1.0 accepts a 1.1 event, since it ignores members it does not know.
- Alert: `unmapped.session`, the MCP proxy's session name, is unchanged, and is not the new `unmapped.session_id`.
- Alert: the document now groups the members by what they are for, and has an example with every optional member.
- Conformance suite: a new claim, `alert-context`, and two groups of cases that need it, `context` and `context-decoding`. The `alert` operation's request may carry `context`. An adapter written for 1.0 does not make the claim, is not held to those cases, and passes as before: the reference adapter is such an adapter and is unchanged. No existing case changed. The runner understands `equal` in an alert case's `expect`.

### 1.0 (honeyhook 0.3)

First stable version. Changes from draft 1, which shipped with honeyhook 0.2:

- New documents: [placement-format.md](placement-format.md), and [alert-format.md](alert-format.md), which was a section of the verdict protocol.
- New: the conformance suite, its adapter contract and two adapters.
- New: conformance levels for the search, in place of "defined by the benchmark". The decoding passes are now described rule by rule.
- New: this versioning policy.
- Manifest: the text now says that `expires` earlier than `created` is refused, that dates must exist in the calendar, that the document is exactly one JSON object, and what the floor of the hashed search's allowance is. The upstream token list is described. None of this changes the format: the reader already behaved so.
- Verdict protocol: corrected against the code in many places. The larger ones: which enforcement points echo the token by default; where the budget policy has no default and where it falls back to deny; the hook server's other statuses; that only the gateway screens trailers; what the MCP proxy does with each kind of message, and that a quarantined session answers `-31002` for everything; tenant selection; which token is reported when there are several.
- Alert: the document now says which cases raise no alert, that a token alert can be "allowed", how `uid` is made and how far it is unique, and where the request reference comes from.
- Trace: limits on `entries` names, and that a member of the other kind of read is refused, are now stated.
- Trace, changed before 1.0 was released. Version 1 of the trace format is not what draft 1 described, in four ways:
  - New optional member of a file read, `missing`: the call asked for the path and no file was there. Draft 1 told writers to record a failed read as a read with no range, which a reader takes for the whole file; a blocked or failed read then counted as having returned a token. A writer now records `missing` when no file was there, and no read at all (an opaque call, or a call with no reads) for any other failure or an unknown result. A draft 1 reader refuses a record with `missing`.
  - A record in which an object has the same member name twice is refused. Draft 1 did not say, and honeyhook 0.2 kept the last.
  - A byte order mark at the start of the file is ignored. honeyhook 0.2 refused such a file as not JSON.
  - A drive letter is compared without regard to case, and the text now says that a path written with `\` is one name.

But for the trace changes just listed, no file that draft 1 accepted is refused by 1.0, and none it refused is accepted. The placement file had no document in draft 1; its reader now refuses a control character in `id` or `location`, which honeyhook 0.2 let through. The policy above starts at 1.0: from here a change like `missing` takes `version: 2`.

## Licence

These documents, the vectors and the conformance suite are under the repository's licence, [Apache-2.0](../../LICENSE). Anyone may implement the spec.
