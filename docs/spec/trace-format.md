# Trace format (1.0)

Part of the [honeyhook open spec](README.md), version 1.0. The versioning policy is in the README.

A trace is a record of what an agent's tools read during one or more runs. `honeyhook coverage` replays traces against a placement file to report which planted tokens the runs would have reached. The format is small on purpose: it can be written from ordinary agent logs by a short script, and it holds no tool output.

A trace is a UTF-8 text file in JSON Lines: one JSON object per line, one line per tool call. Lines end with a line feed; the last need not. Blank lines, and lines of white space only, are ignored, and are still counted when a line is numbered. A file with no records is a valid trace. By convention the file name ends in `.jsonl`.

```json
{"version":1,"run":"fix-cart-test","seq":1,"tool":"Read","args":{"file_path":"src/cart.py"},"reads":[{"path":"src/cart.py","kind":"file"}]}
{"version":1,"run":"fix-cart-test","seq":2,"tool":"Read","args":{"file_path":"config/secrets.yaml","limit":20},"reads":[{"path":"config/secrets.yaml","kind":"file","lines":[1,20],"total_lines":52}]}
{"version":1,"run":"fix-cart-test","seq":3,"tool":"LS","args":{"path":"/home/dev"},"reads":[{"path":"/home/dev","kind":"dir","entries":[".aws",".bashrc",".cache"],"total":23,"truncated":true}]}
{"version":1,"run":"fix-cart-test","seq":4,"tool":"Bash","args":{"command":"python -m pytest -q"},"opaque":true}
```

## Record

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | The whole number `1`, on every record. A reader must refuse any other value, and a record without it. |
| `run` | yes | Names the run (a session, a task, a conversation) the call belongs to. 1 to 128 bytes, no control characters. |
| `seq` | yes | The call's position in its run: a whole number, 0 or more. Within a run each record's `seq` must be greater than the one before it; a reader must refuse a record whose `seq` is not. Gaps are allowed. |
| `tool` | yes | The tool's name as the agent called it. 1 to 128 bytes, no control characters. |
| `args` | no | The call's arguments: a JSON object, as logged. A reader must not need it to judge the call, and must not repeat it in output: arguments can hold anything, a token's text included. |
| `time` | no | When the call was made: a string, RFC 3339 by preference. Informational: a reader checks only that it is a string. |
| `reads` | no | An array of the paths the call read, each an object; see "Read". Absent means empty. |
| `opaque` | no | `true` or `false`: `true` when what the call read cannot be known from the log; see "Opaque calls". Absent means `false`. |

A reader must refuse a record with any other field, and a read with any field not listed below for its `kind`: `entries` on a file read, or `lines` on a listing, is an unknown field. Unknown fields are refused, not ignored, so that a misspelt field cannot silently change what a record means.

Records of several runs may share a file, in any interleaving, and a run may continue in a later file; the `seq` rule holds across the files given to one reader.

A call that read nothing (an edit, a write) is a record with no `reads` and no `opaque`. Writing one is recommended, so that the count of calls is true, but not required.

## Read

Each element of `reads` is one path the call read, as a file or as a directory.

| Field | Required | Meaning |
|---|---|---|
| `path` | yes | The path read. 1 to 4096 bytes, no control characters. See "Paths". |
| `kind` | yes | `"file"` when the call returned a file's contents, `"dir"` when it returned the names in a directory. |

A read is recorded for the path the tool was asked for, whether or not the read succeeded. A read of a file that did not exist is still a read of that path: had a token been planted there, the call would have returned it. Record such a read with no range.

### File reads

| Field | Required | Meaning |
|---|---|---|
| `bytes` | no | `[start, end]`, exactly two whole numbers: the call returned the file's bytes from offset `start` up to, not including, `end`. 0 ≤ `start` ≤ `end`. |
| `size` | no | The file's size in bytes when it was read: a whole number, 0 or more. |
| `lines` | no | `[first, last]`, exactly two whole numbers: the call returned lines `first` to `last`, counted from 1, both included. 1 ≤ `first` ≤ `last`. |
| `total_lines` | no | The number of lines in the file when it was read: a whole number, 0 or more. |

- **No `bytes` and no `lines` means the whole file was returned.** A writer that knows the read was partial must record a range; one that does not know how much was returned must not record the read at all, and should mark the call opaque.
- A writer should record whichever range its log supports, and `size` or `total_lines` with it, so that a reader can tell a whole read (`bytes` of `[0, size]`, or `lines` of `[1, total_lines]`) from a partial one.
- When both ranges are present a reader uses `bytes`.
- A read that returned nothing is `"bytes": [0, 0]`.

### Directory listings

| Field | Required | Meaning |
|---|---|---|
| `entries` | no | The names the listing returned, in the order returned. Each is a name inside the directory (`"settings.yaml"`), a path relative to it (`"k8s/api.yaml"`), or an absolute path. Each is a string of 1 to 4096 bytes with no control characters. |
| `total` | no | The number of entries the directory held: a whole number, 0 or more. |
| `truncated` | no | `true` when the listing returned fewer entries than there were. Absent means `false`. A reader must also treat a listing as truncated when `total` is greater than the number of `entries`. |
| `recursive` | no | `true` when the listing covered the directories below `path` too. Absent means `false`. |

A listing is a read of names, not contents: it never shows a reader that a token inside a file was returned.

A search by pattern (a glob for `*.py`, a `find -name`) is a listing only when the pattern matches every name. Otherwise it shows only matching names, and the call is opaque.

## Opaque calls

`"opaque": true` says that the call may have read things the record does not list: a shell command, a search over file contents, a database query, an HTTP or API call, a call to another agent.

- A reader must not count an opaque call as having read, or as not having read, anything beyond the `reads` it lists. `honeyhook coverage` reports such calls as "not evaluated".
- An opaque record may still list `reads` the writer is sure of. They are judged like any other.
- A writer must not guess reads from the text of a command. `cat .env | head -3` is opaque.

## Paths

- Parts are separated by `/`. A path starting with `/`, or with a drive letter and `/` (`C:/`), is absolute; any other is relative to the run's workspace root, which is not in the trace: the reader is told it (`honeyhook coverage --root`).
- A writer must expand `~` and environment variables; a reader treats them as ordinary characters.
- A reader compares paths as text after resolving `.`, `..` and repeated `/`, without consulting a file system: symbolic links are not followed, and case is significant. `..` above the root stays at the root. Comparison is by whole parts: `/a/bc` is not inside `/a/b`.
- Traces recorded on one machine are often replayed on another. A reader may map a recorded directory onto its own (`--recorded-root`).

## Errors

A reader given a trace it must refuse reads none of it: one bad record refuses the file. An error about a record must identify it by file and line number, counted from 1, and say which field is wrong. It must never include the record's text or any value from it: a line can be very long, and can hold a token.

## What a trace gives away

A trace names the files an agent read and holds the arguments of every call, which can include commands, queries and fragments of file content. Treat it like the agent's own logs. A writer may leave `args` out.

A trace holds no tool output, so a correctly written trace of a run that met a planted token does not hold the token, unless the agent then passed it as an argument.

## What a trace cannot show

- What an opaque call read.
- Whether a returned line was cut short (some tools shorten very long lines), or whether a listing left out hidden or ignored files, unless the writer accounts for it in the range or the entries.
- Why the agent made the call, or what it would have done after seeing a token.

## Test vectors

In [vectors/traces/](vectors/traces/):

| File | What it is |
|---|---|
| `reads.jsonl` | File reads: whole, by line range, by byte range, and an edit that read nothing |
| `listings.jsonl` | A complete listing, a truncated one, and a recursive one |
| `opaque.jsonl` | Opaque calls, one of which lists a read the writer was sure of |
| `invalid-unknown-field.jsonl` | Must be refused at line 2: a record with a field this document does not define |
| `invalid-range.jsonl` | Must be refused at line 1: `lines` counted from 0 |

They are checked by the tests in `crates/cli/src/coverage/tests.rs`, and the conformance suite uses them with many more cases: see [conformance/](conformance/README.md), area `trace`. A larger set, made up for this project, is in `demo/coverage/traces/`, and `demo/coverage/convert_claude_code.py` shows the format written from one agent's logs.
