# Placement format (1.0)

Part of the [honeyhook open spec](README.md), version 1.0. The versioning policy is in the README.

A placement file says where each token is planted. The manifest says what to look for; the placement file says where the decoys are. They are separate files on purpose: the manifest goes to enforcement points, and the placement file, which is a map of every tripwire, goes nowhere. It stays with whoever manages tokens. It holds no token text.

`honeyhook generate` writes it, `plant`, `rotate`, `retire` and `revoke` act on it and rewrite it, and `verify` and `coverage` read it.

## The file

One JSON object in UTF-8.

```json
{
  "version": 1,
  "placements": [
    { "id": "env-prod-01", "surface": "file", "location": "config/.env", "key": "AWS_SECRET_ACCESS_KEY" },
    { "id": "k8s-pay-01", "surface": "kubernetes", "location": "payments/app-secrets", "key": "api-key" },
    { "id": "vault-01", "surface": "command", "location": "secret/data/app",
      "command": ["./vault-put.sh"], "check": ["./vault-has.sh"], "remove": ["./vault-delete.sh"] }
  ]
}
```

Top level:

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | The whole number `1`. A reader must refuse any other value, and a file without it. |
| `placements` | yes | An array of entries, each an object. It may be empty. |

Entry:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | The `id` of a token in the manifest. A string, not empty, with no control character. |
| `surface` | yes | The kind of place: `file`, `kubernetes` or `command`; see "Surfaces". A string, not empty. |
| `location` | yes | Where, in the surface's own terms. A string, not empty, with no control character. |
| `key` | no | The name the token is stored under: a variable in a file, a key in a Secret. A string. |
| `format` | no | How the token is written: `value` (the default), `key-name` or `raw`. A string. |
| `value` | no | What is stored against the token when the token is the name (`format` `key-name`). A string. |
| `command` | no | The `command` surface: the program that writes the token, then its arguments. |
| `check` | no | The program that says whether the token is in place, then its arguments. |
| `remove` | no | The program that takes the token out, then its arguments. |

Rules for a reader:

- It must refuse a file that is not valid JSON or whose top level is not an object, a file with any other top-level field, and an entry with any field not listed. Unknown fields are refused, not ignored. In particular there is no `token` field.
- It must refuse an entry whose `id` or `location` holds a control character: U+0000 to U+001F, or U+007F. Both are printed in reports, written to the audit log and written a line each into scanner allowlists, where a line break would forge a line. Any other character is allowed.
- `command`, `check` and `remove`, when present, are arrays of strings with at least one element, and the first, the program, is not empty. A command is a list of arguments, never a line for a shell to split; a string is refused.
- An error names the entry by position (`placements[2]`) and the field. It must not repeat the file's contents.
- The same `id` may appear in several entries: one token planted in several places.
- A reader does not check `surface`, `format`, `key` or `value` further, and does not check `id` against a manifest. Those are judged when the entry is used. An entry whose `surface` no planter knows is a record for people: it loads, `plant` fails on it, and `verify` reports it as skipped.

The file is written readable by its owner only, and replaced in one step (a temporary file with a random name, made so that an existing file or link of that name is refused, then a rename).

A relative `location` of a `file` placement, and a program named with a directory, start from the directory the placement file is in, however the placement file itself was named on the command line.

An entry whose `id` is not in the manifest is not an error for a reader. `verify` reports it as `UNKNOWN`. It is what `revoke --force` leaves behind for a token it could not take out of its location: see "What the commands do to the file".

## Surfaces

A planter is the code that writes a token to its place. honeyhook has three. A token leaves the tool only into the planted file or on the standard input of `kubectl` or of the user's command: never in an argument, an environment variable, a message or a log.

A planter does not wait for a child process without limit. `kubectl` or a user's command that has not finished within the time allowed (`--timeout`, 60 seconds by default) is killed, and the placement is reported as failed.

### `file`

`location` is the path of a file. The planter adds one line to it:

| `format` | The line | Notes |
|---|---|---|
| `value` (default) | `KEY=<token>` | `KEY` is `key`. Without `key` it is the `id` in capitals, with every character that is not a letter or digit turned into `_`, and `_` put first if it would start with a digit. |
| `key-name` | `<token>=<value>` | So that the token shows where names are listed. `value` defaults to nothing and must be one line. The token must hold only letters, digits, `_`, `.` and `-`. |
| `raw` | `<token>` | The token on a line of its own. |

- `key` must be letters, digits, `_`, `.` or `-`, and not start with a digit.
- **Planting.** If the token's bytes are anywhere in the file already, nothing is written. For `value`, if a line of the file already assigns `KEY` (`KEY=...`, or `export KEY=...`), the planter refuses: a decoy must not shadow a setting that is in use. For `value` and `key-name`, if the file's name ends in `.json`, `.yaml`, `.yml`, `.toml` or `.xml` (in either case), the planter refuses: the line would break the file. Otherwise the line is added at the end, after a line break if the file did not end with one. The line break is the file's own: CR LF if the file's first line ends so, otherwise LF. Other lines are not touched. Missing directories are made, for their owner only. A new file is readable by its owner only; an existing one keeps its permissions.
- **Confinement.** With `--root`, a `location` with `..` among its own parts is refused, and so is one that leads outside the root through a symlink or as an absolute path.
- **Checking.** The token is in place if its bytes occur anywhere in the file.
- **Rotating.** Every occurrence of the old token's bytes is replaced by the new token, where it stands. If the old token is not in the file, the new one is planted as above.
- **Removing.** Lines the planter would have written are removed whole: for `value` and `raw`, a line equal to it; for `key-name`, a line that starts with the token and `=`. The file is never deleted: one left empty stays, empty, because the planter cannot know that it made the file. If the token is also somewhere the planter did not write it, it is left there and reported: a person removes it.

### `kubernetes`

`location` is `<namespace>/<secret name>`, both in lower case: letters, digits, `-` and `.`, starting with a letter or digit, at most 253 characters each. The planter writes one key of that Secret through `kubectl`, and makes the Secret if there is none.

- `format` `value` (default): the key is `key`, or the `id` without one, and its value is the token. `key-name`: the key is the token and its value is `value`. `raw` is refused.
- `key` must be letters, digits, `_`, `.` or `-`, at most 253 characters.
- A Secret the planter made carries the label `honeyhook/decoy: "true"`; one it added a key to carries `honeyhook/decoy: "partial"`. The label is for the people who own the Secret. It is also visible to anyone who can list Secret metadata, who can tell decoys from the rest by it without reading any Secret's data. That is accepted: an unlabelled decoy gets wired into workloads or deleted by its owners. Where it is not acceptable, use a `command` placement that writes the Secret without the label.
- `kubectl` is run as it is found, so it acts on the cluster of the ambient kube context, as the user that context names. Only `--namespace` is given to it.

### `command`

For everything else: cloud secret managers, databases, wikis. The entry names the programs, and honeyhook runs them.

- `command` is required. It is run to plant, and again to rotate.
- The token is written to the program's standard input, with no line end after it. It is in no argument and no environment variable.
- The program is run with its arguments as given, in the directory of the placement file, with nowhere to print to (its standard output and standard error are discarded, not read), and with these variables added to its environment:

  | Variable | Value |
  |---|---|
  | `HONEYHOOK_ID` | The entry's `id` |
  | `HONEYHOOK_SURFACE` | The entry's `surface` |
  | `HONEYHOOK_LOCATION` | The entry's `location` |
  | `HONEYHOOK_KEY` | The entry's `key`, when it has one |
  | `HONEYHOOK_ACTION` | `plant`, `rotate`, `check` or `remove` |

- Exit status 0 means it worked. Anything else is a failure, and so is not finishing in the time allowed. What the program prints is dropped, since it might echo its input. A process the program leaves running is not waited for.
- `check`, when present, is run with the token on its input and says whether that token is in place: 0 for yes. Before planting, `check` is run first, and if the token is there nothing is written. Without `check`, `verify` cannot tell and reports the entry as skipped.
- When rotating, `command` is run with `HONEYHOOK_ACTION=rotate` and the new token. It is not given the old one.
- `remove`, when present, is run with the token on its input to take it out. Without it, the token is left and reported: a person removes it.

## What the commands do to the file

| Command | Effect on the placement file |
|---|---|
| `generate` | Adds `{"id", "surface": "file", "location"}` for each place it was given. |
| `plant` | None. |
| `rotate` | For each entry whose token was replaced at its location, `id` becomes the new token's id. |
| `retire` | An entry whose token was taken out is removed. One whose token could not be taken out stays, so that `verify` goes on reporting it. |
| `revoke` | An entry whose token was taken out is removed. One whose token could not be taken out stays, and the token stays in the manifest: it is not revoked. With `--force` the token leaves the manifest all the same and the entry still stays; `verify` then reports it as `UNKNOWN`, since the manifest no longer has its id, until a person cleans the location and deletes the entry. No command can do that for them: the token's text went with the manifest entry. |

The new token of a rotation has the old id with the next rotation number: `x` gives `x-r2`, and `x-r5` gives `x-r6`. An id the manifest holds, or that the audit log has ever named, is passed over. If a rotation stops half way, the new token is in the manifest and the old one is still active; `rotate` of the same id then uses that new token (an active token of the same tenant with a later rotation number of the same id, that has no placement yet, or that the log names as the replacement, or that holds the placements while the old id holds none) instead of making another.

The order of writes is: manifest (new token added), locations, placement file, manifest (old token retired or removed), audit log. For `revoke`: locations, manifest, placement file, audit log. A token in a location is therefore always in the manifest.

## The audit log

Each action is recorded in a log beside the placement file: the placement file's name with `.log` added. It is JSON Lines, one object per line, appended, and created readable by its owner only. It never holds token text.

A line is written after the change it records is complete in the manifest and the placement file. If the log cannot be written, the command says so and exits with 1; nothing is left half done on its account.

```json
{"action":"plant","id":"env-prod-01","location":"config/.env","result":"planted","surface":"file","time":"2026-12-07T10:15:00Z"}
{"action":"rotate","id":"env-prod-01","location":"config/.env","new_id":"env-prod-02","old_token":"retired","reason":"schedule","result":"rotated","surface":"file","time":"2027-03-01T09:00:00Z"}
```

| Member | Present | Value |
|---|---|---|
| `time` | always | When, in UTC, as `YYYY-MM-DDThh:mm:ssZ` |
| `action` | always | `plant`, `rotate`, `retire` or `revoke` |
| `id` | always | The token's id. For `rotate`, the old token's |
| `surface`, `location` | when the line is about one placement | As in the entry |
| `result` | always | See below |
| `reason` | `rotate`, `retire`, `revoke` | `leak`, `schedule` or `other` |
| `new_id` | `rotate` | The id of the token that replaces it |
| `old_token` | `rotate`, when the placement was replaced | `retired` or `revoked`: what becomes of the old token |
| `manifest` | `revoke` | `removed`, or `kept` when the token was not revoked because it could not be taken out of a location |

| `action` | `result` |
|---|---|
| `plant` | `planted`, or `failed`. A token already in place is not logged, and neither is a retired token that `plant` skips. |
| `rotate` | `rotated`, or `failed` |
| `retire` | `retired`, or `left-in-place` when the token could not be taken out |
| `revoke` | `revoked`, or `left-in-place` |

There is one line for each placement acted on. A token retired or revoked that had no placement gets one line with no `surface` or `location`, and so does a rotation that only had the old token's life left to end. The order of the members in a line is not fixed. A reader of the log must ignore members it does not know: a 1.x revision may add some.

## What a placement file gives away

Every place a decoy is. With it, an agent, or anyone, knows what not to touch. Keep it off servers, out of repositories and out of anything an agent can read. The audit log names the same places and deserves the same care.

## Conformance

The suite checks reading the file: see [conformance/](conformance/README.md), area `placement`. It does not run planters.
