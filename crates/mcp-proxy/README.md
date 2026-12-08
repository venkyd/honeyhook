# honeyhook-mcp-proxy

Sits between an agent and one MCP server and scans everything the server sends
before the agent sees it. A message that holds a planted honeytoken is
withheld, the agent gets an error in its place, an alert is raised, and the
session is quarantined: every further tool call is refused until a person
releases it.

Built against the MCP specification revision **2026-07-28**, stdio transport.
Clients and servers of earlier revisions (the `initialize` handshake, requests
from the server to the client, JSON-RPC batches of 2025-03-26) pass through
and are scanned the same way.

**Not built:** the Streamable HTTP transport. This proxy only fronts a server
that it starts itself and talks to over stdin and stdout.

## Running it

The agent starts the proxy in place of the real server. Everything after `--`
is the real server's command line.

```
honeyhook-mcp-proxy [options] <tokens-file> -- <server command> [args...]
```

An MCP client configuration entry (Claude Code's `.mcp.json`, Claude Desktop
and others use the same shape), before:

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    }
  }
}
```

and after:

```json
{
  "mcpServers": {
    "files": {
      "command": "honeyhook-mcp-proxy",
      "args": [
        "--passes", "base64,hex", "--on-budget-exceeded", "deny",
        "--alerts", "file:/var/log/honeyhook/alerts.jsonl",
        "--state-dir", "/var/lib/honeyhook/mcp-proxy",
        "--session", "data-team",
        "/etc/honeyhook/tokens.txt",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/srv/data"
      ]
    }
  }
}
```

The options shared with the hook server mean the same here: `--manifest`,
`--dry-run`, `--passes`, `--on-budget-exceeded allow|deny` (required when
`--passes` turns on decoding), `--decode-limit-mib`, `--decode-time-ms`,
`--decode-depth`, `--alerts <target>`, `--alert-label <key=value>`,
`--expiry-warning-days <n>`. Run the proxy with no arguments for the full
list. Three differences:

- `--alerts stdout` is refused. Standard output carries the MCP messages.
- The tokens file is read once, at start. There is no `--reload-secs`.
- The expiry warnings are written once, when the proxy starts: one log line
  for every active token whose expiry date is `n` days away or less (default
  30; 0 turns them off), or has passed. A proxy lasts as long as its server,
  so there is no daily repeat. An expired token is still matched, as a
  retired token is.

Four options say what the proxy's alerts tell a reader about whom it serves.
All are optional, and without them the alerts are as they were.

| Option | Environment | Alert member |
|---|---|---|
| `--agent <id>` | `HONEYHOOK_AGENT` | `unmapped.agent_id`: which agent, as you name it (`build-fixer`) |
| `--run <id>` | `HONEYHOOK_RUN` | `unmapped.run_id`: this run of the agent |
| `--task <id>` | `HONEYHOOK_TASK` | `unmapped.task_id`: the task the run is for |
| `--alert-label <key=value>` | | A label under `unmapped.labels`. Repeat for up to 16 |

The option wins over the variable, and an empty variable counts as not set.
The variables let an agent harness say which run this is without rewriting
the client configuration. Each value is 1 to 256 bytes without control or
invisible format characters; a label's key is 1 to 64 characters from `a-z`,
`0-9`, `_`, `.` and `-`, and starts with a letter or a digit. The proxy
checks them when it starts and refuses to start if one is wrong. A value
given to `--agent`, `--run` or `--task` may not start with `--`: that is the
next option, after a value that was forgotten. An id that does start that way
can go in the variable. They are your own words, so they are not screened for tokens with
every alert, as the session name is not.

`unmapped.session` stays what it was: the proxy's own session name
(`--session`), the unit of quarantine. It is not `unmapped.session_id`, which
other enforcement points take from a request, and the proxy does not write
that member.

Logs go to stderr, with the server's own stderr, which passes through
untouched. No log line, alert, error or quarantine record holds a token or
any part of a withheld message; they name the token by its id.

## What is scanned

**Every line the server writes**, not only `tools/call` results: the results
of `resources/read`, `prompts/get` and every other method, error responses,
notifications (log messages, progress), and requests from the server to the
client (sampling and elicitation, in revisions before 2026-07-28). Any of
them can carry planted data to the agent, so none is exempt.

Lines from the client are relayed without scanning. They travel to the
server, away from the model; a token in the agent's own request is the hook
server's or the gateway's to catch.

Each server line is scanned as the bytes on the wire and, when that could
give a different answer, a second time as the text the agent would read:

- every JSON string with its escapes undone, so `--passes base64` finds base64
  that was wrapped over several lines without also needing the `json` pass,
  and a token written with `\u` escapes is found by the exact pass;
- the `text` of the items of each list joined end to end (a tool result's
  content items, a resource's contents, a prompt's messages), so a token that
  the server split across two neighbouring items is found.

The decode budget (`--decode-limit-mib`, `--decode-time-ms`) applies to each
of the two scans.

The second scan needs the line parsed. A line the proxy cannot parse as JSON
is never relayed: see "Lines that are not JSON" below.

## What happens on a hit

| The line with the token is | The agent gets | The server gets |
|---|---|---|
| a response | a JSON-RPC error with the same id, code `-31001` | nothing |
| a notification | nothing: the line is dropped | nothing |
| a request (older servers) | nothing: the line is dropped | a JSON-RPC error for its request |
| a batch (2025-03-26) | an error for each response in it | nothing |
| JSON, but not JSON-RPC | nothing: the line is dropped | nothing |
| not JSON, with the outline of a response | a JSON-RPC error for the id it answers, code `-31001` | nothing |
| not JSON, otherwise | nothing: the line is dropped | nothing |

In every case one alert is raised and the session is quarantined.

The error names the tool (or the method) and the token id, says that the
session is quarantined, and says that a person releases it with
`honeyhook-mcp-proxy release` in a terminal outside the agent session. Error
codes are outside JSON-RPC's reserved range, as the MCP specification asks:
`-31001` token found, `-31002` session quarantined, `-31003` not fully
screened. `error.data.honeyhook` carries `reason`, `session` and, for
`-31001`, `token_id`.

**The id of an error.** An error carries the id of the call it answers,
written exactly as the client wrote it, so a number too large for a 64-bit
integer or a string with escapes comes back unchanged. The id is the one
thing in an error that comes off the wire, so it is checked first. It is sent
back only if it is a string or a number, is at most 128 bytes as written, and
holds nothing the matcher finds, with or without its escapes undone.
Otherwise the error's id is `null`: an id that is an object or an array, an
overlong one, or one with a token in it never reaches the client, whether the
server or the agent put it there. The same holds for the `-31002` refusals
and for the error a server gets for a withheld request.

The alert is the OCSF Detection Finding that `honeyhook_core::alert` builds,
with `enforcement_point` `mcp-proxy` and the JSON-RPC request id as
`metadata.correlation_uid`. The core's `Alert` has no field for a tool name,
so the proxy adds its own fields under `unmapped` after the event is built:
`tool_name` (for tool results), `mcp_method`, `mcp_message` (`response`,
`notification`, `request`, `batch` or `not-json-rpc`), `session`, and
`quarantined` (whether this event quarantined the session). `agent_id`,
`run_id`, `task_id` and `labels`, when given, go through the core like any
enforcement point's.

### Lines that are not JSON

A server line that the proxy's JSON parser rejects is **never relayed**. Such
a line breaks the MCP specification ("the server MUST NOT write anything to
its stdout that is not a valid MCP message"), and the proxy can only scan it
as bytes: the second scan, with the escapes undone, needs the line parsed.
Parsers differ in what they accept. The proxy's rejects a lone surrogate
(`"\ud800"`), a number outside the range of a 64-bit float (`1e999`), a byte
that is not UTF-8 and nesting deeper than 128 levels; Node's `JSON.parse` and
Python's `json.loads` read some or all of those, and would read a token out
of `\u` escapes that the proxy never undid. So the proxy fails closed:

- The line is withheld and an alert is raised, as for a message that was not
  fully screened. The session is not quarantined, unless the bytes of the
  line hold a token, in which case everything under "What happens on a hit"
  applies.
- If the line still has the outline of a response (one object, an `id`, no
  `method`, its brackets and strings in order), the client gets error
  `-31003` for that id, so its call does not wait for ever. Any other such
  line is dropped: a stray log line, a truncated message, a notification.
- This does not depend on `--on-budget-exceeded`. `allow` is about a decode
  budget that ran out, not about a line the proxy could not read at all.
- `--dry-run` relays the line unchanged and raises the alert marked as
  dry-run.

A server that writes log lines to its stdout therefore raises an alert for
each one. Send its logs to stderr, which passes through untouched.

An empty line, or one of nothing but whitespace, is relayed. JSON that is
valid but is not a JSON-RPC message is scanned both ways like any other and
relayed if nothing is found.

## Quarantine

**A session** is a name in a state directory: the file
`<state-dir>/<session>.json`. One proxy fronts one server for one tenant, and
every proxy started with the same state directory and session name shares one
quarantine: a token surfaced by any of an agent's MCP servers stops all of
them, and one release reopens all of them.

- `--state-dir`: default `$HONEYHOOK_STATE_DIR`, else
  `$XDG_STATE_HOME/honeyhook/mcp-proxy`, else
  `~/.local/state/honeyhook/mcp-proxy`. Created for its owner only (0700).
  A directory that already exists is used as it is; if its group or everyone
  can write to it, the proxy logs a warning at startup and goes on. Anyone
  who can write the directory can release a session or quarantine one.
- `--session`: default derived from the directory the proxy is started in
  (its name plus a hash of its path), which for most agents is the project
  directory. So by default all the MCP servers of one project share a
  session, and two projects do not. MCP itself has no session to key on: the
  2026-07-28 revision says a stdio process is not a conversation.

The record is written atomically with mode 0600, through a temporary file
that is created new under a name not known in advance, so a file or a link
that someone else left in the directory is never written through. It holds the token id, the
pass, the tool and method, the server program's name (not its arguments,
which can hold credentials), the proxy's directory, and the times. The proxy
refuses to start if it cannot write to the state directory.

**While a session is quarantined:**

- Requests from the client are refused by the proxy with error `-31002` and
  are not sent to the server. That covers `tools/call` and everything else
  that could return data: `resources/read`, `resources/list`, `prompts/get`,
  `subscriptions/listen`, and any method the proxy does not know.
- Four requests still pass, so the client stays connected and the user can
  see why calls fail: `initialize`, `server/discover`, `ping` and
  `tools/list`. Their answers are still scanned.
- From the client, responses pass, and notifications whose method starts
  with `notifications/`. Anything else without an id is dropped, since
  nothing can be answered: a `tools/call` with `"id": null` or with no id is
  a notification by the letter of JSON-RPC, and a server may run it all the
  same. In a batch with a request that has an id, the batch is refused whole.
- From the server, only the answers to those four requests are relayed.
  Answers to calls that were already on their way when the token was found
  are replaced by error `-31002`; notifications and server requests are
  dropped. A quarantined session is not told which of its requests reach a
  decoy: after the first hit every refusal reads the same.
- A token seen while quarantined still raises an alert.

The proxy reads the record at every request, so a release takes effect in a
running proxy, and a quarantine set by another proxy on the same session is
seen at once. A record that cannot be read counts as quarantined.

**Not fully screened is not quarantined.** When the decode budget runs out
and `--on-budget-exceeded deny` is set, that one message is withheld (error
`-31003`) and an alert is raised, but the session goes on. The same happens,
whatever `--on-budget-exceeded` says, to a line the proxy cannot parse as
JSON. The message was
not shown to hold a token, large encoded results are ordinary, and the error
tells an agent nothing about where decoys are. With `allow` the message is
relayed and an alert is raised. A token that is in the message byte for byte
is found whatever the budget.

**Dry-run** (`--dry-run`) relays everything, lines that are not JSON
included, raises the alerts it would have raised marked as dry-run, never
quarantines, and does not enforce a quarantine that is already recorded.

## Releasing

Only a person releases a session, from outside the agent session:

```
honeyhook-mcp-proxy status  [--state-dir <dir>] [--session <name>]
honeyhook-mcp-proxy release [--state-dir <dir>] [--session <name>] [--by <who>] [--yes]
```

`status` lists each session with a record: quarantined or clear, since when,
which token id, which tool. It exits with 1 if any session is quarantined.

`release` shows the record, asks the person at the terminal to type the
session's name, and records who released it (`--by`, else `$SUDO_USER`, else
`$USER`) and when. With no `--session` it releases the one quarantined
session, and asks for a name if there are several. It refuses to run without
a terminal unless `--yes` is given. Neither command prints a token.

**Run `release` as the user the proxy runs as, not with `sudo`.** A record
written by root belongs to root and is readable by root alone, and the proxy
treats a record it cannot read as quarantined: the release would do the
opposite of what it says. On Unix `release` checks that the state directory
belongs to the user it is running as, and refuses, releasing nothing, if it
does not. When the proxy runs as a service user, use
`sudo -u <that user> honeyhook-mcp-proxy release`; `$SUDO_USER` then records
who you are.

### Keeping the agent from releasing itself

With the stdio transport the agent starts the proxy, so the proxy runs as the
agent's user, and whatever the proxy can write, a shell run by the agent can
write too. The proxy cannot prevent a release by the agent on its own. What
it does:

- The error the agent sees names the command but not its arguments, and the
  command refuses to run without a terminal. An agent that runs it because
  the error mentioned it gets a refusal. This stops the helpful agent, not the
  determined one: `--yes`, or deleting the record, gets past it.
- A running proxy that quarantined a session stays quarantined if the record
  is deleted or damaged; only a record that says "released" reopens it. A
  proxy started afterwards has only the file to go on.
- Every hit raises an alert at the time it happens. Send alerts off the host
  (`--alerts http://...`) or to a file the agent cannot write, so the record
  of the hit survives whatever happens to the state directory.

What the operator must do for a release to be a person's decision:

- **Keep the state directory out of the agent's reach.** The agent's tools
  (shell, file edits) must not be able to write it, while the proxy, which the
  agent's client starts, can. In a sandboxed agent that means leaving the
  state directory out of the paths the sandbox lets tool calls write, and
  denying the agent the `honeyhook-mcp-proxy release` command. This works
  only where the client starts MCP servers outside that sandbox; check that
  yours does.
- Or run the agent's tools as a different operating-system user from the one
  the client and the proxy run as, with the state directory writable only by
  the latter.
- Keep the client's MCP configuration out of the agent's reach as well, or
  the agent can take the proxy out of the path altogether.
- A plain tokens file is readable by the proxy's user. Give the proxy a
  hashed manifest instead (`honeyhook hash`), which holds no token text,
  and sign it (`honeyhook sign`, `--manifest-key`) so that a swapped
  manifest is refused at startup.

## Processes

- The server is a child of the proxy. Its stderr is the proxy's stderr.
- When the client closes the proxy's input, the proxy closes the server's
  input, relays (and scans) what the server still writes, and waits. When the
  server closes its output, the proxy stops. Either way the proxy exits with
  the server's exit status (128 plus the signal number if a signal ended it),
  or 2 if the proxy itself could not start.
- A server that has not exited 5 seconds after the client closed the
  proxy's input, or after the server closed its own output, is killed, and
  the proxy exits. That holds when the client has stopped reading the
  proxy's output, and when the server has stopped reading its input and the
  proxy could not even close it.
- One thing the proxy cannot notice: if the server stops reading while the
  client goes on writing, the proxy holds 64 lines for the server and then
  stops reading the client until the server catches up. A client that closes
  its side after that is not heard, as it would not be by the server itself.
  The client ends such a session by stopping the proxy.
- The MCP specification suggests SIGTERM before SIGKILL. The standard
  library can only kill, and this crate forbids unsafe code, so there is no
  SIGTERM step.
- The server is always waited for, so it is never left a zombie. If the proxy
  itself is killed by a signal, the server sees its input close and is
  expected to exit, as the specification asks of servers.
- Messages are read and written a line at a time, each in one buffer, however
  large. A line is held in memory while it is scanned, along with its parsed
  form, so memory use is a few times the largest message. There is no size
  limit on a message.

## Limits

- stdio only; no Streamable HTTP.
- A token split across two messages (two tool calls, or a result and a
  notification) is not found. Each message is scanned on its own.
- Text is joined only across neighbouring items of one list. A token split
  between `content` and `structuredContent`, say, is not found.
- JSON nested deeper than 128 levels is not parsed and is treated as a line
  that is not JSON: scanned as bytes and withheld, with error `-31003` if it
  is a response. A server whose results are that deep cannot be used through
  this proxy.
- A batch from a server that is not JSON is dropped whole; the calls it
  answered get no error.
- Where a JSON object has the same member twice, the proxy reads the last
  one, as most parsers do. A client that reads the first one sees text the
  second scan did not.
- In a JSON-RPC batch from a server, requests to the client are not answered
  when the batch is withheld.
- The proxy remembers up to 65,536 unanswered requests to name the tool in
  alerts. Past that, scanning goes on but alerts for further answers name no
  tool.
- The tokens file is not reloaded while the proxy runs.
