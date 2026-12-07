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
`--decode-depth`, `--alerts <target>`. Run the proxy with no arguments for the
full list. Two differences:

- `--alerts stdout` is refused. Standard output carries the MCP messages.
- The tokens file is read once, at start. There is no `--reload-secs`.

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

## What happens on a hit

| The line with the token is | The agent gets | The server gets |
|---|---|---|
| a response | a JSON-RPC error with the same id, code `-31001` | nothing |
| a notification | nothing: the line is dropped | nothing |
| a request (older servers) | nothing: the line is dropped | a JSON-RPC error for its request |
| a batch (2025-03-26) | an error for each response in it | nothing |
| not JSON, or not JSON-RPC | nothing: the line is dropped | nothing |

In every case one alert is raised and the session is quarantined.

The error names the tool (or the method) and the token id, says that the
session is quarantined, and says that a person releases it with
`honeyhook-mcp-proxy release` in a terminal outside the agent session. Error
codes are outside JSON-RPC's reserved range, as the MCP specification asks:
`-31001` token found, `-31002` session quarantined, `-31003` not fully
screened. `error.data.honeyhook` carries `reason`, `session` and, for
`-31001`, `token_id`.

The alert is the OCSF Detection Finding that `honeyhook_core::alert` builds,
with `enforcement_point` `mcp-proxy` and the JSON-RPC request id as
`metadata.correlation_uid`. The core's `Alert` has no field for a tool name,
so the proxy adds its own fields under `unmapped` after the event is built:
`tool_name` (for tool results), `mcp_method`, `mcp_message` (`response`,
`notification`, `request`, `batch` or `not-json-rpc`), `session`, and
`quarantined` (whether this event quarantined the session).

A server line that is not JSON breaks the MCP specification ("the server MUST
NOT write anything to its stdout that is not a valid MCP message"). The proxy
scans it as bytes all the same. Clean, it is relayed unchanged, and the client
deals with it as it would without the proxy. With a token, it is dropped.

## Quarantine

**A session** is a name in a state directory: the file
`<state-dir>/<session>.json`. One proxy fronts one server for one tenant, and
every proxy started with the same state directory and session name shares one
quarantine: a token surfaced by any of an agent's MCP servers stops all of
them, and one release reopens all of them.

- `--state-dir`: default `$HONEYHOOK_STATE_DIR`, else
  `$XDG_STATE_HOME/honeyhook/mcp-proxy`, else
  `~/.local/state/honeyhook/mcp-proxy`. Created for its owner only (0700).
- `--session`: default derived from the directory the proxy is started in
  (its name plus a hash of its path), which for most agents is the project
  directory. So by default all the MCP servers of one project share a
  session, and two projects do not. MCP itself has no session to key on: the
  2026-07-28 revision says a stdio process is not a conversation.

The record is written atomically with mode 0600. It holds the token id, the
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
- Notifications and responses from the client pass.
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
`-31003`) and an alert is raised, but the session goes on. The message was
not shown to hold a token, large encoded results are ordinary, and the error
tells an agent nothing about where decoys are. With `allow` the message is
relayed and an alert is raised. A token that is in the message byte for byte
is found whatever the budget.

**Dry-run** (`--dry-run`) relays everything, raises the alerts it would have
raised marked as dry-run, never quarantines, and does not enforce a
quarantine that is already recorded.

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
- A server that has not exited 5 seconds after its input was closed is
  killed. The MCP specification suggests SIGTERM before SIGKILL; the standard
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
  that is not JSON: scanned as bytes, relayed if clean.
- In a JSON-RPC batch from a server, requests to the client are not answered
  when the batch is withheld.
- The proxy remembers up to 65,536 unanswered requests to name the tool in
  alerts. Past that, scanning goes on but alerts for further answers name no
  tool.
- The tokens file is not reloaded while the proxy runs.
