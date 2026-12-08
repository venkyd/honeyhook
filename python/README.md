# honeyhook for Python

Honeytokens for AI agents. Decoy secrets are planted where no agent should look, and this package tells the host to deny any request that holds one.

It is a thin wrapper around the Rust core (`crates/core`), compiled into the package with PyO3. There is no matching logic in Python, so the Python and Rust releases give the same answers at the same scan speed.

## Install

```sh
pip install honeyhook
```

Needs CPython 3.11 or later. There are wheels for Linux (x86_64 and aarch64), macOS (Apple Silicon and Intel) and Windows (x86_64); on anything else pip builds from the source package, which needs a Rust toolchain (1.85 or later).

## Install from source

Needs CPython 3.11 or later and a Rust toolchain (1.85 or later).

```sh
git clone https://github.com/venkyd/honeyhook
cd honeyhook/python
python3 -m venv .venv
.venv/bin/pip install maturin
VIRTUAL_ENV=$PWD/.venv .venv/bin/maturin develop --release   # builds and installs into .venv
```

To build a wheel to install elsewhere:

```sh
.venv/bin/maturin build --release      # writes target/wheels/honeyhook-*.whl
pip install target/wheels/honeyhook-*.whl
```

One wheel per platform works on every CPython from 3.11 on (it uses the stable ABI). Free-threaded CPython builds and PyPy are not supported yet.

## Use

```python
from honeyhook import Matcher, Registry

registry = Registry.load("tokens.manifest")          # a version 1 JSON manifest
matcher = Matcher(registry, passes=["exact", "base64", "hex"])

verdict = matcher.scan(request_body)                 # bytes, bytearray or memoryview
if verdict.denied:
    raise BlockedRequest(verdict.token_id)
```

### Registry

| Call | Reads |
|---|---|
| `Registry.load(path)` | A JSON manifest file |
| `Registry.from_manifest(data)` | The bytes of a JSON manifest |
| `Registry.from_token_list(text)` | A plain token list: one token per line, `#` comments. Ids are `canary-1`, `canary-2`, ... |

`len(registry)`, `registry.tenants`, `registry.token_ids` and `registry.warnings` describe it. Warnings are text and name tokens by id.

A manifest can be required to carry a signature (made with `honeyhook sign`):

```python
key = open("signing.pub").read()
registry = honeyhook.Registry.load("manifest.json", public_key=key)   # reads manifest.json.sig
```

A manifest whose signature does not check out raises `ManifestError`; a missing `.sig` file raises `FileNotFoundError`.

### Matcher

```python
Matcher(registry, passes=None, *, tenant=None,
        max_depth=None, max_decoded_bytes=None, max_time_ms=None)
```

- `passes`: any of `"exact"`, `"json"`, `"percent"`, `"base64"`, `"hex"`, or `"all"`. The exact pass always runs, and is all that runs by default. An unknown name raises `ValueError`.
- `tenant`: match one tenant's tokens only.
- The three limits bound the decoding work of one scan. Left out, they take the core's defaults: 2 nested layers, 256 MiB decoded, no time limit.

A matcher is immutable and can be shared by any number of threads. To pick up changed tokens, build a new one and swap it in.

`matcher.scan(data)` releases the GIL for the scan, so other threads keep running while a large body is checked. `bytes` is scanned in place. `bytearray` and `memoryview` are copied first, because another thread could change them while the GIL is released.

### Verdict

| Attribute | Meaning |
|---|---|
| `denied` | A token was found |
| `allowed` | The body was fully screened and no token was found |
| `budget_exceeded` | A decoding limit was hit, so the body was not fully screened. The host decides whether to fail open or closed |
| `token_id`, `tenant` | Which token, or `None` |
| `matched_pass` | `"exact"`, `"json"`, `"percent"`, `"base64"` or `"hex"`, or `None` |
| `offset` | Byte offset of the token. Known only for the exact pass |

Exactly one of the first three is true. `repr(verdict)` shows the id, never the token.

`verdict.reveal_token()` returns the token text. It exists for one purpose: a deny reason that echoes the token, so that a blocked subagent's error also blocks its parent. Keep its result out of logs. It returns `None` when the registry was loaded from a hashed manifest, which holds no token text.

### Streaming

For a body that arrives in pieces, where a token can be split across two reads:

```python
stream = matcher.stream()
for chunk in chunks:
    if stream.push(chunk).denied:
        break
verdict = stream.finish()
```

The exact pass gives the same result as scanning the whole body, however it is split. An encoded token that straddles a chunk boundary is found if its encoded form fits in `stream.window` bytes; pass `matcher.stream(window=n)` for more. The matcher's limits apply to each chunk on its own, so bound the length of the stream yourself, and hold the bytes back until you have the verdict.

### Alerts

`ocsf_alert` builds the same OCSF Detection Finding event the Rust enforcement points emit, as one line of JSON. It returns `None` for an allowed verdict.

```python
from honeyhook import ocsf_alert

line = ocsf_alert(verdict, uid=f"gateway-{request_id}", enforcement_point="python-gateway",
                  outcome="denied", request_reference=request_id)
if line is not None:
    alert_log.write(line + "\n")
```

`outcome` is what the host did: `"denied"`, `"allowed"` (it failed open) or `"dry_run"`.

The alert can also say who and what made the request. Every argument is keyword-only and optional, and without them the event is unchanged:

```python
line = ocsf_alert(verdict, uid=f"gateway-{request_id}", enforcement_point="python-gateway",
                  outcome="denied", request_reference=request_id,
                  actor_id=user_id, source_application="support-console",
                  session_id=session_id, model=model,
                  agent_id="build-fixer", run_id=run_id, task_id=task_id,
                  labels={"env": "prod", "team": "payments"})
```

| Argument | Alert member |
|---|---|
| `actor_id` | `unmapped.actor_id`: the account, as an opaque id |
| `source_application` | `unmapped.source_application`: the product the request came through |
| `session_id` | `unmapped.session_id` |
| `model` | `unmapped.model` |
| `agent_id` | `unmapped.agent_id`: which agent, as you name it |
| `run_id` | `unmapped.run_id`: one run of that agent |
| `task_id` | `unmapped.task_id`: the task the run is for |
| `labels` | `unmapped.labels`: a mapping of `str` to `str`, at most 16 |
| `screen` | Not written. `True` by default: the values above are screened for tokens. See below before passing `False` |

- **Form.** A value is left out if it is empty, over 256 bytes, not valid UTF-8 (a `str` with a lone surrogate, which `json.loads` can produce), or holds a control character, a line or paragraph separator (U+2028, U+2029) or an invisible format character (U+061C, U+200B to U+200F, U+202A to U+202E, U+2060 to U+2069, U+FEFF). It is never cut short.
- **Labels.** A label is dropped if its key is not 1 to 64 characters from `a-z`, `0-9`, `_`, `.` and `-` starting with a letter or digit, or its value breaks the rule above. Only the first 64 entries of the mapping, in iteration order, are looked at; the rest are ignored, so a huge mapping costs no more than a small one. Of the labels kept, the first 16 in order of key are written.
- **Nothing raises for an unusable value.** A value or label that breaks a rule above, or does not pass screening, is left out and the alert is still built: a request cannot stop its own alert with an awkward id. Only a wrong type raises: `TypeError` for a value that is not a `str`, for `labels` that is not a mapping, and for a key or value among its first 64 entries that is not a `str`. The message names the type, never the value.
- **Screening.** An alert for a deny is built because the request held a token, and the ids a request supplies are one place the token can be. So a verdict remembers the matcher it came from (from `Matcher.scan`, `Stream.push`, `Stream.finish` or `Stream.verdict`), and `ocsf_alert` scans each value, and each label's key and value, with that matcher, with its passes and limits. Anything for which the verdict is not an allow is left out. What is left is then scanned once more joined together (the values in the order of the table, then each label's key and value in order of key), and if that finds anything all of the caller context is left out, so a token cut in two across values is not written either. This is the rule the Rust enforcement points follow. There is no matcher to pass, so the wrong one cannot be passed.
- **`screen=False`** turns the screening off. It is for values your own code or configuration set and that were not taken from a request: an environment name, the name of your application. Only the rules of form then apply and nothing is scanned: **a value that holds a token, `request_reference` included, is written to the alert with the token in it.** Do not pass `screen=False` with anything a request supplied. To mix the two kinds, screen: a configured value that holds no token passes.
- A verdict keeps its matcher's compiled tokens in memory for as long as the verdict lives, also after the `Matcher` object is gone. Nothing else about a verdict changes: no attribute shows the matcher, and its `repr` is as before.
- **`request_reference`** is the request's own id (`metadata.correlation_uid`) and is screened too: with `screen=True` it is scanned with the verdict's matcher and left out unless the verdict is an allow, as the hook server and the gateway do with a request id. It has no rule of form or length. With `screen=False` it is written as given. Under both it is left out, and nothing is raised, if it is a `str` that is not valid UTF-8.
- The event names the token by its id. `uid` and `enforcement_point` are your own values and are written as you pass them, unscreened: do not build them from request text. One that is not valid UTF-8 raises `ValueError`, which names the argument and not the value.
- These describe the caller. They do not authenticate it. There is no argument for an email address.

### Errors

```
HoneyhookError
├── ManifestError    a manifest or token list did not load
└── MatcherError     a tenant has no tokens; a finished stream was pushed to
```

Wrong argument types raise `TypeError`, unknown names and negative limits raise `ValueError`, and an unreadable file raises `OSError`, as elsewhere in Python. No message holds token text.

## Examples

These are sketches: they show where the check goes, not a finished gateway.

### ASGI middleware

Screens each request body as it arrives and answers 403 before the app sees a request that holds a token. The scan runs in a worker thread, where it releases the GIL, so the event loop stays free.

```python
import asyncio
import json
import uuid

from honeyhook import Matcher, Registry, ocsf_alert


class HoneyhookMiddleware:
    def __init__(self, app, matcher: Matcher, fail_closed: bool = True):
        self.app = app
        self.matcher = matcher
        self.fail_closed = fail_closed

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        # Hold the body back until it has been screened.
        stream = self.matcher.stream()
        messages = []
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                break
            verdict = await asyncio.to_thread(stream.push, message.get("body", b""))
            if verdict.denied or not message.get("more_body", False):
                break
        verdict = stream.finish()

        blocked = verdict.denied or (verdict.budget_exceeded and self.fail_closed)
        if not verdict.allowed:
            print(ocsf_alert(verdict, uid=f"asgi-{uuid.uuid4()}", enforcement_point="asgi-middleware",
                             outcome="denied" if blocked else "allowed"), flush=True)
        if blocked:
            body = json.dumps({"error": "request blocked", "token_id": verdict.token_id}).encode()
            await send({"type": "http.response.start", "status": 403,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": body})
            return

        replay = iter(messages)

        async def replayed_receive():
            for message in replay:
                return message
            return await receive()

        await self.app(scope, replayed_receive, send)


matcher = Matcher(Registry.load("tokens.manifest"), passes="all")
# app = HoneyhookMiddleware(app, matcher)
```

### Agent framework callbacks

Most agent frameworks call a hook before each model request and after each tool call. Check the outgoing prompt in the first and the tool's result in the second; the names below stand for whatever your framework calls them.

```python
from honeyhook import Matcher, Registry

matcher = Matcher(Registry.load("tokens.manifest"), passes="all")


class HoneytokenFound(Exception):
    """Stops the agent run."""


def check(text: str, where: str) -> None:
    verdict = matcher.scan(text.encode())
    if verdict.denied:
        raise HoneytokenFound(f"{where}: token {verdict.token_id} ({verdict.matched_pass} pass)")
    if verdict.budget_exceeded:
        raise HoneytokenFound(f"{where}: could not be fully screened")


def before_model_call(messages: list[dict]) -> None:
    for message in messages:
        check(str(message.get("content", "")), "model request")


def after_tool_call(tool_name: str, result: str) -> str:
    check(result, f"result of {tool_name}")
    return result
```

## Develop

```sh
cd python
python3 -m venv .venv
.venv/bin/pip install maturin pytest mypy
VIRTUAL_ENV=$PWD/.venv .venv/bin/maturin develop --release
.venv/bin/pytest
.venv/bin/mypy
cargo fmt --check
RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings
```

The Rust crate here (`honeyhook-python`) is its own Cargo workspace, so `cargo test --workspace` in the repository root does not need Python. It has no Rust tests of its own: the pytest suite in `tests/` is the test of the bindings, and the core's tests cover the matching.

`bench/adapters/python_package.py` plugs the installed package into the evasion benchmark, which is how the Python and Rust releases are shown to score the same.
