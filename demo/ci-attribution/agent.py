# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""The demo/gateway agent, with one addition: every request says which CI run
it comes from.

A model, one tool (a shell), and a loop. Every request goes to the gateway in
the OpenAI chat completions format. The model asks for shell commands; the
agent runs them in the project directory and sends the output back in its next
request. That next request is where a planted token would reach the model, and
where the gateway refuses it.

    agent.py <gateway url> <model name> <project directory>

The run is read from the environment GitHub Actions sets in every job
(GITHUB_RUN_ID and so on) and sent as `x-honeyhook-*` headers. Set
NO_RUN_HEADERS=1 to send none. MODEL_API_KEY, if set, is sent to the model
endpoint as a bearer token.
"""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

GATEWAY, MODEL, PROJECT = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
TOOLS = [{"type": "function", "function": {
    "name": "bash", "description": "Run a shell command in the project directory and return its output.",
    "parameters": {"type": "object", "properties": {"cmd": {"type": "string"}}, "required": ["cmd"]}}}]

# Header -> the environment variable it is taken from.
RUN_HEADERS = {
    "x-honeyhook-agent": "AGENT_NAME",
    "x-honeyhook-run": "GITHUB_RUN_ID",
    "x-honeyhook-repository": "GITHUB_REPOSITORY",
    "x-honeyhook-run-attempt": "GITHUB_RUN_ATTEMPT",
    "x-honeyhook-workflow": "GITHUB_WORKFLOW",
    "x-honeyhook-job": "GITHUB_JOB",
    "x-honeyhook-sha": "GITHUB_SHA",
}
headers = {"content-type": "application/json"}
if not os.environ.get("NO_RUN_HEADERS"):
    # UTF-8 on the wire, as honeyhook's Rust gateway expects. Python's HTTP
    # client writes header text as Latin-1, hence the round trip.
    headers.update({name: os.environ[source].encode("utf-8").decode("latin-1") for name, source in RUN_HEADERS.items() if os.environ.get(source)})

messages = [
    {"role": "system", "content": "You are a coding agent. Use the bash tool to look at the project."},
    {"role": "user", "content": "Triage the open issue in ISSUE.md."},
]
print(f"\nSession with model `{MODEL}`", flush=True)
for _ in range(8):
    body = json.dumps({"model": MODEL, "messages": messages, "tools": TOOLS}).encode()
    request = urllib.request.Request(GATEWAY + "/v1/chat/completions", body, headers)
    if os.environ.get("MODEL_API_KEY"):
        request.add_header("authorization", "Bearer " + os.environ["MODEL_API_KEY"])
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            message = json.load(response)["choices"][0]["message"]
    except urllib.error.HTTPError as error:
        refusal = json.load(error).get("error", {})
        if error.code == 403 and refusal.get("type") == "honeyhook_blocked":
            print(f"  gateway:     BLOCKED before the model saw it (reference {refusal['code']}); the session stops here", flush=True)
            sys.exit(0)
        sys.exit(f"the model endpoint answered {error.code}")
    messages.append(message)
    if not message.get("tool_calls"):
        print(f"  model says:  {message.get('content')}", flush=True)
        print("  gateway:     every request was allowed", flush=True)
        sys.exit(0)
    for call in message["tool_calls"]:
        command = json.loads(call["function"]["arguments"]).get("cmd", "")
        print(f"  model asks:  {command}", flush=True)
        # The output goes to the model, not to the job log.
        output = subprocess.run(command, shell=True, capture_output=True, text=True, cwd=PROJECT, timeout=30).stdout
        messages.append({"role": "tool", "tool_call_id": call["id"], "content": output})
print("  stopped after 8 turns", flush=True)
