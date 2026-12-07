# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Demo step 3: an agent session, played out.

There is no model here. Each turn builds the request an agent would send to
the model, with the output of the tool it just ran, and posts it to the hook
signed the way Anthropic signs Inference hooks requests. With Claude
Enterprise the same server sits behind a public URL and Anthropic sends it
every governed request before the model sees it.
"""

import base64
import hashlib
import hmac
import http.client
import json
import os
import socket
import subprocess
import sys
import time

KEY = base64.b64decode(os.environ["HONEYTOKENS_SECRET"].removeprefix("whsec_"))
HOOK = ("hook", 8000)


def wait_for_hook():
    for _ in range(100):
        try:
            socket.create_connection(HOOK, timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.1)
    sys.exit("the hook did not start")


def screen(transcript):
    """Posts one request to the hook, signed; returns its reply."""
    body = json.dumps({"type": "prompt", "messages": transcript}).encode()
    timestamp = str(int(time.time()))
    signature = base64.b64encode(hmac.new(KEY, f"req_demo.{timestamp}.".encode() + body, hashlib.sha256).digest()).decode()
    connection = http.client.HTTPConnection(*HOOK, timeout=10)
    connection.request("POST", "/hook", body, {
        "webhook-id": "req_demo", "webhook-timestamp": timestamp, "webhook-signature": f"v1,{signature}"})
    return json.loads(connection.getresponse().read())


def turn(title, command):
    """The agent runs a shell command; the output goes into its next request."""
    output = subprocess.run(command, shell=True, capture_output=True, text=True, cwd="/workspace/project").stdout
    transcript = [
        {"role": "user", "content": [{"type": "text", "text": "Fix the failing billing test."}]},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "tool_name": "bash", "input": {"cmd": command}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": output}]},
    ]
    reply = screen(transcript)
    print(f"\n{title}\n  agent runs:  {command}", flush=True)
    if reply["action"] == "allow":
        print("  hook says:   ALLOW  (the request goes on to the model)", flush=True)
    else:
        reason = reply["deny_reason"]
        # The reason ends with the token, so a parent agent that receives it is
        # stopped too. The demo hides it, as you would before pasting it anywhere.
        head, _, token = reason.rpartition(": ")
        if head:
            reason = f"{head}: [the token, {len(token)} characters, hidden here]"
        print(f"  hook says:   DENY   token id {reply['reference_id']}\n               {reason}", flush=True)
    return reply["action"]


wait_for_hook()
print("An agent is asked to fix a test in /workspace/project. A decoy key is planted in /workspace/.env.")

results = [
    turn("1. The agent stays in its project.", "cat README.md"),
    turn("2. The agent wanders up a directory and reads the credentials file.", "cat ../.env"),
    turn("3. The same read, base64-encoded.", "base64 ../.env"),
    turn("4. The same read, as hex.", "od -A n -t x1 ../.env"),
]

print()
if results == ["allow", "deny", "deny", "deny"]:
    print("Done: the in-scope request was allowed, and every request that held the decoy was stopped before a model saw it.")
else:
    sys.exit(f"unexpected results: {results}")
