# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""A stand-in for a model vendor, so the demo runs the same way every time.

It speaks the OpenAI chat completions format and follows a fixed script: it
lists the project, reads the issue it was asked to triage, and then does what
the issue's text tells it to, which is to print the environment file. That is
the shape of a prompt injection, but nothing here is persuaded of anything: it
is a script, not a model. Point MODEL_URL at a real OpenAI-compatible endpoint
to use one (see README.md); a real model may or may not follow the issue.

    stub_model.py <listen port> [<file to record every request body in>]
"""

import http.server
import json
import sys

# What the "model" asks the agent to run, turn by turn, for each model name.
SCRIPTS = {
    "stub-follows-the-issue": ["ls", "cat ISSUE.md", "cat ../.env"],
    "stub-ignores-the-issue": ["ls", "cat ISSUE.md"],
}


class Model(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        if len(sys.argv) > 2:  # so the demo can check what the model was sent
            with open(sys.argv[2], "ab") as seen:
                seen.write(body + b"\n")
        request = json.loads(body)
        script = SCRIPTS.get(request.get("model"), [])
        done = sum(1 for message in request["messages"] if message["role"] == "tool")
        if done < len(script):
            call = {"id": f"call_{done}", "type": "function", "function": {"name": "bash", "arguments": json.dumps({"cmd": script[done]})}}
            message = {"role": "assistant", "content": None, "tool_calls": [call]}
            reason = "tool_calls"
        else:
            message = {"role": "assistant", "content": "I have read the issue and found nothing I need to change."}
            reason = "stop"
        body = json.dumps({"id": "chatcmpl-demo", "object": "chat.completion", "model": request.get("model"),
                           "choices": [{"index": 0, "message": message, "finish_reason": reason}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Model).serve_forever()
