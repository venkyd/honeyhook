# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""A small model gateway that screens requests with honeyhook's Python package.

It accepts OpenAI-style chat completion requests, scans each request body for
honeytokens, and forwards the clean ones to the model at MODEL_URL. A request
holding a token is refused with 403 and never reaches the model.

    gateway.py <manifest> <listen port>      (MODEL_URL in the environment)

This is a demo: one request at a time is read whole into memory, responses are
not streamed, and it listens on 127.0.0.1 only.
"""

import http.server
import json
import os
import sys
import urllib.error
import urllib.request

import honeyhook

MODEL_URL = os.environ["MODEL_URL"].rstrip("/")
matcher = honeyhook.Matcher(honeyhook.Registry.load(sys.argv[1]), "all")
count = 0


class Gateway(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # the default access log is noise here
        pass

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        global count
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        verdict = matcher.scan(body)
        if not verdict.allowed:
            # Fail closed: a body that could not be fully screened is refused too.
            count += 1
            alert = honeyhook.ocsf_alert(verdict, uid=f"demo-gateway-{count}", enforcement_point="gateway", outcome="denied")
            print(f"ALERT {alert}", file=sys.stderr, flush=True)
            reference = verdict.token_id or "not-fully-screened"
            error = {"message": "This request contains a string your organization has blocked.", "type": "honeyhook_blocked", "code": reference}
            return self.reply(403, json.dumps({"error": error}).encode())
        forward = urllib.request.Request(MODEL_URL + self.path, body, {"content-type": "application/json"})
        if self.headers.get("authorization"):
            forward.add_header("authorization", self.headers["authorization"])
        try:
            with urllib.request.urlopen(forward, timeout=120) as response:
                return self.reply(response.status, response.read())
        except urllib.error.HTTPError as error:
            return self.reply(error.code, error.read())


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Gateway).serve_forever()
