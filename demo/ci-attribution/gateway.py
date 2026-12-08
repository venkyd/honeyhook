# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""The demo/gateway gateway, with one addition: the alert says which CI run
the request came from.

It accepts OpenAI-style chat completion requests, scans each request body for
honeytokens, and forwards the clean ones to the model at MODEL_URL. A request
holding a token is refused with 403 and never reaches the model. The alert for
it carries what the request's `x-honeyhook-*` headers say about the run, and is
appended to the alerts file.

    gateway.py <manifest> <listen port> <alerts file>   (MODEL_URL in the environment)

The headers are claims: whoever sends the request chooses them, and nothing
here verifies them. This is a demo: one request at a time is read whole into
memory, responses are not streamed, and it listens on 127.0.0.1 only.
"""

import http.server
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request

import honeyhook

MODEL_URL = os.environ["MODEL_URL"].rstrip("/")
ALERTS = sys.argv[3]
matcher = honeyhook.Matcher(honeyhook.Registry.load(sys.argv[1]), "all")
lock = threading.Lock()
count = 0

# Request header -> label in the alert.
LABEL_HEADERS = {
    "x-honeyhook-repository": "repository",
    "x-honeyhook-run-attempt": "run_attempt",
    "x-honeyhook-workflow": "workflow",
    "x-honeyhook-job": "job",
    "x-honeyhook-sha": "sha",
}
# An owner and a name as GitHub allows them; `.` and `..` are not names.
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/(?!\.\.?$)[A-Za-z0-9_.-]{1,100}")
NUMBER = re.compile(r"[0-9]+")


def header(headers, name):
    """A header's value as UTF-8 text, or None. As the Rust gateway does, a
    header that appears twice or is not UTF-8 is left out."""
    values = headers.get_all(name) or []
    if len(values) != 1:
        return None
    try:
        # http.server decodes header bytes as Latin-1; undo that.
        return values[0].encode("latin-1").decode("utf-8") or None
    except UnicodeError:
        return None


def run_context(headers):
    """What the request says about its run: (agent_id, run_id, labels)."""
    labels = {label: header(headers, name) for name, label in LABEL_HEADERS.items()}
    labels = {label: value for label, value in labels.items() if value}
    run_id = header(headers, "x-honeyhook-run")
    repository, attempt = labels.get("repository", ""), labels.get("run_attempt", "")
    # The link is built only from values of the expected shape, so that a
    # header cannot point it somewhere else.
    if run_id and NUMBER.fullmatch(run_id) and NUMBER.fullmatch(attempt) and REPOSITORY.fullmatch(repository):
        labels["run_url"] = f"https://github.com/{repository}/actions/runs/{run_id}/attempts/{attempt}"
    return header(headers, "x-honeyhook-agent"), run_id, labels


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
            agent_id, run_id, labels = run_context(self.headers)
            with lock:
                count += 1
                # honeyhook screens these values with the matcher the verdict
                # came from, and leaves out any that holds a token.
                alert = honeyhook.ocsf_alert(
                    verdict, uid=f"demo-ci-attribution-{count}", enforcement_point="gateway", outcome="denied",
                    agent_id=agent_id, run_id=run_id, labels=labels,
                )
                with open(ALERTS, "a", encoding="utf-8") as alerts:
                    alerts.write(alert + "\n")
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
        except OSError:
            return self.reply(502, b'{"error": {"message": "the model endpoint could not be reached", "type": "bad_gateway"}}')


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Gateway).serve_forever()
