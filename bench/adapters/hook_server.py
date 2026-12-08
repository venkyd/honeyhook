# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Benchmark adapter for any server that speaks the Claude Inference hooks
protocol the way anthropics/honeytokens does.

It tests the server through its real interface: it starts the binary with a
tokens file and a signing secret, then signs and posts each request as
Anthropic would, and reads the verdict from the reply.

    hook_server.py --binary <server> [--arg <server-arg>]... <tokens-file>

Adapter protocol (see ../README.md): print "ready", then for each line on
stdin, which is the path of one request, print "allow", "deny", "incomplete"
or "error". Run Honeyhook with its default verdict references so a budget
denial can be identified by its reference.
"""

import argparse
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


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until_listening(port, process, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"the server exited with status {process.returncode} before it was listening")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("the server did not start listening in time")


def classify_reply(reply):
    """Distinguishes a token denial from a refusal to forward unchecked content."""
    if not isinstance(reply, dict):
        return "error"
    action = reply.get("action")
    if action == "deny" and reply.get("reference_id") == "budget-exceeded":
        return "incomplete"
    return action if action in ("allow", "deny") else "error"


def verdict(port, key, body):
    """Signs and posts one request body and classifies the reply."""
    request_id = "req_bench"
    timestamp = str(int(time.time()))
    signed = f"{request_id}.{timestamp}.".encode() + body
    signature = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        connection.request(
            "POST",
            "/hook",
            body,
            {"webhook-id": request_id, "webhook-timestamp": timestamp, "webhook-signature": f"v1,{signature}"},
        )
        response = connection.getresponse()
        reply = response.read()
        if response.status != 200:
            return "error"
        return classify_reply(json.loads(reply))
    except (OSError, ValueError, http.client.HTTPException):
        return "error"
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--arg", action="append", default=[], help="an extra argument for the server; repeat for more")
    parser.add_argument("tokens")
    args = parser.parse_args()

    key = os.urandom(24)
    port = free_port()
    environment = dict(os.environ, HONEYTOKENS_SECRET="whsec_" + base64.b64encode(key).decode())
    server = subprocess.Popen(
        [args.binary, *args.arg, args.tokens, f"127.0.0.1:{port}"],
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_until_listening(port, server)
        print("ready", flush=True)
        for line in sys.stdin:
            path = line.rstrip("\n")
            if not path:
                continue
            with open(path, "rb") as f:
                print(verdict(port, key, f.read()), flush=True)
    finally:
        server.kill()
        server.wait()


if __name__ == "__main__":
    main()
