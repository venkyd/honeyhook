# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""A stand-in for a model vendor: answers every request with how many body
bytes it received, and prints each piece of a body as it arrives, so that it
shows what Envoy let through and when."""

import json
import socketserver


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            request_line = self.rfile.readline().decode("latin-1").strip()
            if not request_line:
                return
            headers = {}
            while True:
                line = self.rfile.readline().decode("latin-1").strip()
                if not line:
                    break
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
            print(f"request: {request_line}", flush=True)
            received, complete = self.read_body(headers)
            if not complete:
                print(f"  body cut off after {received} bytes: the request was reset", flush=True)
                return
            print(f"  body complete: {received} bytes", flush=True)
            reply = json.dumps({"received": received}).encode()
            self.wfile.write(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                + f"content-length: {len(reply)}\r\n\r\n".encode()
                + reply
            )

    def read_body(self, headers):
        """Returns the bytes received and whether the body arrived in full."""
        received = 0
        if headers.get("transfer-encoding", "").lower() == "chunked":
            while True:
                size_line = self.rfile.readline()
                if not size_line.strip():
                    return received, False
                size = int(size_line.split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    return received, True
                chunk = self.rfile.read(size + 2)
                received += max(len(chunk) - 2, 0)
                print(f"  chunk: {len(chunk) - 2} bytes", flush=True)
                if len(chunk) < size + 2:
                    return received, False
        length = int(headers.get("content-length", "0"))
        while received < length:
            piece = self.rfile.read1(min(65536, length - received))
            if not piece:
                return received, False
            received += len(piece)
            print(f"  piece: {len(piece)} bytes", flush=True)
        return received, True


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 8080), Handler).serve_forever()
