#!/usr/bin/env python3
# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Runs the conformance suite of the honeyhook open spec against one adapter.

    python3 run.py [options] -- ADAPTER [ARGUMENT...]

The adapter is a program that reads one JSON request per line on its standard
input and writes one JSON reply per line on its standard output. README.md,
next to this file, defines the requests, the replies and the case files.

Needs Python 3.8 or later and nothing outside the standard library.
"""

import argparse
import base64
import json
import os
import queue
import subprocess
import sys
import threading

SPEC = "1.1"
HERE = os.path.dirname(os.path.abspath(__file__))

# The members of a request that hold bytes. A case file writes each as a
# source (see `source_bytes`); the adapter gets base64.
BYTES_MEMBERS = ("manifest", "body", "signature", "placements")

LEVELS = ("exact", "decoding")


class Failure(Exception):
    """A case did not get the reply it expects. The text says why, and never
    repeats a string the adapter sent."""


def source_bytes(source, directory, named=None):
    """The bytes a case file means by `source`: the name of an entry in the
    file's `manifests`, or an object with one of `text`, `base64`, `json` and
    `file`."""
    if isinstance(source, str):
        if named is None or source not in named:
            raise ValueError("no manifest named %r in this file" % source)
        return source_bytes(named[source], directory)
    if not isinstance(source, dict) or len(source) != 1:
        raise ValueError("a source is an object with one of text, base64, json, file")
    (kind, value), = source.items()
    if kind == "text":
        return value.encode("utf-8")
    if kind == "base64":
        return base64.b64decode(value, validate=True)
    if kind == "json":
        return json.dumps(value).encode("utf-8")
    if kind == "file":
        with open(os.path.join(directory, value), "rb") as file:
            return file.read()
    raise ValueError("a source is an object with one of text, base64, json, file")


def wire(data):
    return base64.b64encode(data).decode("ascii")


def token_texts(manifest):
    """The token texts of a plaintext manifest, if it is one."""
    try:
        tokens = json.loads(manifest.decode("utf-8"))["tokens"]
        return [entry["token"] for entry in tokens if len(entry["token"]) >= 8]
    except (ValueError, KeyError, TypeError):
        return []


class Adapter:
    """The adapter process, one request and one reply at a time."""

    def __init__(self, command, timeout):
        self.timeout = timeout
        self.count = 0
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        self.lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def ask(self, request):
        """Sends one request. Returns the reply and the line it came on."""
        self.count += 1
        request = dict(request, id=self.count)
        try:
            self.process.stdin.write(json.dumps(request).encode("utf-8") + b"\n")
            self.process.stdin.flush()
            line = self.lines.get(timeout=self.timeout)
        except (OSError, queue.Empty):
            raise Failure("the adapter did not answer")
        if line is None:
            raise Failure("the adapter stopped")
        try:
            text = line.decode("utf-8")
            reply = json.loads(text)
        except ValueError:
            raise Failure("the reply is not one line of JSON")
        if not isinstance(reply, dict) or reply.get("id") != self.count:
            raise Failure("the reply does not carry the request's id")
        return reply, text

    def close(self):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=self.timeout)
        except (OSError, subprocess.TimeoutExpired):
            self.process.kill()


def build_request(case, group, directory, manifests):
    """The request as the adapter gets it, and the strings its reply must not
    hold."""
    request = dict(group.get("request", {}))
    request.update(case.get("request", {}))
    secrets = list(case.get("secrets", []))
    for name in BYTES_MEMBERS:
        if name in request:
            named = manifests if name == "manifest" else None
            data = source_bytes(request[name], directory, named)
            if name == "manifest":
                secrets += token_texts(data)
            request[name] = wire(data)
    if "traces" in request:
        request["traces"] = [wire(source_bytes(s, directory)) for s in request["traces"]]
    return request, secrets


def expect(condition, why):
    if not condition:
        raise Failure(why)


def same(expected, reply, member):
    expect(member in reply, "the reply has no `%s`" % member)
    expect(
        reply[member] == expected[member] and type(reply[member]) is type(expected[member]),
        "`%s` should be %s" % (member, json.dumps(expected[member])),
    )


def contains(whole, part, path="event"):
    """Whether `whole` holds everything in `part`: objects member by member,
    anything else by equality."""
    if isinstance(part, dict):
        expect(isinstance(whole, dict), "%s should be an object" % path)
        for name, value in part.items():
            expect(name in whole, "%s.%s is missing" % (path, name))
            contains(whole[name], value, "%s.%s" % (path, name))
    else:
        expect(
            whole == part and type(whole) is type(part),
            "%s should be %s" % (path, json.dumps(part)),
        )


def lookup(value, path):
    for name in path.split("."):
        if not isinstance(value, dict) or name not in value:
            return None
        value = value[name]
    return value


def check(op, expected, reply):
    """Raises `Failure` unless `reply` is what the case expects."""
    result = reply.get("result")
    expect(
        result == expected["result"],
        "the result should be %s and is %s"
        % (expected["result"], result if isinstance(result, str) and len(result) < 24 else "something else"),
    )
    if op == "load-manifest" and result == "loaded":
        tokens = reply.get("tokens")
        expect(isinstance(tokens, list), "the reply has no `tokens` list")
        if "hashed" in expected:
            same(expected, reply, "hashed")
        if "count" in expected:
            expect(len(tokens) == expected["count"], "there should be %d tokens" % expected["count"])
        if "tokens" in expected:
            expect(tokens == expected["tokens"], "`tokens` is not what the manifest holds")
    elif op == "scan" and result == "deny":
        same(expected, reply, "token_id")
        for member in ("tenant", "pass", "offset"):
            if member in expected and member in reply:
                same(expected, reply, member)
    elif op == "deny-reply" and result == "deny":
        if "status" in expected and "status" in reply:
            same(expected, reply, "status")
        try:
            body = json.loads(reply["body"])
        except (KeyError, TypeError, ValueError):
            raise Failure("`body` should be a string that holds a JSON object")
        expect(
            isinstance(body, dict) and sorted(body) == ["action", "deny_reason", "reference_id"],
            "the reply body should have action, deny_reason and reference_id, and nothing else",
        )
        expect(body["action"] == "deny", "action should be deny")
        same(expected["body"], body, "reference_id")
        if "deny_reason" in expected["body"]:
            expect(body["deny_reason"] == expected["body"]["deny_reason"], "deny_reason is not the expected text")
        else:
            reason = body["deny_reason"]
            expect(isinstance(reason, str) and reason, "deny_reason should be a string that says why")
    elif op == "alert" and result == "alert":
        event = reply.get("event")
        expect(isinstance(event, str), "`event` should be a string")
        expect("\n" not in event and "\r" not in event, "the event should be one line")
        try:
            event = json.loads(event)
        except ValueError:
            raise Failure("the event should be JSON")
        contains(event, expected.get("contains", {}))
        for path in expected.get("present", []):
            expect(lookup(event, path) is not None, "event.%s is missing" % path)
        for path in expected.get("absent", []):
            expect(lookup(event, path) is None, "event.%s should not be there" % path)
        for path, value in expected.get("equal", {}).items():
            # Never the value found: it may be what should have been left out.
            expect(lookup(event, path) == value, "event.%s is not exactly what it should be" % path)
    elif op == "parse-trace" and result == "accepted":
        for member in ("calls", "reads", "opaque"):
            if member in expected:
                same(expected, reply, member)
    elif op == "parse-trace" and result == "refused":
        if "line" in expected:
            same(expected, reply, "line")
        if "file" in expected and "file" in reply:
            same(expected, reply, "file")
    elif op == "load-placements" and result == "loaded":
        if "count" in expected:
            same(expected, reply, "count")


def run_case(adapter, case, group, directory, manifests):
    """Returns `(status, reason)`: status is pass, fail or unsupported."""
    try:
        request, secrets = build_request(case, group, directory, manifests)
    except (OSError, ValueError, TypeError) as error:
        return "fail", "the case file is wrong: %s" % error
    try:
        reply, line = adapter.ask(request)
        if reply.get("result") == "unsupported":
            return "unsupported", ""
        # With echoing on, the body of a deny reply holds the token: that is
        # what the option is for. Nothing else in any reply may.
        if request.get("echo") is True and isinstance(reply.get("body"), str):
            line = json.dumps({k: v for k, v in reply.items() if k != "body"})
        expect(not any(secret in line for secret in secrets), "the reply holds token text")
        expect(reply.get("result") != "error", "the adapter reported an error of its own")
        check(request.get("op"), case["expect"], reply)
    except Failure as failure:
        return "fail", str(failure)
    return "pass", ""


def load_files(directory):
    files = []
    for name in sorted(os.listdir(directory)):
        if name.endswith(".json"):
            with open(os.path.join(directory, name), encoding="utf-8") as file:
                files.append(json.load(file))
    return files


def run(adapter, directory, required):
    """Runs every case. Returns the description the adapter gave of itself,
    one row for each group, and one for each case."""
    described, _ = adapter.ask({"op": "describe"})
    claims = described.get("claims")
    if described.get("result") != "ok" or not isinstance(claims, list):
        raise Failure("the adapter did not answer `describe` with its claims")
    groups, cases = [], []
    for file in load_files(directory):
        for group in file["groups"]:
            level = group.get("level")
            needs = group["needs"]
            claimed = all(need in claims for need in needs)
            must = claimed or (level in required and not group.get("optional", False))
            row = {
                "area": file["area"],
                "group": group["group"],
                "level": level,
                "optional": group.get("optional", False),
                "needs": needs,
                "claimed": claimed,
                "cases": 0,
                "passed": 0,
                "failed": 0,
                "unsupported": 0,
            }
            for case in group["cases"]:
                status, reason = run_case(adapter, case, group, directory, file.get("manifests"))
                if status == "unsupported" and must:
                    status = "fail"
                    reason = (
                        "the adapter claims this and answered unsupported"
                        if claimed
                        else "unsupported, and level %s is required" % level
                    )
                row["cases"] += 1
                row[{"pass": "passed", "fail": "failed", "unsupported": "unsupported"}[status]] += 1
                entry = {"area": file["area"], "group": group["group"], "name": case["name"], "status": status}
                if reason:
                    entry["reason"] = reason
                cases.append(entry)
            groups.append(row)
    return described, groups, cases


def table(groups, markdown):
    header = ["area", "group", "level", "cases", "pass", "fail", "unsupported"]
    rows = [
        [g["area"], g["group"], g["level"] or "-", g["cases"], g["passed"], g["failed"], g["unsupported"]]
        for g in groups
    ]
    total = ["total", "", ""] + [sum(row[i] for row in rows) for i in range(3, 7)]
    rows = [[str(cell) for cell in row] for row in rows + [total]]
    if markdown:
        lines = ["| " + " | ".join(header) + " |", "|---|---|---|---:|---:|---:|---:|"]
        lines += ["| " + " | ".join(row) + " |" for row in rows]
        return "\n".join(lines)
    widths = [max(len(row[i]) for row in rows + [header]) for i in range(len(header))]
    line = lambda row: "  ".join(
        cell.ljust(width) if i < 3 else cell.rjust(width) for i, (cell, width) in enumerate(zip(row, widths))
    ).rstrip()
    return "\n".join([line(header), line(["-" * width for width in widths])] + [line(row) for row in rows])


def results_markdown(described, groups, cases, required):
    name = described.get("name") if isinstance(described.get("name"), str) else "unnamed"
    failed = [case for case in cases if case["status"] == "fail"]
    lines = [
        "# Conformance results: %s" % name,
        "",
        "Written by `run.py --results`; do not edit. Spec %s." % SPEC,
        "",
        "Claims: %s." % ", ".join("`%s`" % claim for claim in described["claims"]),
        "",
        "Levels required of it: %s." % (", ".join(required) or "none"),
        "",
        table(groups, markdown=True),
        "",
    ]
    if failed:
        lines += ["## Failures", ""]
        lines += ["- %s / %s / %s: %s" % (c["area"], c["group"], c["name"], c["reason"]) for c in failed]
        lines.append("")
    else:
        lines += ["No case failed.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Run the honeyhook conformance suite against an adapter.",
        usage="run.py [options] -- ADAPTER [ARGUMENT...]",
    )
    parser.add_argument("--cases", default=os.path.join(HERE, "cases"), help="the directory of case files")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--require",
        action="append",
        default=[],
        choices=LEVELS,
        help="count `unsupported` at this level as a failure; may be repeated",
    )
    parser.add_argument("--results", metavar="FILE", help="write the report to FILE in Markdown")
    parser.add_argument("--check-results", metavar="FILE", help="fail unless FILE is what --results would write")
    parser.add_argument("--timeout", type=float, default=30.0, help="seconds to wait for one reply")
    parser.add_argument("adapter", nargs=argparse.REMAINDER, help="the adapter's command line, after --")
    options = parser.parse_args()
    command = options.adapter[1:] if options.adapter[:1] == ["--"] else options.adapter
    if not command:
        parser.error("name the adapter after --")
    required = [level for level in LEVELS if level in options.require]

    try:
        adapter = Adapter(command, options.timeout)
    except OSError as error:
        print("could not start the adapter: %s" % error, file=sys.stderr)
        return 2
    try:
        described, groups, cases = run(adapter, options.cases, required)
    except Failure as failure:
        print("the suite could not be run: %s" % failure, file=sys.stderr)
        return 2
    finally:
        adapter.close()

    failed = [case for case in cases if case["status"] == "fail"]
    ok = not failed
    markdown = results_markdown(described, groups, cases, required)
    if options.results:
        with open(options.results, "w", encoding="utf-8", newline="\n") as file:
            file.write(markdown)
    stale = False
    if options.check_results:
        try:
            with open(options.check_results, encoding="utf-8") as file:
                stale = file.read() != markdown
        except OSError:
            stale = True

    if options.json:
        report = {
            "spec": SPEC,
            "adapter": {key: described.get(key) for key in ("name", "version", "spec", "claims")},
            "required": required,
            "ok": ok and not stale,
            "groups": groups,
            "cases": cases,
        }
        print(json.dumps(report, indent=2))
    else:
        print("adapter: %s %s" % (described.get("name"), described.get("version")))
        print("claims:  %s" % ", ".join(described["claims"]))
        print()
        print(table(groups, markdown=False))
        print()
        for case in failed:
            print("FAIL %s / %s / %s: %s" % (case["area"], case["group"], case["name"], case["reason"]))
        print("%d cases: %d passed, %d failed, %d unsupported." % (
            len(cases),
            sum(case["status"] == "pass" for case in cases),
            len(failed),
            sum(case["status"] == "unsupported" for case in cases),
        ))
    if stale:
        print("%s is out of date: write it again with --results" % options.check_results, file=sys.stderr)
    return 0 if ok and not stale else 1


if __name__ == "__main__":
    sys.exit(main())
