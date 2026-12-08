#!/usr/bin/env python3
# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""A second, deliberately small implementation of part of the honeyhook spec.

It was written from the documents in docs/spec, not from honeyhook's code,
and shares nothing with it. It is here to show that the conformance suite can
be passed by something other than honeyhook, and to catch cases that only
honeyhook could pass. It is not for production use: it is slow, and it does
a fraction of the spec.

What it implements: loading a plaintext manifest, and the verdict at level
exact from one, with tenant selection. It answers `unsupported` to everything
else: hashed manifests, signatures, decoding passes, bodies in pieces, the
deny reply, alerts, traces and placement files.

    python3 run.py -- python3 reference_adapter.py
"""

import base64
import json
import re
import sys

NAME = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})\Z", re.ASCII)
EXCLUDED = set(b'"\\/<>&')
ENTRY_FIELDS = {"id", "tenant", "state", "created", "expires", "token"}

UNSUPPORTED = {"result": "unsupported"}


class Refused(Exception):
    """The manifest breaks a rule. The text never holds anything from it."""


def date(value):
    """A date as (year, month, day), or a refusal."""
    match = DATE.match(value) if isinstance(value, str) else None
    if not match:
        raise Refused("a date is written YYYY-MM-DD")
    year, month, day = (int(part) for part in match.groups())
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if not 1 <= month <= 12 or not 1 <= day <= days[month - 1]:
        raise Refused("no such date")
    return year, month, day


def name(entry, field, default=None):
    if field not in entry and default is not None:
        return default
    value = entry.get(field)
    if not isinstance(value, str) or not NAME.match(value):
        raise Refused("`%s` must be 1 to 64 characters from A-Z a-z 0-9 . _ -" % field)
    return value


def not_a_number(_):
    raise ValueError


def load(manifest):
    """The entries of a plaintext manifest, each a dict with `token` as bytes.
    Returns None for a hashed manifest, which this adapter does not read."""
    try:
        top = json.loads(manifest.decode("utf-8"), parse_constant=not_a_number)
    except ValueError:
        raise Refused("not valid JSON")
    if not isinstance(top, dict):
        raise Refused("the manifest must be an object")
    if "hashed" in top:
        return None
    if set(top) - {"version", "tokens"}:
        raise Refused("unknown field")
    if type(top.get("version")) is not int or top["version"] != 1:
        raise Refused("version must be 1")
    if not isinstance(top.get("tokens"), list) or not top["tokens"]:
        raise Refused("tokens must be an array with at least one entry")
    entries, ids, texts = [], set(), set()
    for position, entry in enumerate(top["tokens"]):
        if not isinstance(entry, dict):
            raise Refused("tokens[%d] must be an object" % position)
        if set(entry) - ENTRY_FIELDS:
            raise Refused("tokens[%d] has an unknown field" % position)
        loaded = {
            "id": name(entry, "id"),
            "tenant": name(entry, "tenant", "default"),
            "state": entry.get("state", "active"),
        }
        if loaded["state"] not in ("active", "retired"):
            raise Refused("tokens[%d]: state must be active or retired" % position)
        for field in ("created", "expires"):
            if field in entry:
                date(entry[field])
                loaded[field] = entry[field]
        if "created" in entry and "expires" in entry and date(entry["expires"]) < date(entry["created"]):
            raise Refused("tokens[%d]: expires is earlier than created" % position)
        token = entry.get("token")
        if not isinstance(token, str):
            raise Refused("tokens[%d]: token must be a string" % position)
        try:
            token = token.encode("ascii")
        except UnicodeEncodeError:
            raise Refused("tokens[%d]: a token is visible ASCII" % position)
        if not 8 <= len(token) <= 256:
            raise Refused("tokens[%d]: a token has 8 to 256 bytes" % position)
        if any(byte < 0x21 or byte > 0x7E or byte in EXCLUDED for byte in token):
            raise Refused("tokens[%d]: a token is visible ASCII without \" \\ / < > &" % position)
        if loaded["id"] in ids or token in texts:
            raise Refused("tokens[%d] repeats an id or a token" % position)
        ids.add(loaded["id"])
        texts.add(token)
        entries.append(dict(loaded, token=token))
    return entries


def scan(entries, body, tenant):
    """The verdict of the exact pass: the token whose occurrence ends first."""
    own = [entry for entry in entries if entry["tenant"] == tenant]
    best = None
    for entry in own or entries:
        start = body.find(entry["token"])
        if start >= 0:
            end = start + len(entry["token"])
            if best is None or (end, start) < best[:2]:
                best = (end, start, entry)
    if best is None:
        return {"result": "allow"}
    _, start, entry = best
    return {"result": "deny", "token_id": entry["id"], "tenant": entry["tenant"], "pass": "exact", "offset": start}


def handle(request):
    op = request.get("op")
    if op == "describe":
        return {
            "result": "ok",
            "name": "reference (Python, exact level, plaintext manifests)",
            "version": "1",
            "spec": "1.0",
            "claims": ["manifest", "scan"],
        }
    if op not in ("load-manifest", "scan"):
        return UNSUPPORTED
    try:
        entries = load(base64.b64decode(request["manifest"]))
    except Refused as refused:
        if op == "scan":
            return {"result": "error", "message": "the manifest did not load"}
        return {"result": "refused", "message": str(refused)}
    if entries is None:
        return UNSUPPORTED
    if op == "load-manifest":
        tokens = [{key: value for key, value in entry.items() if key != "token"} for entry in entries]
        return {"result": "loaded", "hashed": False, "tokens": tokens}
    if request.get("passes") or "split" in request or "condition" in request:
        return UNSUPPORTED
    return scan(entries, base64.b64decode(request["body"]), request.get("tenant"))


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            request = json.loads(line)
            reply = handle(request)
        except Exception:  # A reply must never carry what the request held.
            request, reply = {}, {"result": "error", "message": "the request could not be handled"}
        reply = dict(reply, id=request.get("id") if isinstance(request, dict) else None)
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
