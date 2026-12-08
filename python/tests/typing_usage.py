# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""A typed use of the whole public API, checked with `mypy --strict`.

It is not a pytest file (its name does not start with `test_`), but
`test_typing_usage_runs` in test_package.py runs `main` so that the stubs are
also checked against what the compiled module really does.
"""

import pathlib
from collections.abc import Mapping
from typing import assert_type

from honeyhook import (
    OCSF_VERSION,
    HoneyhookError,
    ManifestError,
    Matcher,
    MatcherError,
    Registry,
    Stream,
    Verdict,
    __version__,
    ocsf_alert,
)

TOKEN = "hh9f2c61d07ab34e5c8a1f6b3d"
MANIFEST = b'{"version": 1, "tokens": [{"id": "env-prod-01", "token": "' + TOKEN.encode() + b'"}]}'


def registries(directory: pathlib.Path) -> Registry:
    path = directory / "tokens.manifest"
    path.write_bytes(MANIFEST)
    assert_type(Registry.load(path), Registry)
    assert_type(Registry.load(str(path)), Registry)
    assert_type(Registry.from_manifest(bytearray(MANIFEST)), Registry)
    assert_type(Registry.from_token_list(TOKEN), Registry)
    registry = Registry.from_manifest(MANIFEST)
    assert_type(len(registry), int)
    assert_type(registry.tenants, list[str])
    assert_type(registry.token_ids, list[str])
    assert_type(registry.warnings, list[str])
    return registry


def describe(verdict: Verdict) -> str:
    assert_type(verdict.denied, bool)
    assert_type(verdict.allowed, bool)
    assert_type(verdict.budget_exceeded, bool)
    assert_type(verdict.token_id, str | None)
    assert_type(verdict.tenant, str | None)
    assert_type(verdict.offset, int | None)
    assert_type(verdict.reveal_token(), str | None)
    if verdict.matched_pass == "exact":
        return f"{verdict.token_id} at byte {verdict.offset}"
    return f"{verdict.token_id} by the {verdict.matched_pass} pass"


def matchers(registry: Registry) -> Matcher:
    Matcher(registry)
    Matcher(registry, "all")
    Matcher(registry, ["exact", "base64", "hex"])
    Matcher(registry, passes=("json", "percent"), tenant="default")
    matcher = Matcher(registry, passes="all", max_depth=2, max_decoded_bytes=1 << 20, max_time_ms=50)
    assert_type(matcher.token_count, int)
    assert_type(matcher.max_depth, int)
    assert_type(matcher.max_decoded_bytes, int)
    assert_type(matcher.max_time_ms, int | None)
    names: list[str] = [name for name in matcher.passes]
    assert names[0] == "exact"
    return matcher


def scans(matcher: Matcher) -> list[str]:
    body = b"export KEY=" + TOKEN.encode()
    found = [
        describe(matcher.scan(body)),
        describe(matcher.scan(bytearray(body))),
        describe(matcher.scan(memoryview(body))),
    ]
    stream = matcher.stream()
    assert_type(stream, Stream)
    assert_type(matcher.stream(window=4096).window, int)
    assert_type(stream.push(body[:15]), Verdict)
    assert_type(stream.push(bytearray(body[15:])), Verdict)
    assert_type(stream.bytes_seen, int)
    assert_type(stream.verdict, Verdict)
    found.append(describe(stream.finish()))
    return found


def alerts(verdict: Verdict) -> str | None:
    line = ocsf_alert(verdict, uid="example-1", enforcement_point="example", outcome="denied")
    assert_type(line, str | None)
    ocsf_alert(verdict, uid="example-2", enforcement_point="example", outcome="dry_run",
               request_reference="req_1", time_ms=1_796_000_000_000)
    return line


def alert_context(verdict: Verdict, labels: Mapping[str, str]) -> str | None:
    line = ocsf_alert(verdict, uid="example-3", enforcement_point="example", outcome="denied",
                      actor_id="user_made_up_01", source_application="claude-code",
                      session_id="session-41", model="example-model", agent_id="build-fixer",
                      run_id="run-0007", task_id="nightly-triage", labels=labels)
    assert_type(line, str | None)
    ocsf_alert(verdict, uid="example-4", enforcement_point="example", outcome="denied",
               actor_id=None, labels={"env": "prod"}, screen=True)
    # Values the host configured itself: the opt-out from screening.
    ocsf_alert(verdict, uid="example-5", enforcement_point="example", outcome="denied",
               source_application="example-console", labels={"env": "prod"}, screen=False)
    return line


def errors(registry: Registry) -> list[type[HoneyhookError]]:
    raised: list[type[HoneyhookError]] = []
    try:
        Registry.from_manifest(b"{")
    except ManifestError as error:
        raised.append(type(error))
    try:
        Matcher(registry, tenant="nobody")
    except MatcherError as error:
        raised.append(type(error))
    try:
        Registry.from_token_list("")
    except HoneyhookError as error:
        raised.append(type(error))
    return raised


def main(directory: pathlib.Path) -> None:
    assert_type(__version__, str)
    assert_type(OCSF_VERSION, str)
    registry = registries(directory)
    matcher = matchers(registry)
    assert scans(matcher) == ["env-prod-01 at byte 11"] * 4
    line = alerts(matcher.scan(TOKEN.encode()))
    assert line is not None and TOKEN not in line
    line = alert_context(matcher.scan(TOKEN.encode()), {"env": "prod", "note": TOKEN})
    assert line is not None and TOKEN not in line and '"labels":{"env":"prod"}' in line
    assert errors(registry) == [ManifestError, MatcherError, ManifestError]
