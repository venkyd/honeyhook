# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""The OCSF alert for a verdict."""

import base64
import json
import time

import pytest

import honeyhook
from honeyhook import Matcher, Registry, ocsf_alert

from conftest import TOKEN


def alert(verdict, **overrides):
    arguments = {"uid": "test-1", "enforcement_point": "python-test", "outcome": "denied"}
    arguments.update(overrides)
    line = ocsf_alert(verdict, **arguments)
    assert line is not None
    assert "\n" not in line
    assert TOKEN not in line
    return json.loads(line)


def test_alert_for_a_deny(decoding: Matcher) -> None:
    verdict = decoding.scan(base64.b64encode(b"key=" + TOKEN.encode()))
    event = alert(verdict, request_reference="req_123", time_ms=1_796_000_000_000)
    assert event["class_uid"] == 2004
    assert event["class_name"] == "Detection Finding"
    assert event["time"] == 1_796_000_000_000
    assert event["severity"] == "High"
    assert event["action"] == "Denied"
    assert event["disposition"] == "Blocked"
    assert event["metadata"]["uid"] == "test-1"
    assert event["metadata"]["correlation_uid"] == "req_123"
    assert event["metadata"]["version"] == honeyhook.OCSF_VERSION
    assert event["metadata"]["product"]["name"] == "honeyhook"
    assert event["finding_info"]["analytic"]["uid"] == "base64"
    assert event["unmapped"] == {
        "enforcement_point": "python-test",
        "dry_run": False,
        "token_id": "env-prod-01",
        "tenant": "payments",
        "pass": "base64",
    }


def test_alert_for_an_exceeded_budget(registry: Registry) -> None:
    matcher = Matcher(registry, "base64", max_decoded_bytes=8)
    verdict = matcher.scan(base64.b64encode(b"filler without a token " * 50))
    assert verdict.budget_exceeded
    event = alert(verdict, outcome="allowed")
    assert event["severity"] == "Medium"
    assert event["action"] == "Allowed"
    assert event["finding_info"]["analytic"]["uid"] == "decode-budget"
    assert "token_id" not in event["unmapped"]
    assert "correlation_uid" not in event["metadata"]


def test_no_alert_for_an_allow(exact: Matcher) -> None:
    verdict = exact.scan(b"nothing planted here")
    assert ocsf_alert(verdict, uid="u", enforcement_point="p", outcome="allowed") is None


@pytest.mark.parametrize(
    ("outcome", "action", "disposition", "dry_run"),
    [
        ("denied", "Denied", "Blocked", False),
        ("allowed", "Allowed", "Allowed", False),
        ("dry_run", "Allowed", "Logged", True),
    ],
)
def test_outcomes(exact: Matcher, outcome: str, action: str, disposition: str, dry_run: bool) -> None:
    event = alert(exact.scan(TOKEN.encode()), outcome=outcome)
    assert (event["action"], event["disposition"]) == (action, disposition)
    assert event["unmapped"]["dry_run"] is dry_run


def test_time_defaults_to_now(exact: Matcher) -> None:
    before = int(time.time() * 1000)
    event = alert(exact.scan(TOKEN.encode()))
    assert before - 1000 <= event["time"] <= int(time.time() * 1000) + 1000
    assert event["finding_info"]["created_time"] == event["time"]


def test_bad_arguments(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    with pytest.raises(ValueError, match="unknown outcome"):
        ocsf_alert(verdict, uid="u", enforcement_point="p", outcome="blocked")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="time_ms"):
        ocsf_alert(verdict, uid="u", enforcement_point="p", outcome="denied", time_ms=-1)
    with pytest.raises(TypeError):
        ocsf_alert(verdict, "u", "p", "denied")  # type: ignore[misc]
    with pytest.raises(TypeError):
        ocsf_alert(verdict, uid="u", enforcement_point="p")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        ocsf_alert("denied", uid="u", enforcement_point="p", outcome="denied")  # type: ignore[arg-type]


def test_text_is_escaped_not_trusted(exact: Matcher) -> None:
    event = alert(exact.scan(TOKEN.encode()), uid='a"b\nc', request_reference=" x")
    assert event["metadata"]["uid"] == 'a"b\nc'
    assert event["metadata"]["correlation_uid"] == " x"
