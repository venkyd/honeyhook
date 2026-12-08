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


CONTEXT = {
    "actor_id": "user_made_up_01",
    "source_application": "claude-code",
    "session_id": "session-41",
    "model": "example-model",
    "agent_id": "build-fixer",
    "run_id": "run-0007",
    "task_id": "nightly-triage",
}


def test_caller_context_goes_under_unmapped(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    event = alert(verdict, labels={"team": "payments", "env": "prod"}, **CONTEXT)
    assert event["unmapped"] == {
        "enforcement_point": "python-test",
        "dry_run": False,
        "token_id": "env-prod-01",
        "tenant": "payments",
        "pass": "exact",
        "labels": {"env": "prod", "team": "payments"},
        **CONTEXT,
    }
    # Labels are written in order of key.
    line = ocsf_alert(verdict, uid="u", enforcement_point="p", outcome="denied",
                      labels={"team": "payments", "env": "prod"})
    assert line is not None
    assert '"labels":{"env":"prod","team":"payments"}' in line


def test_without_context_the_alert_is_what_it_was(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    arguments = {"uid": "u", "enforcement_point": "p", "outcome": "denied", "time_ms": 1}
    plain = ocsf_alert(verdict, **arguments)
    assert plain == ocsf_alert(verdict, **arguments, actor_id=None, labels=None, matcher=None)
    assert plain == ocsf_alert(verdict, **arguments, labels={}, matcher=exact)
    assert plain is not None
    assert set(json.loads(plain)["unmapped"]) == {
        "enforcement_point", "dry_run", "token_id", "tenant", "pass"
    }


@pytest.mark.parametrize("value", ["", "s" * 257, "\u20ac" * 86, "two\nlines", "tab\there", "nul\0"])
def test_a_context_value_that_does_not_fit_is_left_out_not_cut(exact: Matcher, value: str) -> None:
    event = alert(exact.scan(TOKEN.encode()), session_id=value, model="m" * 256,
                  labels={"note": value, "env": "prod"})
    assert "session_id" not in event["unmapped"]
    assert event["unmapped"]["model"] == "m" * 256
    assert event["unmapped"]["labels"] == {"env": "prod"}


def test_with_the_matcher_a_value_that_holds_a_token_is_left_out(
    exact: Matcher, decoding: Matcher
) -> None:
    verdict = exact.scan(TOKEN.encode())
    encoded = base64.b64encode(b"x" + TOKEN.encode()).decode()
    arguments = {
        "uid": "u", "enforcement_point": "p", "outcome": "denied",
        "session_id": f"session-{TOKEN}", "run_id": encoded, "model": "example-model",
        "labels": {"note": f"see {TOKEN}", TOKEN: "v", "env": "prod"},
    }
    line = ocsf_alert(verdict, **arguments, matcher=exact)
    assert line is not None and TOKEN not in line
    unmapped = json.loads(line)["unmapped"]
    assert "session_id" not in unmapped
    assert unmapped["model"] == "example-model"
    assert unmapped["labels"] == {"env": "prod"}
    # The same passes as the request: the exact search does not see base64.
    assert unmapped["run_id"] == encoded
    line = ocsf_alert(verdict, **arguments, matcher=decoding)
    assert line is not None and TOKEN not in line and encoded not in line
    assert "run_id" not in json.loads(line)["unmapped"]


def test_labels_are_bounded(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    many = {f"k{n:02}": "v" for n in reversed(range(20))}
    event = alert(verdict, labels=many)
    assert list(event["unmapped"]["labels"]) == [f"k{n:02}" for n in range(16)]
    bad_keys = {"Env": "v", "-a": "v", "a b": "v", "": "v", "k" * 65: "v", "ok.key_1-x": "v"}
    event = alert(verdict, labels=bad_keys)
    assert event["unmapped"]["labels"] == {"ok.key_1-x": "v"}
    event = alert(verdict, labels={"Env": "v"})
    assert "labels" not in event["unmapped"]


def test_labels_must_map_strings_to_strings(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    arguments = {"uid": "u", "enforcement_point": "p", "outcome": "denied"}
    for bad in [{"count": 7}, {7: "v"}, {"nested": {"a": "b"}}]:
        with pytest.raises(TypeError):
            ocsf_alert(verdict, **arguments, labels=bad)  # type: ignore[arg-type]
    with pytest.raises((TypeError, AttributeError)):
        ocsf_alert(verdict, **arguments, labels=["env=prod"])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ocsf_alert(verdict, **arguments, session_id=41)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ocsf_alert(verdict, **arguments, matcher="exact")  # type: ignore[arg-type]
