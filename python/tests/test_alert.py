# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""The OCSF alert for a verdict."""

import base64
import itertools
import json
import time
import types
from collections.abc import Mapping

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
    assert plain == ocsf_alert(verdict, **arguments, actor_id=None, labels=None)
    assert plain == ocsf_alert(verdict, **arguments, labels={}, screen=True)
    assert plain == ocsf_alert(verdict, **arguments, labels={}, screen=False)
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


ARGUMENTS = {"uid": "u", "enforcement_point": "p", "outcome": "denied"}

# The token in two halves, neither of which is the token. Each half has the
# form of a label key.
FIRST, SECOND = TOKEN[:13], TOKEN[13:]


def line_of(verdict, **context) -> str:
    """The alert line, with nothing asserted about what it holds."""
    line = ocsf_alert(verdict, **ARGUMENTS, **context)
    assert line is not None and "\n" not in line
    return line


def unmapped_of(verdict, **context):
    """The `unmapped` object of an alert that must not hold the token."""
    line = line_of(verdict, **context)
    assert TOKEN not in line
    return json.loads(line)["unmapped"]


# Where a request can put a token: in a value, in a label value, in a label key.
TOKEN_IN_CONTEXT = [
    ("session_id", {"session_id": "s-" + TOKEN}),
    ("label value", {"labels": {"note": TOKEN}}),
    ("label key", {"labels": {TOKEN: "v"}}),
]


@pytest.mark.parametrize(("where", "context"), TOKEN_IN_CONTEXT, ids=[w for w, _ in TOKEN_IN_CONTEXT])
def test_a_value_that_holds_a_token_is_left_out(exact: Matcher, where: str, context: dict) -> None:
    verdict = exact.scan(b"KEY=" + TOKEN.encode())
    # No argument asks for it: the verdict knows its matcher.
    unmapped = unmapped_of(verdict, model="example-model", **context)
    assert "session_id" not in unmapped and "labels" not in unmapped
    assert unmapped["model"] == "example-model"
    assert unmapped == unmapped_of(verdict, model="example-model", screen=True, **context)


@pytest.mark.parametrize(("where", "context"), TOKEN_IN_CONTEXT, ids=[w for w, _ in TOKEN_IN_CONTEXT])
def test_screen_false_writes_what_it_is_given(exact: Matcher, where: str, context: dict) -> None:
    # The documented opt-out, for values the host configured: nothing is
    # scanned, so a value that holds a token is written.
    verdict = exact.scan(b"KEY=" + TOKEN.encode())
    line = line_of(verdict, screen=False, **context)
    assert TOKEN in line


def test_screening_uses_the_passes_of_the_verdicts_matcher(exact: Matcher, decoding: Matcher) -> None:
    encoded = base64.b64encode(b"x" + TOKEN.encode()).decode()
    context = {
        "session_id": f"session-{TOKEN}", "run_id": encoded, "model": "example-model",
        "labels": {"note": f"see {TOKEN}", TOKEN: "v", "env": "prod", "blob": encoded},
    }
    # The same passes as the request: the exact search does not see base64.
    unmapped = unmapped_of(exact.scan(TOKEN.encode()), **context)
    assert "session_id" not in unmapped
    assert unmapped["model"] == "example-model"
    assert unmapped["run_id"] == encoded
    assert unmapped["labels"] == {"env": "prod", "blob": encoded}
    line = line_of(decoding.scan(TOKEN.encode()), **context)
    assert TOKEN not in line and encoded not in line
    unmapped = json.loads(line)["unmapped"]
    assert "run_id" not in unmapped and "session_id" not in unmapped
    assert unmapped["labels"] == {"env": "prod"}


def test_a_request_reference_that_holds_a_token_is_left_out(exact: Matcher, decoding: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    event = json.loads(line_of(verdict, request_reference="req_123", model="example-model"))
    assert event["metadata"]["correlation_uid"] == "req_123"
    for reference in (TOKEN, "req-" + TOKEN + "-1"):
        line = line_of(verdict, request_reference=reference, model="example-model")
        assert TOKEN not in line
        event = json.loads(line)
        assert "correlation_uid" not in event["metadata"]
        # Nothing else goes with it.
        assert event["unmapped"]["model"] == "example-model"
        assert event["metadata"]["uid"] == "u"
        # The opt-out writes it as given.
        assert TOKEN in line_of(verdict, request_reference=reference, screen=False)
    # The passes of the verdict's matcher, and no rule of form or length.
    encoded = base64.b64encode(b"x" + TOKEN.encode()).decode()
    assert encoded in line_of(verdict, request_reference=encoded)
    assert encoded not in line_of(decoding.scan(TOKEN.encode()), request_reference=encoded)
    odd = "r" * 5000 + " \u2028\n"
    assert json.loads(line_of(verdict, request_reference=odd))["metadata"]["correlation_uid"] == odd
    assert json.loads(line_of(verdict, request_reference=""))["metadata"]["correlation_uid"] == ""
    # A verdict from a stream, and one for a body that was not fully screened.
    stream = exact.stream()
    stream.push(TOKEN.encode())
    assert TOKEN not in line_of(stream.finish(), request_reference=TOKEN)


@pytest.mark.parametrize("screen", [True, False])
@pytest.mark.parametrize("reference", ["req\udc80", "\ud800", "r-" + TOKEN + "\udfff"], ids=["tail", "high", "token"])
def test_a_request_reference_with_a_lone_surrogate_is_left_out(exact: Matcher, reference: str, screen: bool) -> None:
    line = line_of(exact.scan(TOKEN.encode()), request_reference=reference, model="example-model",
                   screen=screen)
    assert TOKEN not in line
    event = json.loads(line)
    assert "correlation_uid" not in event["metadata"]
    assert event["unmapped"]["model"] == "example-model"


def test_a_request_reference_must_be_a_str(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    for bad in (7, TOKEN.encode(), [TOKEN]):
        with pytest.raises(TypeError, match="^'(int|bytes|list)' object is not an instance of 'str'$") as raised:
            ocsf_alert(verdict, **ARGUMENTS, request_reference=bad)  # type: ignore[arg-type]
        assert TOKEN not in str(raised.value) and TOKEN not in repr(raised.value.args)


@pytest.mark.parametrize("name", ["uid", "enforcement_point"])
def test_a_lone_surrogate_in_the_hosts_own_values_is_a_value_error(exact: Matcher, name: str) -> None:
    verdict = exact.scan(TOKEN.encode())
    arguments = {**ARGUMENTS, name: TOKEN + "\udc80"}
    with pytest.raises(ValueError, match=f"^{name} is not valid UTF-8") as raised:
        ocsf_alert(verdict, **arguments)
    # Not the UnicodeEncodeError that would carry the value.
    assert type(raised.value) is ValueError
    assert TOKEN not in str(raised.value) and TOKEN not in repr(raised.value.args)
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    with pytest.raises(TypeError):
        ocsf_alert(verdict, **{**ARGUMENTS, name: 7})  # type: ignore[arg-type]


def test_another_matcher_cannot_be_used_by_mistake(exact: Matcher) -> None:
    # A matcher over other tokens would find nothing in these values. There
    # is no way to hand one in: the verdict's own matcher is used.
    verdict = exact.scan(TOKEN.encode())
    with pytest.raises(TypeError):
        ocsf_alert(verdict, **ARGUMENTS, session_id=TOKEN, matcher=exact)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        ocsf_alert(verdict, **ARGUMENTS, session_id=TOKEN, matcher=None)  # type: ignore[call-arg]


def test_a_verdict_from_a_tenant_matcher_screens_with_it(registry: Registry) -> None:
    matcher = Matcher(registry, tenant="payments")
    verdict = matcher.scan(TOKEN.encode())
    assert verdict.denied
    del matcher  # The verdict keeps what it needs.
    for _, context in TOKEN_IN_CONTEXT:
        unmapped = unmapped_of(verdict, agent_id="build-fixer", **context)
        assert "session_id" not in unmapped and "labels" not in unmapped
        assert unmapped["agent_id"] == "build-fixer"
    unmapped = unmapped_of(verdict, session_id=FIRST, model=SECOND)
    assert "session_id" not in unmapped and "model" not in unmapped


def test_a_verdict_from_a_hashed_registry_screens_with_it() -> None:
    from test_hashed import HASHED, TOKEN as HASHED_TOKEN

    verdict = Matcher(Registry.from_manifest(HASHED)).scan(HASHED_TOKEN.encode())
    assert verdict.denied and verdict.reveal_token() is None
    half = len(HASHED_TOKEN) // 2
    for context in (
        {"session_id": "s-" + HASHED_TOKEN},
        {"labels": {"note": HASHED_TOKEN}},
        {"session_id": HASHED_TOKEN[:half], "model": HASHED_TOKEN[half:]},
    ):
        line = line_of(verdict, agent_id="build-fixer", **context)
        assert HASHED_TOKEN not in line
        assert HASHED_TOKEN[:half] not in line and HASHED_TOKEN[half:] not in line
        unmapped = json.loads(line)["unmapped"]
        assert "session_id" not in unmapped and "model" not in unmapped and "labels" not in unmapped
    # Whether the pieces took the rest of the context with them or not, a
    # clean context is written.
    unmapped = json.loads(line_of(verdict, agent_id="build-fixer"))["unmapped"]
    assert unmapped["agent_id"] == "build-fixer"


def test_verdicts_from_a_stream_screen_too(exact: Matcher, decoding: Matcher) -> None:
    for matcher in (exact, decoding):
        stream = matcher.stream()
        pushed = stream.push(b"KEY=" + TOKEN.encode())
        current = stream.verdict
        finished = stream.finish()
        for verdict in (pushed, current, finished, stream.finish(), stream.verdict):
            assert verdict.denied
            for _, context in TOKEN_IN_CONTEXT:
                unmapped = unmapped_of(verdict, model="example-model", **context)
                assert "session_id" not in unmapped and "labels" not in unmapped
                assert unmapped["model"] == "example-model"


def test_an_unscreened_verdict_screens_its_context(registry: Registry) -> None:
    matcher = Matcher(registry, "base64", max_decoded_bytes=8)
    verdict = matcher.scan(base64.b64encode(b"filler without a token " * 50))
    assert verdict.budget_exceeded
    unmapped = unmapped_of(verdict, session_id="s-" + TOKEN, model="example-model",
                           labels={"note": TOKEN, "env": "prod"})
    assert "session_id" not in unmapped
    assert unmapped["model"] == "example-model"
    assert unmapped["labels"] == {"env": "prod"}


def test_a_token_split_across_two_values_is_left_out(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    assert exact.scan(FIRST.encode()).allowed and exact.scan(SECOND.encode()).allowed
    line = line_of(verdict, session_id=FIRST, model=SECOND)
    assert FIRST not in line and SECOND not in line
    unmapped = json.loads(line)["unmapped"]
    assert "session_id" not in unmapped and "model" not in unmapped
    # The opt-out writes both.
    line = line_of(verdict, session_id=FIRST, model=SECOND, screen=False)
    assert FIRST in line and SECOND in line


def test_a_token_split_across_a_label_key_and_value_is_left_out(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    line = line_of(verdict, labels={FIRST: SECOND})
    assert FIRST not in line and SECOND not in line
    assert "labels" not in json.loads(line)["unmapped"]
    line = line_of(verdict, labels={FIRST: SECOND}, screen=False)
    assert FIRST in line and SECOND in line


LONE_SURROGATES = ["abc\udc80", json.loads('"\\udc80"'), "\ud800", "s-" + TOKEN + "\udfff"]


@pytest.mark.parametrize("screen", [True, False])
@pytest.mark.parametrize("value", LONE_SURROGATES, ids=["tail", "json", "high", "with-token"])
def test_a_lone_surrogate_leaves_the_value_out_and_raises_nothing(
    exact: Matcher, value: str, screen: bool
) -> None:
    verdict = exact.scan(TOKEN.encode())
    unmapped = unmapped_of(verdict, session_id=value, model="example-model", task_id=value,
                           labels={"note": value, "env": "prod"}, screen=screen)
    assert "session_id" not in unmapped and "task_id" not in unmapped
    assert unmapped["model"] == "example-model"
    assert unmapped["labels"] == {"env": "prod"}
    # In a label key, where the form of a key would refuse it anyway.
    unmapped = unmapped_of(verdict, labels={value: "v", "env": "prod"}, screen=screen)
    assert unmapped["labels"] == {"env": "prod"}


@pytest.mark.parametrize(
    "character",
    [" ", " ", "‮", "﻿", "​", "‏", "‪", "⁠", "⁩",
     "؜", "\x7f", "\x85", "\x1b"],
    ids=lambda character: f"U+{ord(character):04X}",
)
@pytest.mark.parametrize("screen", [True, False])
def test_a_character_that_breaks_a_line_or_hides_text_leaves_the_value_out(
    exact: Matcher, character: str, screen: bool
) -> None:
    verdict = exact.scan(TOKEN.encode())
    value = f"before{character}after"
    unmapped = unmapped_of(verdict, session_id=value, model="example-model",
                           labels={"note": value, "env": "prod"}, screen=screen)
    assert "session_id" not in unmapped
    assert unmapped["model"] == "example-model"
    assert unmapped["labels"] == {"env": "prod"}


@pytest.mark.parametrize("value", ["café / team 7", "no-break space", "soft­hyphen", "a‐b"])
def test_other_text_is_written_as_it_is(exact: Matcher, value: str) -> None:
    unmapped = unmapped_of(exact.scan(TOKEN.encode()), session_id=value, labels={"note": value})
    assert unmapped["session_id"] == value
    assert unmapped["labels"] == {"note": value}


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


def test_only_the_first_64_labels_are_looked_at(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    # In iteration order, not in order of key: the keys that sort first come
    # last here and are never seen.
    many = {f"k{n:03}": "v" for n in reversed(range(200))}
    event = alert(verdict, labels=many)
    assert list(event["unmapped"]["labels"]) == [f"k{n:03}" for n in range(136, 152)]
    # 64 that do not fit, then one that does.
    unusable = {f"K{n}": "v" for n in range(64)}
    assert "labels" not in alert(verdict, labels={**unusable, "env": "prod"})["unmapped"]
    del unusable["K0"]
    assert alert(verdict, labels={**unusable, "env": "prod"})["unmapped"]["labels"] == {"env": "prod"}
    # Past the first 64 nothing is read, so nothing there can raise.
    assert "labels" in alert(verdict, labels={**{f"k{n}": "v" for n in range(64)}, "count": 7})["unmapped"]

    class Endless(Mapping):  # type: ignore[type-arg]
        """A mapping that could not be read to its end."""

        def __getitem__(self, key: str) -> str:
            return "v"

        def __len__(self) -> int:
            return 1 << 60

        def __iter__(self):  # type: ignore[no-untyped-def]
            return (f"k{n:04}" for n in itertools.count())

    event = alert(verdict, labels=Endless())
    assert list(event["unmapped"]["labels"]) == [f"k{n:04}" for n in range(16)]


def test_labels_must_map_strings_to_strings(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    arguments = {"uid": "u", "enforcement_point": "p", "outcome": "denied"}
    for bad in [{"count": 7}, {7: "v"}, {"nested": {"a": "b"}}]:
        with pytest.raises(TypeError, match="must be str, not (int|dict)$"):
            ocsf_alert(verdict, **arguments, labels=bad)  # type: ignore[arg-type]
    for bad in (["env=prod"], [("env", "prod")], "env=prod", 7, {"env"}):
        with pytest.raises(TypeError, match="labels must be a mapping of str to str, not (list|str|int|set)$"):
            ocsf_alert(verdict, **arguments, labels=bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="^session_id must be str, not int$"):
        ocsf_alert(verdict, **arguments, session_id=41)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="^model must be str, not bytes$"):
        ocsf_alert(verdict, **arguments, model=TOKEN.encode())  # type: ignore[arg-type]
    # The message names the type and never what was given.
    for bad in ({"labels": {"note": TOKEN.encode()}}, {"labels": {TOKEN.encode(): "v"}},
                {"labels": [TOKEN]}, {"task_id": [TOKEN]}, {"actor_id": TOKEN.encode()}):
        with pytest.raises(TypeError) as raised:
            ocsf_alert(verdict, **arguments, **bad)  # type: ignore[arg-type]
        assert TOKEN not in str(raised.value) and TOKEN not in repr(raised.value.args)
    # Any mapping will do, not only a dict.
    event = alert(verdict, labels=types.MappingProxyType({"env": "prod"}))
    assert event["unmapped"]["labels"] == {"env": "prod"}


def test_a_verdict_is_what_it_was_but_for_the_matcher_it_keeps(exact: Matcher) -> None:
    first, second = exact.scan(TOKEN.encode()), exact.scan(TOKEN.encode())
    # Identity, as before: two verdicts for the same body are not equal.
    assert first == first and first != second
    assert hash(first) != hash(second) or first is second
    assert repr(first) == repr(second)
    assert repr(first) == (
        'Verdict(denied, token_id="env-prod-01", tenant="payments", matched_pass="exact", offset=0)'
    )
    assert repr(exact.scan(b"clean")) == "Verdict(allowed)"
    # Nothing new can be reached from Python.
    assert not any("matcher" in name for name in dir(first))
    with pytest.raises(TypeError):
        type(first)()
