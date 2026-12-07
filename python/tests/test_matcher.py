# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""The matcher: its options, each pass, and what a verdict shows."""

import array
import base64
import pickle
import urllib.parse

import pytest

from honeyhook import Matcher, MatcherError, Registry, Verdict

from conftest import OTHER_TOKEN, TOKEN


def json_escaped(text: str) -> bytes:
    return "".join(f"\\u{ord(c):04x}" for c in text).encode()


def percent_encoded(text: str) -> bytes:
    return "".join(f"%{ord(c):02X}" for c in text).encode()


ENCODED = {
    "exact": TOKEN.encode(),
    "json": json_escaped(TOKEN),
    "percent": percent_encoded(TOKEN),
    "base64": base64.b64encode(f"export KEY={TOKEN}\n".encode()),
    "hex": f"export KEY={TOKEN}\n".encode().hex().encode(),
}


def body(encoded: bytes) -> bytes:
    return b'{"messages":[{"role":"user","content":"' + encoded + b'"}]}'


# Options


def test_default_is_the_exact_pass_only(registry: Registry) -> None:
    matcher = Matcher(registry)
    assert matcher.passes == ["exact"]
    assert matcher.token_count == 2
    assert matcher.max_depth == 2
    assert matcher.max_decoded_bytes == 256 * 1024 * 1024
    assert matcher.max_time_ms is None


@pytest.mark.parametrize(
    ("passes", "expected"),
    [
        ("all", ["exact", "json", "percent", "base64", "hex"]),
        (["all"], ["exact", "json", "percent", "base64", "hex"]),
        ("hex", ["exact", "hex"]),
        (["exact"], ["exact"]),
        ([], ["exact"]),
        (("hex", "base64", "hex"), ["exact", "base64", "hex"]),
        ({"json"}, ["exact", "json"]),
        (iter(["percent"]), ["exact", "percent"]),
    ],
)
def test_pass_names(registry: Registry, passes, expected: list[str]) -> None:
    assert Matcher(registry, passes).passes == expected
    assert Matcher(registry, passes=passes if not hasattr(passes, "__next__") else expected).passes == expected


@pytest.mark.parametrize("passes", ["rot13", ["exact", "Base64"], [""], "exact,hex"])
def test_unknown_pass_names_raise_value_error(registry: Registry, passes) -> None:
    with pytest.raises(ValueError, match="unknown pass"):
        Matcher(registry, passes=passes)


@pytest.mark.parametrize("passes", [[1], [b"hex"], 7])
def test_pass_names_must_be_strings(registry: Registry, passes) -> None:
    with pytest.raises(TypeError):
        Matcher(registry, passes=passes)


def test_limits_are_passed_on(registry: Registry) -> None:
    matcher = Matcher(registry, "all", max_depth=1, max_decoded_bytes=4096, max_time_ms=250)
    assert (matcher.max_depth, matcher.max_decoded_bytes, matcher.max_time_ms) == (1, 4096, 250)


@pytest.mark.parametrize("limit", ["max_depth", "max_decoded_bytes", "max_time_ms"])
def test_negative_limits_raise_value_error(registry: Registry, limit: str) -> None:
    with pytest.raises(ValueError, match=limit):
        Matcher(registry, **{limit: -1})


def test_limits_are_keyword_only(registry: Registry) -> None:
    with pytest.raises(TypeError):
        Matcher(registry, "all", "payments")  # type: ignore[misc]


def test_first_argument_must_be_a_registry() -> None:
    with pytest.raises(TypeError):
        Matcher(TOKEN)  # type: ignore[arg-type]


def test_tenant_limits_the_tokens(registry: Registry) -> None:
    payments = Matcher(registry, tenant="payments")
    assert payments.token_count == 1
    assert payments.scan(TOKEN.encode()).denied
    assert payments.scan(OTHER_TOKEN.encode()).allowed


def test_unknown_tenant_is_a_matcher_error(registry: Registry) -> None:
    with pytest.raises(MatcherError, match="no tokens"):
        Matcher(registry, tenant="nobody")


# Passes


@pytest.mark.parametrize("name", ["exact", "json", "percent", "base64", "hex"])
def test_each_pass_finds_its_encoding(registry: Registry, name: str) -> None:
    request = body(ENCODED[name])
    for passes in ([name], "all"):
        verdict = Matcher(registry, passes=passes).scan(request)
        assert verdict.denied
        assert verdict.matched_pass == name
        assert verdict.token_id == "env-prod-01"


@pytest.mark.parametrize("name", ["json", "percent", "base64", "hex"])
def test_an_encoding_is_missed_without_its_pass(registry: Registry, name: str) -> None:
    request = body(ENCODED[name])
    others = [other for other in ("json", "percent", "base64", "hex") if other != name]
    assert Matcher(registry).scan(request).allowed
    assert Matcher(registry, passes=others).scan(request).allowed


def test_nested_encoding_is_bounded_by_max_depth(registry: Registry) -> None:
    twice = base64.b64encode(base64.b64encode(f"export KEY={TOKEN}\n".encode()))
    assert Matcher(registry, "base64").scan(twice).denied
    assert not Matcher(registry, "base64", max_depth=1).scan(twice).denied


# Verdict


def test_allow_verdict(exact: Matcher) -> None:
    verdict = exact.scan(b"nothing planted here")
    assert isinstance(verdict, Verdict)
    assert (verdict.allowed, verdict.denied, verdict.budget_exceeded) == (True, False, False)
    assert verdict.token_id is None
    assert verdict.tenant is None
    assert verdict.matched_pass is None
    assert verdict.offset is None
    assert verdict.reveal_token() is None
    assert repr(verdict) == "Verdict(allowed)"


def test_deny_verdict_from_the_exact_pass(exact: Matcher) -> None:
    verdict = exact.scan(b"export KEY=" + TOKEN.encode())
    assert (verdict.allowed, verdict.denied, verdict.budget_exceeded) == (False, True, False)
    assert verdict.token_id == "env-prod-01"
    assert verdict.tenant == "payments"
    assert verdict.matched_pass == "exact"
    assert verdict.offset == len("export KEY=")


def test_offset_is_none_after_decoding(decoding: Matcher) -> None:
    verdict = decoding.scan(body(ENCODED["base64"]))
    assert verdict.denied
    assert verdict.matched_pass == "base64"
    assert verdict.offset is None


@pytest.mark.parametrize("limit", [{"max_decoded_bytes": 8}, {"max_time_ms": 0}])
def test_budget_exceeded_verdict(registry: Registry, limit: dict[str, int]) -> None:
    matcher = Matcher(registry, "base64", **limit)
    verdict = matcher.scan(base64.b64encode(b"no token in here, only filler " * 200))
    assert (verdict.allowed, verdict.denied, verdict.budget_exceeded) == (False, False, True)
    assert verdict.token_id is None
    assert verdict.matched_pass is None
    assert repr(verdict) == "Verdict(budget_exceeded)"


def test_token_text_is_only_behind_reveal_token(decoding: Matcher) -> None:
    for request in (TOKEN.encode(), body(ENCODED["hex"])):
        verdict = decoding.scan(request)
        assert verdict.reveal_token() == TOKEN
        for text in (repr(verdict), str(verdict), format(verdict), f"{verdict!r:>120}"):
            assert "env-prod-01" in text
            assert TOKEN not in text
        # No attribute holds it, so nothing that walks the object can log it.
        for name in dir(verdict):
            if name != "reveal_token":
                assert TOKEN not in repr(getattr(verdict, name))
        assert not hasattr(verdict, "__dict__")
        with pytest.raises(TypeError):
            pickle.dumps(verdict)


def test_verdict_is_read_only(exact: Matcher) -> None:
    verdict = exact.scan(TOKEN.encode())
    with pytest.raises(AttributeError):
        verdict.denied = False  # type: ignore[misc]
    with pytest.raises(TypeError):
        Verdict()  # type: ignore[call-arg]


def test_matcher_repr_never_shows_token_text(decoding: Matcher) -> None:
    text = repr(decoding)
    assert text.startswith("Matcher(tokens=2")
    assert TOKEN not in text and OTHER_TOKEN not in text


# Inputs


@pytest.mark.parametrize("convert", [bytes, bytearray, memoryview, lambda b: memoryview(bytearray(b))])
def test_scan_takes_bytes_like(decoding: Matcher, convert) -> None:
    assert decoding.scan(convert(b"key: " + TOKEN.encode())).offset == 5
    assert decoding.scan(convert(body(ENCODED["base64"]))).matched_pass == "base64"
    assert decoding.scan(convert(b"nothing here")).allowed
    assert decoding.scan(convert(b"")).allowed


def test_scan_takes_a_slice_of_a_memoryview(exact: Matcher) -> None:
    data = bytearray(b"....." + TOKEN.encode() + b".....")
    view = memoryview(data)
    assert exact.scan(view).offset == 5
    assert exact.scan(view[5:]).offset == 0
    assert exact.scan(view[6:]).allowed
    assert exact.scan(view[::2]).allowed  # not contiguous: copied in order


def test_a_bytearray_can_be_changed_after_the_scan(exact: Matcher) -> None:
    data = bytearray(TOKEN.encode())
    assert exact.scan(data).denied
    data.extend(b"more")  # the scan holds no export of the buffer
    data[0:2] = b"zz"
    assert exact.scan(data).allowed


@pytest.mark.parametrize("wrong", [TOKEN, 7, None, [104, 104], array.array("i", [1, 2, 3])])
def test_scan_rejects_other_types(exact: Matcher, wrong) -> None:
    with pytest.raises(TypeError, match="expected bytes"):
        exact.scan(wrong)
