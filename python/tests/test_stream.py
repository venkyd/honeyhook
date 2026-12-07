# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Scanning a body that arrives in pieces."""

import base64

import pytest

from honeyhook import Matcher, MatcherError, Registry, Stream

from conftest import OTHER_TOKEN, TOKEN

BODY = b"export FIRST=1\nexport KEY=" + TOKEN.encode() + b"\nexport LAST=1\n"


def test_exact_token_split_at_every_position(exact: Matcher) -> None:
    whole = exact.scan(BODY)
    assert whole.denied
    for cut in range(len(BODY) + 1):
        stream = exact.stream()
        stream.push(BODY[:cut])
        stream.push(BODY[cut:])
        verdict = stream.finish()
        assert verdict.denied, cut
        assert verdict.token_id == whole.token_id
        assert verdict.matched_pass == "exact"
        assert verdict.offset == whole.offset


@pytest.mark.parametrize("size", [1, 2, 7, 16])
def test_exact_token_in_small_chunks(exact: Matcher, size: int) -> None:
    stream = exact.stream()
    verdicts = [stream.push(BODY[i : i + size]) for i in range(0, len(BODY), size)]
    assert not verdicts[0].denied
    assert verdicts[-1].denied
    assert stream.finish().offset == BODY.index(TOKEN.encode())
    assert stream.bytes_seen <= len(BODY)  # later pieces are not scanned after a hit


@pytest.mark.parametrize("encode", [base64.b64encode, lambda b: b.hex().encode()])
def test_encoded_token_split_across_chunks(decoding: Matcher, encode) -> None:
    encoded = b'{"content":"' + encode(BODY) + b'"}'
    assert decoding.scan(encoded).denied
    for cut in range(1, len(encoded), 5):
        stream = decoding.stream()
        assert not stream.push(encoded[:cut]).denied or cut > len(encoded) // 2
        stream.push(encoded[cut:])
        assert stream.finish().denied, cut


def test_a_clean_stream_is_allowed(decoding: Matcher) -> None:
    stream = decoding.stream()
    for _ in range(50):
        assert stream.push(b"nothing planted in this piece\n").allowed
    assert stream.verdict.allowed
    assert stream.bytes_seen == 50 * 30
    assert stream.finish().allowed


def test_a_deny_stays(exact: Matcher) -> None:
    stream = exact.stream()
    assert stream.push(TOKEN.encode()).denied
    later = stream.push(b"clean " + OTHER_TOKEN.encode())
    assert later.denied
    assert later.token_id == "env-prod-01"
    assert stream.verdict.token_id == "env-prod-01"


def test_budget_exceeded_stays_until_a_token(registry: Registry) -> None:
    matcher = Matcher(registry, "base64", max_decoded_bytes=8)
    stream = matcher.stream()
    assert stream.push(base64.b64encode(b"filler without a token " * 50)).budget_exceeded
    assert stream.push(b" clean ").budget_exceeded
    assert stream.push(TOKEN.encode()).denied
    assert stream.finish().denied


def test_window(exact: Matcher, decoding: Matcher) -> None:
    assert exact.stream().window == len(TOKEN) - 1
    assert decoding.stream().window > 6 * len(TOKEN)
    assert decoding.stream(window=10_000).window == 10_000
    # Never below what the exact pass needs.
    assert decoding.stream(window=0).window == len(TOKEN) - 1
    with pytest.raises(ValueError, match="window"):
        exact.stream(window=-1)
    with pytest.raises(TypeError):
        exact.stream(64)  # type: ignore[misc]


def test_finish_ends_the_stream(exact: Matcher) -> None:
    stream = exact.stream()
    stream.push(b"abc")
    assert stream.finish().allowed
    assert stream.finish().allowed
    assert stream.verdict.allowed
    assert stream.bytes_seen == 3
    with pytest.raises(MatcherError, match="finished"):
        stream.push(b"def")


@pytest.mark.parametrize("convert", [bytes, bytearray, memoryview])
def test_push_takes_bytes_like(exact: Matcher, convert) -> None:
    stream = exact.stream()
    half = len(TOKEN) // 2
    assert stream.push(convert(TOKEN[:half].encode())).allowed
    assert stream.push(convert(TOKEN[half:].encode())).denied


def test_push_rejects_text(exact: Matcher) -> None:
    with pytest.raises(TypeError):
        exact.stream().push(TOKEN)  # type: ignore[arg-type]


def test_stream_outlives_its_matcher(registry: Registry) -> None:
    stream = Matcher(registry).stream()  # the matcher object is dropped here
    assert stream.push(TOKEN.encode()).denied


def test_repr_never_shows_what_was_pushed(exact: Matcher) -> None:
    stream = exact.stream()
    assert isinstance(stream, Stream)
    stream.push(TOKEN[:20].encode())
    assert repr(stream) == f"Stream(window={len(TOKEN) - 1}, bytes_seen=20)"
    with pytest.raises(TypeError):
        Stream()  # type: ignore[call-arg]
