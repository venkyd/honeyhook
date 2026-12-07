# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Threads: one matcher shared by many, and the release of the GIL.

How the GIL test works
----------------------
A thread that holds the GIL gives it up in two ways: on its own, when it
blocks or when C code releases it, or because another thread has waited for
longer than the switch interval. The test sets the switch interval to an hour,
which leaves only the first way.

A worker thread is parked on an event. The main thread sets the event and, in
its very next statement, makes the call under test. The worker can now run
only if that call releases the GIL. Right after the call the main thread
looks, without blocking, at whether the worker has finished.

- If the call holds the GIL, the worker cannot have run at all: the answer is
  "no" every time, whatever the machine's load. The control test shows this
  with `bytes.count`, which holds the GIL.
- If the call releases the GIL, the worker takes it and keeps it until it has
  finished (nothing forces it off either), so the answer is "yes". The one way
  to see "no" is for the whole scan to end before the operating system has
  woken the worker, so the body is large and the test allows a few attempts.

No sleeps and no time measurements are involved.
"""

import base64
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import pytest

from honeyhook import Matcher, Registry

from conftest import OTHER_TOKEN, TOKEN

gil_only = pytest.mark.skipif(
    not getattr(sys, "_is_gil_enabled", lambda: True)(),
    reason="this build of Python has no GIL to release",
)

# Text that looks like base64, so the decoding passes have work to do.
LARGE_BODY = base64.b64encode(bytes(range(256)) * 4096) * 24  # 32 MiB
assert len(LARGE_BODY) > 32 * 1024 * 1024


def other_thread_ran_during(call: Callable[[], object]) -> bool:
    """Whether a second thread could run Python code while `call` was running."""
    go = threading.Event()
    done = threading.Event()

    def worker() -> None:
        go.wait()
        total = 0
        for i in range(10_000):
            total += i
        done.set()

    thread = threading.Thread(target=worker)
    thread.start()  # runs the worker up to go.wait()
    interval = sys.getswitchinterval()
    sys.setswitchinterval(3600.0)
    try:
        go.set()
        call()
        return done.is_set()
    finally:
        sys.setswitchinterval(interval)
        go.set()
        thread.join()


def ran_in_any_attempt(call: Callable[[], object], attempts: int = 5) -> bool:
    return any(other_thread_ran_during(call) for _ in range(attempts))


@gil_only
def test_control_a_call_that_holds_the_gil_stops_the_other_thread() -> None:
    # If this fails, the method no longer detects a held GIL, and the tests
    # below would prove nothing.
    for _ in range(5):
        assert not other_thread_ran_during(lambda: LARGE_BODY.count(b"not-in-there"))


@gil_only
@pytest.mark.parametrize("passes", ["exact", "all"])
def test_scan_releases_the_gil(registry: Registry, passes: str) -> None:
    matcher = Matcher(registry, passes=passes)
    verdicts = []
    assert ran_in_any_attempt(lambda: verdicts.append(matcher.scan(LARGE_BODY)))
    assert not verdicts[-1].denied


@gil_only
def test_scan_of_a_bytearray_releases_the_gil(exact: Matcher) -> None:
    body = bytearray(LARGE_BODY)
    assert ran_in_any_attempt(lambda: exact.scan(body))


@gil_only
def test_stream_push_releases_the_gil(exact: Matcher) -> None:
    stream = exact.stream()
    assert ran_in_any_attempt(lambda: stream.push(LARGE_BODY))
    assert stream.finish().allowed


def test_one_matcher_shared_by_many_threads(decoding: Matcher) -> None:
    filler = b"nothing planted in this line of filler\n" * 2000
    cases = [
        (filler + TOKEN.encode() + filler, "env-prod-01", "exact"),
        (filler + base64.b64encode(b"key=" + OTHER_TOKEN.encode()) + b"\n" + filler, "env-stage-01", "base64"),
        (filler + OTHER_TOKEN.encode().hex().encode() + b"\n", "env-stage-01", "hex"),
        (filler, None, None),
    ]
    threads = 8
    start = threading.Barrier(threads)

    def work(index: int) -> int:
        start.wait()
        checked = 0
        for round in range(60):
            body, token_id, matched_pass = cases[(index + round) % len(cases)]
            verdict = decoding.scan(body)
            assert verdict.token_id == token_id
            assert verdict.matched_pass == matched_pass
            assert verdict.denied == (token_id is not None)
            checked += 1
        return checked

    with ThreadPoolExecutor(max_workers=threads) as pool:
        assert list(pool.map(work, range(threads))) == [60] * threads


def test_each_thread_streams_from_a_shared_matcher(exact: Matcher) -> None:
    body = b"line of filler\n" * 500 + TOKEN.encode() + b"\n" + b"line of filler\n" * 500
    expected = body.index(TOKEN.encode())
    threads = 8
    start = threading.Barrier(threads)

    def work(index: int) -> int | None:
        start.wait()
        size = 3 + index * 11
        offset = None
        for _ in range(20):
            stream = exact.stream()
            for i in range(0, len(body), size):
                stream.push(body[i : i + size])
            offset = stream.finish().offset
            assert offset == expected
        return offset

    with ThreadPoolExecutor(max_workers=threads) as pool:
        assert list(pool.map(work, range(threads))) == [expected] * threads


def test_one_stream_pushed_from_many_threads_stays_consistent(exact: Matcher) -> None:
    # Pushing one stream from several threads gives no useful order, but it
    # must neither crash nor lose count.
    stream = exact.stream()
    threads = 8
    start = threading.Barrier(threads)

    def work(_: int) -> None:
        start.wait()
        for _ in range(200):
            assert stream.push(b"0123456789").allowed

    with ThreadPoolExecutor(max_workers=threads) as pool:
        list(pool.map(work, range(threads)))
    assert stream.bytes_seen == threads * 200 * 10
    assert stream.finish().allowed
