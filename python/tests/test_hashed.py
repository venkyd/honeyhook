# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""A hashed manifest: the same verdicts, and no token text to reveal."""

import base64

import honeyhook

# Made with `honeyhook hash` from a manifest holding the made-up token below.
TOKEN = "hk_test_made_up_token_for_hashed_fixture_0001"
HASHED = b'''{"hashed":{"algorithm":"hmac-sha256","salt":"m3AEAjprKbTC870nF641xQ69S8u4SS4iGQzn5xqi568=","tag_bits":20},"tokens":[{"hash":"fdc3c31320d3c2564fdb7c4c6390f3a90d5bd5214e18d4704ad5d5db4f5cbc20","id":"hashed-1","length":45,"state":"active","tag":260969,"tenant":"payments"}],"version":1}'''


def test_a_hashed_manifest_holds_no_token_text() -> None:
    assert TOKEN.encode() not in HASHED


def test_a_hashed_registry_denies_and_reveals_nothing() -> None:
    registry = honeyhook.Registry.from_manifest(HASHED)
    matcher = honeyhook.Matcher(registry, "all")
    for body in (
        f"KEY={TOKEN}".encode(),
        base64.b64encode(f"KEY={TOKEN}".encode()),
    ):
        verdict = matcher.scan(body)
        assert verdict.denied
        assert verdict.token_id == "hashed-1"
        assert verdict.tenant == "payments"
        assert verdict.reveal_token() is None
        assert TOKEN not in repr(verdict)
    assert matcher.scan(TOKEN[1:].encode()).allowed


def test_a_hashed_registry_streams() -> None:
    matcher = honeyhook.Matcher(honeyhook.Registry.from_manifest(HASHED))
    stream = matcher.stream()
    assert stream.push(TOKEN[:10].encode()).allowed
    assert stream.push(TOKEN[10:].encode()).denied
