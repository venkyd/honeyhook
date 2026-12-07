# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Signed manifests, checked against the open spec's test vectors."""

from pathlib import Path

import pytest

import honeyhook

VECTORS = Path(__file__).resolve().parents[2] / "docs" / "spec" / "vectors"
KEY = (VECTORS / "public-key.txt").read_text()
TOKEN = b"sk_live_spec_vector_token_0002"


@pytest.mark.parametrize("name", ["manifest.json", "hashed-manifest.json"])
def test_a_signed_manifest_loads_and_matches(name: str) -> None:
    registry = honeyhook.Registry.load(VECTORS / name, public_key=KEY)
    assert honeyhook.Matcher(registry).scan(b"KEY=" + TOKEN).token_id == "vector-2"

    data = (VECTORS / name).read_bytes()
    signature = (VECTORS / f"{name}.sig").read_bytes()
    again = honeyhook.Registry.from_signed_manifest(data, signature, KEY)
    assert again.token_ids == registry.token_ids


def test_a_changed_manifest_is_refused() -> None:
    data = (VECTORS / "manifest.json").read_bytes()
    signature = (VECTORS / "manifest.json.sig").read_bytes()
    with pytest.raises(honeyhook.ManifestError) as raised:
        honeyhook.Registry.from_signed_manifest(data + b" ", signature, KEY)
    assert TOKEN.decode() not in str(raised.value)


def test_a_missing_signature_file_is_an_error_not_a_pass(tmp_path: Path) -> None:
    unsigned = tmp_path / "manifest.json"
    unsigned.write_bytes((VECTORS / "manifest.json").read_bytes())
    with pytest.raises(FileNotFoundError):
        honeyhook.Registry.load(unsigned, public_key=KEY)
    # Without a key the same file loads: signing is opt-in.
    assert len(honeyhook.Registry.load(unsigned)) == 2


def test_a_bad_key_is_refused() -> None:
    data = (VECTORS / "manifest.json").read_bytes()
    signature = (VECTORS / "manifest.json.sig").read_bytes()
    with pytest.raises(honeyhook.ManifestError):
        honeyhook.Registry.from_signed_manifest(data, signature, "not-a-key")


def test_the_depth_in_force_is_what_the_matcher_reports() -> None:
    registry = honeyhook.Registry.load(VECTORS / "manifest.json")
    assert honeyhook.Matcher(registry, "all", max_depth=300).max_depth == 8
