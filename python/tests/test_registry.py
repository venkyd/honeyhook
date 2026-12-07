# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Loading a registry, and the errors when it does not load."""

import pathlib

import pytest

import honeyhook
from honeyhook import HoneyhookError, ManifestError, MatcherError, Registry

from conftest import MANIFEST, OTHER_TOKEN, SHORT_TOKEN, TOKEN, manifest_bytes


def test_load_reads_a_manifest_file(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "tokens.manifest"
    path.write_bytes(manifest_bytes())
    for argument in (path, str(path)):
        registry = Registry.load(argument)
        assert len(registry) == 2
        assert registry.tenants == ["payments", "search"]
        assert registry.token_ids == ["env-prod-01", "env-stage-01"]
        assert registry.warnings == []


def test_load_of_a_missing_file_is_an_os_error(tmp_path: pathlib.Path) -> None:
    missing = tmp_path / "nowhere.manifest"
    with pytest.raises(FileNotFoundError) as raised:
        Registry.load(missing)
    assert raised.value.filename == str(missing)
    assert not isinstance(raised.value, HoneyhookError)


def test_load_of_a_bad_file_is_a_manifest_error(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "tokens.manifest"
    path.write_text(TOKEN + "\n")  # a token list, not a manifest
    with pytest.raises(ManifestError) as raised:
        Registry.load(path)
    assert TOKEN not in str(raised.value)


@pytest.mark.parametrize("convert", [bytes, bytearray, memoryview])
def test_from_manifest_takes_bytes_like(convert) -> None:
    registry = Registry.from_manifest(convert(manifest_bytes()))
    assert len(registry) == 2


def test_from_manifest_rejects_text() -> None:
    with pytest.raises(TypeError):
        Registry.from_manifest(manifest_bytes().decode())  # type: ignore[arg-type]


def test_from_token_list() -> None:
    registry = Registry.from_token_list(f"# planted in .env\n{TOKEN}\n\n  {OTHER_TOKEN}  \n")
    assert len(registry) == 2
    assert registry.tenants == ["default"]
    assert registry.token_ids == ["canary-1", "canary-2"]
    assert registry.warnings == []


def test_warnings_are_text_and_name_ids_only() -> None:
    registry = Registry.from_token_list(f"{TOKEN}\n{SHORT_TOKEN}\n{TOKEN}\n")
    assert len(registry) == 2
    assert len(registry.warnings) == 2
    for warning in registry.warnings:
        assert isinstance(warning, str)
        assert "canary-" in warning
        assert TOKEN not in warning
        assert SHORT_TOKEN not in warning


def test_registry_cannot_be_built_directly() -> None:
    with pytest.raises(TypeError):
        Registry()  # type: ignore[call-arg]


def test_repr_never_shows_token_text(registry: Registry) -> None:
    for text in (repr(registry), str(registry)):
        assert "Registry(tokens=2" in text
        assert TOKEN not in text
        assert OTHER_TOKEN not in text


def test_error_hierarchy() -> None:
    assert issubclass(HoneyhookError, Exception)
    assert issubclass(ManifestError, HoneyhookError)
    assert issubclass(MatcherError, HoneyhookError)
    assert not issubclass(ManifestError, MatcherError)
    assert ManifestError.__module__ == "honeyhook"
    assert honeyhook.Registry.__module__ == "honeyhook"


BAD_TOKEN = 'hh9f2c61d0"7ab34e5c8a1f6b3d'  # holds an excluded character


@pytest.mark.parametrize(
    "manifest",
    [
        b"{",
        b"[]",
        manifest_bytes({"version": 2, "tokens": MANIFEST["tokens"]}),
        manifest_bytes({"version": 1, "tokens": []}),
        manifest_bytes({"version": 1, "tokens": [{"id": "a", "token": "tiny"}]}),
        manifest_bytes({"version": 1, "tokens": [{"id": "a", "token": BAD_TOKEN}]}),
        manifest_bytes({"version": 1, "tokens": [{"id": "a", "token": TOKEN, "tokn": 1}]}),
        manifest_bytes(
            {"version": 1, "tokens": [{"id": "a", "token": TOKEN}, {"id": "b", "token": TOKEN}]}
        ),
        manifest_bytes(
            {"version": 1, "tokens": [{"id": "a", "token": TOKEN}, {"id": "a", "token": OTHER_TOKEN}]}
        ),
    ],
)
def test_manifest_errors_never_hold_token_text(manifest: bytes) -> None:
    with pytest.raises(ManifestError) as raised:
        Registry.from_manifest(manifest)
    message = str(raised.value) + repr(raised.value)
    assert message
    for secret in (TOKEN, OTHER_TOKEN, BAD_TOKEN, "tiny"):
        assert secret not in message


@pytest.mark.parametrize("text", ["", "# only a comment\n", f"{TOKEN}\ntiny\n", f"{BAD_TOKEN}\n"])
def test_token_list_errors_never_hold_token_text(text: str) -> None:
    with pytest.raises(ManifestError) as raised:
        Registry.from_token_list(text)
    message = str(raised.value) + repr(raised.value)
    for secret in (TOKEN, BAD_TOKEN, "tiny"):
        assert secret not in message
