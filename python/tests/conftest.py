# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Shared test data. The tokens here are made up for the tests."""

import json

import pytest

from honeyhook import Matcher, Registry

TOKEN = "hh9f2c61d07ab34e5c8a1f6b3d"
OTHER_TOKEN = "hh51c0ffee7de4db33f00d42aa"
SHORT_TOKEN = "hhshort9"

MANIFEST = {
    "version": 1,
    "tokens": [
        {"id": "env-prod-01", "tenant": "payments", "token": TOKEN},
        {"id": "env-stage-01", "tenant": "search", "state": "retired", "token": OTHER_TOKEN},
    ],
}


def manifest_bytes(manifest=None) -> bytes:
    return json.dumps(MANIFEST if manifest is None else manifest).encode()


@pytest.fixture
def registry() -> Registry:
    return Registry.from_manifest(manifest_bytes())


@pytest.fixture
def exact(registry: Registry) -> Matcher:
    return Matcher(registry)


@pytest.fixture
def decoding(registry: Registry) -> Matcher:
    return Matcher(registry, passes="all")
