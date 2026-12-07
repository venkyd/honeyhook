# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Honeytokens for AI agents.

Decoy secrets are planted where no agent should look. This package checks a
request for them and tells the host to deny it:

    from honeyhook import Matcher, Registry

    matcher = Matcher(Registry.load("tokens.manifest"), passes=["exact", "base64", "hex"])

    verdict = matcher.scan(request_body)
    if verdict.denied:
        raise BlockedRequest(verdict.token_id)

Everything is done by the Rust core, compiled into this package. There is no
matching logic in Python, so the Python and Rust releases give the same
answers.
"""

from ._honeyhook import (
    OCSF_VERSION,
    HoneyhookError,
    ManifestError,
    Matcher,
    MatcherError,
    Registry,
    Stream,
    Verdict,
    __version__,
    ocsf_alert,
)

__all__ = [
    "OCSF_VERSION",
    "HoneyhookError",
    "ManifestError",
    "Matcher",
    "MatcherError",
    "Registry",
    "Stream",
    "Verdict",
    "__version__",
    "ocsf_alert",
]
