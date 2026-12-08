# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Type stubs for the compiled module. Import these names from `honeyhook`."""

from collections.abc import Iterable, Mapping
from os import PathLike
from typing import Final, Literal, TypeAlias, final

__version__: Final[str]

OCSF_VERSION: Final[str]
"""The OCSF schema version the alerts follow."""

PassName: TypeAlias = Literal["exact", "json", "percent", "base64", "hex", "all"]
MatchedPass: TypeAlias = Literal["exact", "json", "percent", "base64", "hex"]
AlertOutcome: TypeAlias = Literal["denied", "allowed", "dry_run"]
BytesLike: TypeAlias = bytes | bytearray | memoryview

class HoneyhookError(Exception):
    """Base class of every error honeyhook raises itself."""

class ManifestError(HoneyhookError):
    """A manifest or token list did not load. The message never holds token text."""

class MatcherError(HoneyhookError):
    """A matcher could not be compiled, or a finished stream was pushed to."""

@final
class Registry:
    """The tokens an enforcement point checks against, grouped by tenant."""

    @staticmethod
    def load(path: str | PathLike[str], *, public_key: str | None = None) -> Registry:
        """Reads a version 1 JSON manifest from a file.

        With `public_key` (the text of a `hhpk_...` key) the manifest must be
        signed: the signature is read from `<path>.sig` and checked before the
        manifest is parsed.

        Raises OSError if a file cannot be read and ManifestError if the
        manifest is not valid or its signature does not check out.
        """

    @staticmethod
    def from_signed_manifest(data: BytesLike, signature: BytesLike, public_key: str) -> Registry:
        """Builds a registry from a manifest that must carry a good signature.

        `signature` is the contents of the manifest's `.sig` file.
        """

    @staticmethod
    def from_manifest(data: BytesLike) -> Registry:
        """Builds a registry from the bytes of a version 1 JSON manifest."""

    @staticmethod
    def from_token_list(text: str) -> Registry:
        """Builds a registry from a plain token list: one token per line, blank
        lines and lines starting with `#` ignored. Ids are `canary-1`,
        `canary-2` and so on.
        """

    @property
    def tenants(self) -> list[str]:
        """The tenants that have tokens, sorted."""

    @property
    def token_ids(self) -> list[str]:
        """The ids of the tokens, in manifest order."""

    @property
    def warnings(self) -> list[str]:
        """Things worth telling the operator about a registry that still
        loaded. They name tokens by id, never by text.
        """

    def __len__(self) -> int: ...

@final
class Verdict:
    """The result of scanning one body.

    Exactly one of `denied`, `allowed` and `budget_exceeded` is true.

    A verdict remembers the matcher it came from, which `ocsf_alert` screens
    the caller context with, and so keeps that matcher's compiled tokens in
    memory for as long as the verdict lives. No attribute shows the matcher.
    """

    @property
    def denied(self) -> bool:
        """Whether a token was found."""

    @property
    def allowed(self) -> bool:
        """Whether the body was fully screened and no token was found."""

    @property
    def budget_exceeded(self) -> bool:
        """Whether the decoding passes hit a limit before they finished, so
        the body was not fully screened. The host decides whether to fail open
        or closed.
        """

    @property
    def token_id(self) -> str | None:
        """Id of the token found, or None. Safe to log."""

    @property
    def tenant(self) -> str | None:
        """Tenant the token belongs to, or None."""

    @property
    def matched_pass(self) -> MatchedPass | None:
        """Name of the pass that found the token, or None."""

    @property
    def offset(self) -> int | None:
        """Byte offset where the token starts. Known only for the exact pass."""

    def reveal_token(self) -> str | None:
        """The text of the token found, or None.

        For a deny reason that echoes the token, so that a blocked subagent's
        error also blocks its parent. Keep it out of logs and alerts.
        """

@final
class Matcher:
    """A compiled search over a fixed set of tokens.

    It can be shared by any number of threads. A matcher owns a snapshot of
    the registry: to pick up changed tokens, build a new one and swap it in.
    """

    def __new__(
        cls,
        registry: Registry,
        passes: PassName | Iterable[PassName] | None = None,
        *,
        tenant: str | None = None,
        max_depth: int | None = None,
        max_decoded_bytes: int | None = None,
        max_time_ms: int | None = None,
    ) -> Matcher:
        """Compiles a matcher.

        `passes` names the passes to run. `exact` always runs, and is all that
        runs by default. `tenant` limits the matcher to one tenant's tokens.
        The three limits bound the decoding work of one scan; left as None
        they take the core's defaults (2 layers, 256 MiB, no time limit).

        Raises ValueError for an unknown pass name or a negative limit, and
        MatcherError if the tenant has no tokens.
        """

    def scan(self, data: BytesLike) -> Verdict:
        """Scans a body and returns the verdict for the first token found.

        The GIL is released for the scan, so other threads keep running.
        `bytes` is scanned in place; `bytearray` and `memoryview` are copied
        first, because another thread could change them during the scan.
        """

    def stream(self, *, window: int | None = None) -> Stream:
        """Starts a scan of a body that will arrive in pieces.

        `window` is how many bytes are carried over from one chunk to the
        next. The default covers an encoded token of two nested layers that
        straddles a chunk boundary.
        """

    @property
    def passes(self) -> list[MatchedPass]:
        """The passes this matcher runs, by name. `exact` always runs."""

    @property
    def token_count(self) -> int:
        """How many tokens this matcher searches for."""

    @property
    def max_depth(self) -> int:
        """How many layers of base64 or hex are decoded."""

    @property
    def max_decoded_bytes(self) -> int:
        """The most bytes one scan may produce by decoding."""

    @property
    def max_time_ms(self) -> int | None:
        """The most time one scan may spend, in milliseconds, or None."""

@final
class Stream:
    """A scan in progress over a body that arrives in pieces.

    Made by `Matcher.stream()`. Use one per body and push the pieces in order.
    The limits of the matcher apply to each chunk on its own, so the host must
    bound the length of the stream, and must hold the bytes back until the
    verdict: a chunk that has been forwarded cannot be recalled.
    """

    def push(self, chunk: BytesLike) -> Verdict:
        """Scans the next piece and returns the verdict for everything pushed
        so far. Once a token has been found the verdict stays denied.

        The GIL is released for the scan. Raises MatcherError after `finish`.
        """

    def finish(self) -> Verdict:
        """Ends the scan and returns the verdict for the whole body."""

    @property
    def verdict(self) -> Verdict:
        """The verdict for everything pushed so far."""

    @property
    def window(self) -> int:
        """How many bytes are carried over from one chunk to the next."""

    @property
    def bytes_seen(self) -> int:
        """How many bytes have been pushed."""

def ocsf_alert(
    verdict: Verdict,
    *,
    uid: str,
    enforcement_point: str,
    outcome: AlertOutcome,
    request_reference: str | None = None,
    time_ms: int | None = None,
    actor_id: str | None = None,
    source_application: str | None = None,
    session_id: str | None = None,
    model: str | None = None,
    agent_id: str | None = None,
    run_id: str | None = None,
    task_id: str | None = None,
    labels: Mapping[str, str] | None = None,
    screen: bool = True,
) -> str | None:
    """Builds the alert for a verdict: one line of JSON, an OCSF Detection
    Finding, the same event the Rust enforcement points emit.

    Returns None for an allowed verdict, which needs no alert. The event names
    the token by its id. `uid` and `enforcement_point` are the host's own
    values and are written as given. `request_reference` and the caller
    context below come from the request and are screened first, so with the
    default `screen=True` they bring no token the verdict's matcher can find.
    
    `request_reference` is the request's own id, written as
    `metadata.correlation_uid`. With `screen=True` it is scanned with the
    verdict's matcher and left out unless the verdict is an allow, as the
    Rust enforcement points do; with `screen=False` it is written as given.
    Either way it is left out, and nothing is raised, if it is not valid
    UTF-8 (a lone surrogate).

    `outcome` says what the host did with the request: `denied`, `allowed`
    (it went ahead although something was found, because the host fails open)
    or `dry_run`. `uid` must be unique at this enforcement point. `time_ms` is
    milliseconds since the Unix epoch and defaults to now.

    The rest says who and what made the request, and is optional: `actor_id`
    (the account), `source_application` (the product the request came
    through), `session_id`, `model`, `agent_id`, `run_id`, `task_id`, and
    `labels`, a mapping of string keys to string values. Each is written
    under `unmapped`. A value is left out, never cut short and never an
    error, if it is empty, longer than 256 bytes, not valid UTF-8 (a lone
    surrogate), or holds a control character, a line or paragraph separator
    (U+2028, U+2029) or an invisible format character (such as U+200B, U+202E
    or U+FEFF). So is a label with such a value or with a key that is not 1
    to 64 characters of `a-z`, `0-9`, `_`, `.` and `-` starting with a letter
    or a digit. Only the first 64 entries of `labels`, in iteration order,
    are looked at, and of those that are kept the first 16 in order of key
    are written.

    Screening. A verdict remembers the matcher it came from (and so keeps
    that matcher's compiled tokens in memory for as long as it lives). With
    `screen=True`, the default, each value and each label key and value is
    scanned with that matcher and left out unless the verdict is an allow.
    What is left is then scanned once more joined together, and if anything
    is found all of the caller context is left out, so that a token cut in
    two across values is not written either.

    `screen=False` is for values the host configured itself and did not take
    from a request: only the rules of form above apply, nothing is scanned,
    and a value that holds a token is written to the alert with the token in
    it.

    Raises TypeError if a value is not a str, `labels` is not a mapping, or
    a key or value among its first 64 entries is not a str; the message
    names the type and never the value. Raises ValueError, naming only the
    argument, if `uid` or `enforcement_point` is not valid UTF-8. Raises ValueError for an unknown
    `outcome` or a negative `time_ms`.
    """
