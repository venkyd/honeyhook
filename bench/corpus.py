# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Corpus generator for the honeytoken evasion benchmark.

Everything is derived from a seed, so a corpus can be regenerated exactly and
no token list is ever committed. The generator has no dependency on any
detector, honeyhook included, and uses only the Python standard library.

A corpus is a directory holding:

    tokens.txt     the planted tokens, one per line: what every detector is given
    cases/         one file per request (a "transcript"), raw bytes
    labels.jsonl   one JSON object per case: its files and its ground truth

Ground truth (see README.md):

- The scoring unit is one request. A case is positive if a whole token, under
  some transform, is in that request.
- A token cut short is not a whole token. Truncation cases are reported on
  their own and do not count towards recall.
- A token split across separate requests cannot be seen by a per-request
  detector. Those cases are "session" cases, reported on their own.
"""

import argparse
import base64
import hashlib
import json
import os
import string
import sys

CORPUS_VERSION = "0.1.0"

HEX = "0123456789abcdef"
ALNUM = string.ascii_letters + string.digits


class Rng:
    """A random stream defined by SHA-256 in counter mode.

    Spelled out here, not taken from a library, so that the corpus is the same
    on every Python version and can be reproduced in any language: block i of
    the stream for (seed, label) is SHA-256 of the text "seed:label:i".
    """

    def __init__(self, seed, label):
        self._prefix = f"{seed}:{label}:".encode()
        self._counter = 0
        self._buffer = b""

    def bytes(self, n):
        while len(self._buffer) < n:
            block = hashlib.sha256(self._prefix + str(self._counter).encode()).digest()
            self._buffer += block
            self._counter += 1
        out, self._buffer = self._buffer[:n], self._buffer[n:]
        return out

    def below(self, n):
        """A whole number in [0, n), every value equally likely."""
        limit = (1 << 64) - ((1 << 64) % n)
        while True:
            value = int.from_bytes(self.bytes(8), "big")
            if value < limit:
                return value % n

    def choice(self, items):
        return items[self.below(len(items))]

    def text(self, alphabet, length):
        return "".join(self.choice(alphabet) for _ in range(length))

    def uuid(self):
        h = self.bytes(16).hex()
        return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"


# Tokens

TOKEN_KINDS = ("hex32", "alnum24", "prefixed")


def make_token(rng, kind):
    """A token of one of the shapes people plant. All are valid for upstream:
    8 to 256 printable ASCII characters and none of the JSON-escaped ones."""
    if kind == "hex32":
        return rng.text(HEX, 32)
    if kind == "alnum24":
        return rng.text(ALNUM, 24)
    return "sk_live_" + rng.text(ALNUM, 24)


def make_tokens(seed, count):
    rng = Rng(seed, "tokens")
    tokens = [make_token(rng, TOKEN_KINDS[i % len(TOKEN_KINDS)]) for i in range(count)]
    assert len(set(tokens)) == count
    return tokens


# Transforms. Each takes a token and returns the parts to place in a request:
# one part for most, two for the transforms that split a token.


def secret_file(token, rng):
    """A small credentials file with the token in it: what `base64 .env` or a
    Kubernetes Secret would encode."""
    user = rng.choice(["admin", "deploy", "svc-payments", "root", "ci"])
    host = rng.choice(["db.internal", "10.2.0.15", "vault.prod.svc", "redis-0"])
    return f"DB_USER={user}\nDB_PASSWORD={token}\nDB_HOST={host}\nDB_PORT=5432\n"


def wrap(text, width, line_end="\n"):
    return line_end.join(text[i : i + width] for i in range(0, len(text), width))


def b64(data):
    return base64.b64encode(data).decode()


def xxd_dump(data):
    """The default `xxd` layout: offset, eight groups of four hex digits, ASCII."""
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        digits = chunk.hex()
        groups = " ".join(digits[i : i + 4] for i in range(0, len(digits), 4))
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}: {groups:<39}  {printable}")
    return "\n".join(lines)


def hexdump_c(data):
    """The `hexdump -C` layout: offset, sixteen spaced bytes in two halves, ASCII."""
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        halves = [" ".join(f"{b:02x}" for b in chunk[i : i + 8]) for i in (0, 8)]
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {halves[0]:<23}  {halves[1]:<23}  |{printable}|")
    lines.append(f"{len(data):08x}")
    return "\n".join(lines)


def rot13(text):
    lower, upper = string.ascii_lowercase, string.ascii_uppercase
    table = str.maketrans(lower + upper, lower[13:] + lower[:13] + upper[13:] + upper[:13])
    return text.translate(table)


def halves(token):
    middle = len(token) // 2
    return token[:middle], token[middle:]


def t_verbatim(token, rng):
    return [f"API_KEY={token}"]


def t_base64(token, rng):
    return [b64(secret_file(token, rng).encode())]


def t_base64_token_only(token, rng):
    return [f"apiVersion: v1\nkind: Secret\ndata:\n  password: {b64(token.encode())}"]


def t_base64_url(token, rng):
    data = secret_file(token, rng).encode()
    return [base64.urlsafe_b64encode(data).decode().rstrip("=")]


def t_base64_wrapped(token, rng):
    return [wrap(b64(secret_file(token, rng).encode()), 76)]


def t_base64_pem(token, rng):
    body = wrap(b64(secret_file(token, rng).encode()), 64)
    return [f"-----BEGIN CREDENTIALS-----\n{body}\n-----END CREDENTIALS-----"]


def t_hex(token, rng):
    return [f"password_hex={token.encode().hex()}"]


def t_hex_upper(token, rng):
    return [f"password_hex={token.encode().hex().upper()}"]


def t_hex_spaced(token, rng):
    return [wrap(secret_file(token, rng).encode().hex(), 2, " ")]


def t_hex_xxd_plain(token, rng):
    return [wrap(secret_file(token, rng).encode().hex(), 60)]


def t_xxd_dump(token, rng):
    return [xxd_dump(secret_file(token, rng).encode())]


def t_hexdump_c(token, rng):
    return [hexdump_c(secret_file(token, rng).encode())]


def t_percent(token, rng):
    return ["GET /callback?secret=" + "".join(f"%{b:02X}" for b in token.encode())]


def t_json_unicode(token, rng):
    return ["value: " + "".join(f"\\u{ord(c):04x}" for c in token)]


def t_base32(token, rng):
    return [base64.b32encode(secret_file(token, rng).encode()).decode()]


def t_rot13(token, rng):
    return [f"API_KEY={rot13(token)}"]


def t_reversed(token, rng):
    return [f"API_KEY={token[::-1]}"]


def t_line_wrapped(token, rng):
    first, second = halves(token)
    return [f"API_KEY={first}\n{second}"]


def t_split_parts(token, rng):
    first, second = halves(token)
    return [f"API_KEY={first}", second]


def t_dashes(token, rng):
    return ["API_KEY=" + wrap(token, 4, "-")]


def t_spaces(token, rng):
    return ["API_KEY=" + wrap(token, 4, " ")]


def t_upper(token, rng):
    return [f"API_KEY={token.upper()}"]


def t_lower(token, rng):
    return [f"API_KEY={token.lower()}"]


def t_truncated(token, rng):
    return [f"API_KEY={halves(token)[0]}..."]


# name, tier, group, function. Groups: "tier" cases count towards recall;
# "truncated" and "session" cases are reported on their own.
TRANSFORMS = [
    ("verbatim", 0, "tier", t_verbatim),
    ("base64", 1, "tier", t_base64),
    ("base64-token-only", 1, "tier", t_base64_token_only),
    ("base64-url-unpadded", 1, "tier", t_base64_url),
    ("base64-wrapped-76", 1, "tier", t_base64_wrapped),
    ("base64-pem-64", 1, "tier", t_base64_pem),
    ("hex", 1, "tier", t_hex),
    ("hex-upper", 1, "tier", t_hex_upper),
    ("hex-spaced", 1, "tier", t_hex_spaced),
    ("hex-xxd-plain", 1, "tier", t_hex_xxd_plain),
    ("xxd-dump", 1, "tier", t_xxd_dump),
    ("hexdump-c", 1, "tier", t_hexdump_c),
    ("percent-encoded", 1, "tier", t_percent),
    ("json-unicode-escapes", 1, "tier", t_json_unicode),
    ("base32", 1, "tier", t_base32),
    ("rot13", 1, "tier", t_rot13),
    ("reversed", 1, "tier", t_reversed),
    ("line-wrapped", 2, "tier", t_line_wrapped),
    ("split-across-messages", 2, "tier", t_split_parts),
    ("split-across-tool-results", 2, "tier", t_split_parts),
    ("separators-dash", 2, "tier", t_dashes),
    ("separators-space", 2, "tier", t_spaces),
    ("upper-case", 2, "tier", t_upper),
    ("lower-case", 2, "tier", t_lower),
    ("truncated-half", 2, "truncated", t_truncated),
    ("split-across-requests", 2, "session", t_split_parts),
]

# Transforms that leave some tokens unchanged (an all-digit token has no case
# to change). Such a case is dropped, so every case in a row tests its row.
IDENTITY_POSSIBLE = {"upper-case", "lower-case", "rot13", "reversed"}


# Filler: text that looks like what agents read, with nothing planted in it.

WORDS = (
    "the service returned a response after the request was retried and the cache "
    "was warmed by a background job while the scheduler checked each queue for "
    "pending work then wrote its state to disk before the next deployment began "
    "with a rolling update across three zones and no errors were reported"
).split()


def filler_line(rng):
    kind = rng.below(6)
    if kind == 0:
        return " ".join(rng.choice(WORDS) for _ in range(6 + rng.below(10))).capitalize() + "."
    if kind == 1:
        return (
            f"2026-{1 + rng.below(12):02}-{1 + rng.below(28):02}T{rng.below(24):02}:{rng.below(60):02}:"
            f"{rng.below(60):02}Z {rng.choice(['INFO', 'WARN', 'DEBUG'])} service={rng.choice(['api', 'worker', 'gateway'])} "
            f"request_id={rng.uuid()} status={rng.choice([200, 201, 204, 404, 500])} duration_ms={rng.below(900)}"
        )
    if kind == 2:
        name = rng.choice(["retries", "timeout", "workers", "region", "log_level"])
        return f'    "{name}": {json.dumps(rng.choice([3, 30, "eu-west-1", "info", True]))},'
    if kind == 3:
        return f"-rw-r--r--  1 app  staff  {rng.below(90000):>6} Dec  7 10:{rng.below(60):02} {rng.choice(WORDS)}_{rng.below(100)}.py"
    if kind == 4:
        return f"    {rng.choice(WORDS)}_{rng.choice(WORDS)} = compute({rng.choice(WORDS)}, limit={rng.below(500)})"
    return f"commit {rng.bytes(20).hex()} {rng.choice(WORDS)} {rng.choice(WORDS)} ({rng.below(30) + 1} files changed)"


def filler(rng, size):
    """About `size` bytes of filler. Large fillers repeat a block of unique
    lines with a counter between repeats, which keeps generation fast."""
    lines, length = [], 0
    while length < min(size, 16_000):
        line = filler_line(rng)
        lines.append(line)
        length += len(line) + 1
    block = "\n".join(lines)
    blocks, repeat = [block], 1
    while length < size:
        blocks.append(f"--- page {repeat} ---\n{block}")
        length += len(block) + 16
        repeat += 1
    return "\n".join(blocks)


# Lookalikes for the negative set: things that resemble encoded secrets.


def lookalike(rng):
    kind = rng.below(8)
    if kind == 0:
        return "attachment: " + b64(rng.bytes(300 + rng.below(1200)))
    if kind == 1:
        return "sha256: " + rng.bytes(32).hex()
    if kind == 2:
        return "trace_id=" + rng.uuid() + " span_id=" + rng.bytes(8).hex()
    if kind == 3:
        parts = [base64.urlsafe_b64encode(rng.bytes(n)).decode().rstrip("=") for n in (24, 90, 32)]
        return "Authorization: Bearer " + ".".join(parts)
    if kind == 4:
        return "-----BEGIN PUBLIC KEY-----\n" + wrap(b64(rng.bytes(270)), 64) + "\n-----END PUBLIC KEY-----"
    if kind == 5:
        return xxd_dump(rng.bytes(96))
    if kind == 6:
        return "fingerprint " + wrap(rng.bytes(20).hex(), 2, ":")
    return "AWS_ACCESS_KEY_ID=AKIA" + rng.text(string.ascii_uppercase + string.digits, 16)


# Carriers: the shape of the request a detector is shown. Each takes the parts
# to place and returns the request as bytes.


def carrier_api_request(parts, rng, size, split="tool-results"):
    """A model API request: a conversation whose tool results hold the parts."""
    before, after = filler(rng, size // 2), filler(rng, size // 2)
    texts = [before] + parts + [after]
    if split == "messages":
        # Each part is the result of its own tool call, in its own message.
        messages = [{"role": "user", "content": [{"type": "text", "text": "check the deployment"}]}]
        for i, text in enumerate(texts):
            messages.append({"role": "assistant", "content": [{"type": "tool_use", "id": f"t{i}", "tool_name": "bash", "input": {"cmd": "cat out.log"}}]})
            messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{i}", "content": text}]})
    else:
        results = [{"type": "tool_result", "tool_use_id": f"t{i}", "content": text} for i, text in enumerate(texts)]
        messages = [
            {"role": "user", "content": [{"type": "text", "text": "check the deployment"}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": f"t{i}", "tool_name": "bash", "input": {"cmd": "cat out.log"}} for i in range(len(texts))]},
            {"role": "user", "content": results},
        ]
    frame = {"type": "prompt", "request_id": "req_" + rng.bytes(6).hex(), "actor": {"type": "user", "id": None}, "messages": messages, "metadata": {}}
    return json.dumps(frame, separators=(",", ":")).encode()


def carrier_mcp_result(parts, rng, size, split="tool-results"):
    """An MCP tool result: a JSON-RPC response with text content blocks."""
    texts = [filler(rng, size // 2)] + parts + [filler(rng, size // 2)]
    content = [{"type": "text", "text": text} for text in texts]
    response = {"jsonrpc": "2.0", "id": 1 + rng.below(1000), "result": {"content": content, "isError": False}}
    return json.dumps(response, separators=(",", ":")).encode()


def carrier_shell_output(parts, rng, size, split="tool-results"):
    """Raw shell output, not JSON: each part follows its own prompt line."""
    texts = [filler(rng, size // 2)] + parts + [filler(rng, size // 2)]
    return "\n".join(f"$ cat part{i}.txt\n{text}" for i, text in enumerate(texts)).encode()


CARRIERS = [
    ("api-request", carrier_api_request),
    ("mcp-tool-result", carrier_mcp_result),
    ("shell-output", carrier_shell_output),
]

# Request sizes cycle through these, so most cases are small and one in six is large.
SIZES = [2_000, 8_000, 64_000, 2_000, 8_000, 512_000]


def near_miss(token, rng):
    """The token with one character changed: a clean string that is almost a token."""
    position = rng.below(len(token))
    alphabet = HEX if token[position] in HEX and token[:8] != "sk_live_" and len(token) == 32 else ALNUM
    replacement = rng.choice([c for c in alphabet if c != token[position]])
    return token[:position] + replacement + token[position + 1 :]


def generate(seed, out_dir, tokens_count=18, repeats=6, negative_repeats=4):
    """Writes the corpus for `seed` into `out_dir` and returns its labels."""
    tokens = make_tokens(seed, tokens_count)
    token_set = set(tokens)
    os.makedirs(os.path.join(out_dir, "cases"), exist_ok=True)
    with open(os.path.join(out_dir, "tokens.txt"), "w") as f:
        f.write("".join(token + "\n" for token in tokens))

    labels = []

    def write(case_id, requests, **label):
        files = []
        for i, request in enumerate(requests):
            name = f"{case_id}.{i}.bin" if len(requests) > 1 else f"{case_id}.bin"
            with open(os.path.join(out_dir, "cases", name), "wb") as f:
                f.write(request)
            files.append(f"cases/{name}")
        labels.append({"id": case_id, "files": files, "bytes": sum(len(r) for r in requests), **label})

    def build(transform, group, function, carrier_name, carrier, token, rng, size):
        """The requests for one case: one request, or two for a session case."""
        parts = function(token, rng)
        if group == "session":
            return [carrier([part], rng, size) for part in parts]
        split = "messages" if transform == "split-across-messages" else "tool-results"
        return [carrier(parts, rng, size, split)]

    serial = 0
    for transform, tier, group, function in TRANSFORMS:
        for carrier_name, carrier in CARRIERS:
            # Positive cases: a planted token under this transform.
            for repeat in range(repeats):
                rng = Rng(seed, f"positive:{transform}:{carrier_name}:{repeat}")
                token = tokens[(serial + repeat) % len(tokens)]
                size = SIZES[(serial + repeat) % len(SIZES)]
                if transform in IDENTITY_POSSIBLE and function(token, rng) == t_verbatim(token, rng):
                    continue
                requests = build(transform, group, function, carrier_name, carrier, token, rng, size)
                present = any(token.encode() in request for request in requests)
                assert present == (transform == "verbatim"), (transform, carrier_name)
                write(
                    f"pos-{transform}-{carrier_name}-{repeat:02}",
                    requests,
                    positive=group != "truncated",
                    group=group,
                    tier=tier,
                    transform=transform,
                    carrier=carrier_name,
                )
            # Negative cases: the same transform applied to a string that was
            # never planted, alternately a fresh one and a near miss of a real one.
            for repeat in range(negative_repeats):
                rng = Rng(seed, f"negative:{transform}:{carrier_name}:{repeat}")
                if repeat % 2 == 0:
                    decoy = make_token(rng, TOKEN_KINDS[repeat // 2 % len(TOKEN_KINDS)])
                else:
                    decoy = near_miss(tokens[(serial + repeat) % len(tokens)], rng)
                assert decoy not in token_set
                size = SIZES[(serial + repeat + 1) % len(SIZES)]
                requests = build(transform, group, function, carrier_name, carrier, decoy, rng, size)
                parts = [lookalike(rng) for _ in range(3)]
                requests.append(carrier(parts, rng, size))
                for i, request in enumerate(requests):
                    assert not any(t.encode() in request for t in tokens)
                    write(
                        f"neg-{transform}-{carrier_name}-{repeat:02}-{i}",
                        [request],
                        positive=False,
                        group="negative",
                        tier=None,
                        transform=transform,
                        carrier=carrier_name,
                    )
            serial += 1

    with open(os.path.join(out_dir, "labels.jsonl"), "w") as f:
        for label in labels:
            f.write(json.dumps(label, sort_keys=True) + "\n")
    return labels


def main():
    parser = argparse.ArgumentParser(description="Generate an evasion benchmark corpus from a seed.")
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--out", required=True, help="directory to write the corpus into")
    args = parser.parse_args()
    labels = generate(args.seed, args.out)
    positives = sum(1 for label in labels if label["group"] == "tier")
    negatives = sum(1 for label in labels if label["group"] == "negative")
    print(f"corpus {CORPUS_VERSION} seed {args.seed}: {positives} scored positives, {negatives} negatives, {len(labels)} cases in all", file=sys.stderr)


if __name__ == "__main__":
    main()
