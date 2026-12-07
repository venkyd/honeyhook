# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""The smallest possible adapter: denies a request if a token appears in it
byte for byte. It is the example to copy when writing an adapter, and the
benchmark's own tests use it as a detector whose answers are known.

    exact_reference.py <tokens-file>

Adapter protocol (see ../README.md): print "ready", then for each line on
stdin, which is the path of one request, print "allow", "deny" or "error".
"""

import sys


def main():
    with open(sys.argv[1]) as f:
        tokens = [line.strip().encode() for line in f if line.strip() and not line.startswith("#")]
    print("ready", flush=True)
    for line in sys.stdin:
        with open(line.rstrip("\n"), "rb") as f:
            body = f.read()
        print("deny" if any(token in body for token in tokens) else "allow", flush=True)


if __name__ == "__main__":
    main()
