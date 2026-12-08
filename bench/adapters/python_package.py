# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Benchmark adapter for honeyhook's Python package.

It scans each request with the installed `honeyhook` package, in this process,
so the benchmark can show that the Python and Rust releases score the same.
Run it with the Python that has the package installed (see python/README.md).

    python_package.py [--passes <name>[,<name>]...] <tokens-file>

`--passes` takes the names the package takes: exact (the default), json,
percent, base64, hex, all. A request that hits a decoding limit is reported as
incomplete, independently of the enforcement policy in the host application.

Adapter protocol (see ../README.md): print "ready", then for each line on
stdin, which is the path of one request, print "allow", "deny", "incomplete"
or "error".
"""

import argparse
import sys

from honeyhook import Matcher, Registry


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--passes", default="exact", help="comma-separated pass names (default: exact)")
    parser.add_argument("tokens_file")
    args = parser.parse_args()

    with open(args.tokens_file, encoding="utf-8") as f:
        registry = Registry.from_token_list(f.read())
    matcher = Matcher(registry, passes=[name for name in args.passes.split(",") if name])

    print("ready", flush=True)
    for line in sys.stdin:
        try:
            with open(line.rstrip("\n"), "rb") as f:
                verdict = matcher.scan(f.read())
            if verdict.budget_exceeded:
                answer = "incomplete"
            else:
                answer = "allow" if verdict.allowed else "deny"
        except Exception:  # the harness scores "error"; the reason is not ours to print
            answer = "error"
        print(answer, flush=True)


if __name__ == "__main__":
    main()
