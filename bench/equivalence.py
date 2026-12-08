#!/usr/bin/env python3
# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Checks that honeyhook's Python package and its Rust server answer alike.

For every seed in bench/seeds.txt it generates the corpus, then sends every
request to both entry points, in exact mode and with all decoding passes, and
compares the answers request by request. Any difference is a failure.

    python3 bench/equivalence.py --bin honeyhook=target/release/honeyhook-server

Run it with a Python that has the `honeyhook` package installed (see
python/README.md). It writes bench/results/latest/EQUIVALENCE.md and
equivalence.json, and exits 1 if the two entry points ever disagree.
"""

import argparse
import json
import os
import shutil
import sys
import tempfile

import corpus
import run

BENCH_DIR = os.path.dirname(os.path.abspath(__file__))

SERVER = ["{python}", "{bench}/adapters/hook_server.py", "--binary", "{bin:honeyhook}"]
PACKAGE = ["{python}", "{bench}/adapters/python_package.py"]
DECODING = ["--arg=--passes", "--arg=all", "--arg=--on-budget-exceeded", "--arg=deny"]
MODES = [
    {"mode": "exact", "rust": SERVER, "python": PACKAGE},
    {"mode": "all decoding passes", "rust": SERVER + DECODING, "python": PACKAGE + ["--passes", "all"]},
]


def compare(rust, python):
    """Returns (requests, denies by rust, denies by python, errors, [differing case ids])."""
    requests = rust_denies = python_denies = errors = 0
    differing = []
    for case, rust_answers in rust.items():
        python_answers = python[case]
        requests += len(rust_answers)
        # Both outcomes block under the hook's policy. Compare the original
        # answers below so a match and an incomplete scan never compare equal.
        rust_denies += rust_answers.count("deny") + rust_answers.count("incomplete")
        python_denies += python_answers.count("deny") + python_answers.count("incomplete")
        errors += rust_answers.count("error") + python_answers.count("error")
        if rust_answers != python_answers:
            differing.append(case)
    return requests, rust_denies, python_denies, errors, differing


def report(results):
    lines = [
        "# Python and Rust equivalence",
        "",
        "<!-- Written by bench/equivalence.py. Do not edit by hand. -->",
        "",
        "The Python package and the Rust hook server were sent every request of the evasion corpus, and their answers compared request by request.",
        "",
        f"Corpus version {results['corpus']['version']}, seeds {', '.join(str(s) for s in results['corpus']['seeds'])}.",
        "",
        "| Mode | Requests | Denied by Rust | Denied by Python | Errors | Cases answered differently |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in results["modes"]:
        lines.append(
            f"| {row['mode']} | {row['requests']:,} | {row['rust_denies']:,} | {row['python_denies']:,} | {row['errors']} | {row['differing_cases']} |"
        )
    same = all(row["differing_cases"] == 0 and row["errors"] == 0 for row in results["modes"])
    lines += ["", "Result: " + ("the two entry points gave the same answer to every request." if same else "**the two entry points disagree.**"), ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", action="append", default=[], metavar="NAME=PATH", help="honeyhook=<path to honeyhook-server>")
    parser.add_argument("--out", default=os.path.join(BENCH_DIR, "results", "latest"))
    args = parser.parse_args()
    binaries = {name: os.path.abspath(path) for name, path in (item.split("=", 1) for item in args.bin)}

    with open(os.path.join(BENCH_DIR, "seeds.txt")) as f:
        seeds = [int(line) for line in f.read().splitlines() if line.strip() and not line.startswith("#")]

    # The detector list in the shape run.load_detectors reads, so the same
    # placeholders are filled in the same way.
    detectors_file = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump([{"name": f"{m['mode']} {side}", "command": m[side]} for m in MODES for side in ("rust", "python")], detectors_file)
    detectors_file.close()
    work = tempfile.mkdtemp(prefix="equivalence-")
    try:
        commands = [d["command"] for d in run.load_detectors(detectors_file.name, binaries)]
        rows = [{"mode": m["mode"], "requests": 0, "rust_denies": 0, "python_denies": 0, "errors": 0, "differing_cases": 0} for m in MODES]
        failed = []
        for seed in seeds:
            corpus_dir = os.path.join(work, f"seed-{seed}")
            labels = corpus.generate(seed, corpus_dir)
            for index, row in enumerate(rows):
                print(f"seed {seed}: {row['mode']}", file=sys.stderr)
                rust = run.run_adapter(commands[2 * index], corpus_dir, labels)
                python = run.run_adapter(commands[2 * index + 1], corpus_dir, labels)
                requests, rust_denies, python_denies, errors, differing = compare(rust, python)
                row["requests"] += requests
                row["rust_denies"] += rust_denies
                row["python_denies"] += python_denies
                row["errors"] += errors
                row["differing_cases"] += len(differing)
                failed += [f"seed {seed}, {row['mode']}: {case}" for case in differing]
    finally:
        os.unlink(detectors_file.name)
        shutil.rmtree(work, ignore_errors=True)

    results = {"corpus": {"version": corpus.CORPUS_VERSION, "seeds": seeds}, "modes": rows}
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "equivalence.json"), "w") as f:
        json.dump(results, f, indent=2)
        f.write("\n")
    with open(os.path.join(args.out, "EQUIVALENCE.md"), "w") as f:
        f.write(report(results))
    for line in failed[:50]:
        print("differs: " + line, file=sys.stderr)
    bad = bool(failed) or any(row["errors"] for row in rows)
    print("the entry points DISAGREE" if bad else f"identical answers; wrote {args.out}/EQUIVALENCE.md")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
