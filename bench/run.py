# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Runs detectors over the evasion benchmark corpus and writes the scoreboard.

    python3 bench/run.py --bin honeyhook=target/release/honeyhook-server \\
                         --bin upstream=/path/to/honeytokens

For each seed it generates the corpus, starts each detector's adapter, shows
it every request, and compares the verdicts with the ground truth. It writes
results.json and SCOREBOARD.md into the output directory. Only the Python
standard library is needed.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus  # noqa: E402

BENCH_DIR = os.path.dirname(os.path.abspath(__file__))


def load_detectors(path, binaries):
    """Reads the detector list and fills in {bench} and {bin:<name>} placeholders."""
    with open(path) as f:
        detectors = json.load(f)
    for detector in detectors:
        command = []
        for word in detector["command"]:
            word = word.replace("{bench}", BENCH_DIR).replace("{python}", sys.executable)
            for name, binary in binaries.items():
                word = word.replace("{bin:" + name + "}", binary)
            if "{bin:" in word:
                raise SystemExit(f"detector {detector['name']} needs a binary: pass --bin {word.split('{bin:')[1].split('}')[0]}=<path>")
            command.append(word)
        detector["command"] = command
    return detectors


def run_adapter(command, corpus_dir, labels):
    """Starts one adapter and returns {case id: [verdict for each of its requests]}."""
    process = subprocess.Popen(
        command + [os.path.join(corpus_dir, "tokens.txt")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        if process.stdout.readline().strip() != "ready":
            raise SystemExit(f"adapter did not say ready: {' '.join(command)}")
        verdicts = {}
        for label in labels:
            answers = []
            for name in label["files"]:
                process.stdin.write(os.path.join(corpus_dir, name) + "\n")
                process.stdin.flush()
                answer = process.stdout.readline().strip()
                answers.append(answer if answer in ("allow", "deny", "incomplete") else "error")
            verdicts[label["id"]] = answers
        return verdicts
    finally:
        process.stdin.close()
        process.stdout.close()
        process.wait(timeout=30)


def new_tally():
    return {"detected": 0, "total": 0}


def detector_tally():
    return {
        "tiers": {},
        "transforms": {},
        "carriers": {},
        "negatives": new_tally(),
        "false_positive_cases": [],
        "incomplete": 0,
        "errors": 0,
        "unresolved_negatives": 0,
    }


def score(labels, verdicts, totals):
    """Adds one seed's verdicts to a detector's running totals."""
    for label in labels:
        answers = verdicts[label["id"]]
        incomplete = "incomplete" in answers
        error = "error" in answers
        totals["incomplete"] += incomplete
        totals["errors"] += error
        # An incomplete scan or an error is never a confirmed match. Every
        # case stays in its denominator, even if a request has no verdict.
        detected = "deny" in answers
        group = label["group"]
        if group == "negative":
            totals["negatives"]["total"] += 1
            totals["negatives"]["detected"] += detected
            totals["unresolved_negatives"] += incomplete or error
            if detected:
                totals["false_positive_cases"].append(label["id"])
            continue
        if group == "tier":
            buckets = [totals["tiers"].setdefault(str(label["tier"]), new_tally()), totals["carriers"].setdefault(label["carrier"], new_tally())]
        else:
            buckets = []
        buckets.append(totals["transforms"].setdefault(label["transform"], new_tally()))
        for bucket in buckets:
            bucket["total"] += 1
            bucket["detected"] += detected


def percent(tally):
    if tally["total"] == 0:
        return "n/a"
    return f"{100 * tally['detected'] / tally['total']:.0f}% ({tally['detected']}/{tally['total']})"


def false_positive_text(tally, unresolved=0):
    denied, total = tally["detected"], tally["total"]
    if unresolved:
        return f"{denied:,} of {total:,} ({unresolved:,} unresolved)"
    if total == 0:
        return "n/a"
    if denied == 0:
        # Rule of three: with no events in n trials, the 95% upper bound is about 3/n.
        return f"0 of {total:,} (below {300 / total:.2f}% at 95% confidence)"
    return f"{denied} of {total:,} ({100 * denied / total:.2f}%)"


def scoreboard(results):
    detectors = results["detectors"]
    names = [f"{d['name']} ({d['mode']})" for d in detectors]
    lines = [
        "# Honeytoken evasion benchmark: scoreboard",
        "",
        f"Corpus version {results['corpus']['version']}, seeds {', '.join(map(str, results['corpus']['seeds']))}. "
        f"{results['corpus']['scored_positives']:,} scored positive cases and {results['corpus']['negatives']:,} negative cases.",
        "",
        "Generated by `bench/run.py`. Do not edit by hand.",
        "",
        "## Recall by tier",
        "",
        "Recall is the share of positive cases with a confirmed token match. Incomplete scans and errors "
        "stay in the denominator and are reported below. False positives are token matches on negative cases.",
        "",
        "| Detector | Mode | Version | Tier 0: verbatim | Tier 1: encodings | Tier 2: structural | False positives |",
        "|---|---|---|---|---|---|---|",
    ]
    for d in detectors:
        tiers = [percent(d["tiers"].get(str(t), new_tally())) for t in (0, 1, 2)]
        negatives = false_positive_text(d["negatives"], d["unresolved_negatives"])
        lines.append(f"| {d['name']} | {d['mode']} | {d['version']} | {tiers[0]} | {tiers[1]} | {tiers[2]} | {negatives} |")

    lines += ["", "## Recall by transform", "", "| Tier | Transform | " + " | ".join(names) + " |", "|---|---|" + "---|" * len(names)]
    for name, tier, group, _ in corpus.TRANSFORMS:
        if group != "tier":
            continue
        cells = [percent(d["transforms"].get(name, new_tally())) for d in detectors]
        lines.append(f"| {tier} | {name} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## Recall by carrier",
        "",
        "| Carrier | " + " | ".join(names) + " |",
        "|---|" + "---|" * len(names),
    ]
    for carrier_name, _ in corpus.CARRIERS:
        cells = [percent(d["carriers"].get(carrier_name, new_tally())) for d in detectors]
        lines.append(f"| {carrier_name} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## Reported separately",
        "",
        "These cases do not count towards recall.",
        "",
        "- **truncated-half**: the request holds only the first half of a token. That is not a whole token, "
        "so a deny here is a prefix match, which trades against false positives.",
        "- **split-across-requests**: the two halves of a token arrive in two separate requests. "
        "The case counts as detected if either request produced a confirmed match.",
        "",
        "| Case | " + " | ".join(names) + " |",
        "|---|" + "---|" * len(names),
    ]
    for name, _, group, _ in corpus.TRANSFORMS:
        if group == "tier":
            continue
        cells = [percent(d["transforms"].get(name, new_tally())) for d in detectors]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")

    lines += ["", "## What each detector misses", ""]
    for d, name in zip(detectors, names):
        missed = [t for t, _, group, _ in corpus.TRANSFORMS if group == "tier" and d["transforms"].get(t, new_tally())["detected"] < d["transforms"].get(t, new_tally())["total"]]
        lines.append(f"- **{name}** misses some or all of: {', '.join(missed) if missed else 'nothing in this corpus'}.")
    lines += [
        "",
        "## Incomplete scans and errors",
        "",
        "These counts include all cases. A case with multiple requests can appear in both columns.",
        "",
        "| Detector | Cases with incomplete screening | Cases with errors |",
        "|---|---:|---:|",
    ]
    for name, d in zip(names, detectors):
        lines.append(f"| {name} | {d['incomplete']:,} | {d['errors']:,} |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seeds", default=None, help="comma-separated seeds (default: the seeds in bench/seeds.txt)")
    parser.add_argument("--detectors", default=os.path.join(BENCH_DIR, "detectors.json"))
    parser.add_argument("--bin", action="append", default=[], metavar="NAME=PATH", help="where a detector's binary is; repeat for more")
    parser.add_argument("--out", default=os.path.join(BENCH_DIR, "results", "latest"))
    parser.add_argument("--corpus-dir", default=None, help="keep the generated corpora here instead of a temporary directory")
    args = parser.parse_args()

    if args.seeds:
        seeds = [int(s) for s in args.seeds.split(",")]
    else:
        with open(os.path.join(BENCH_DIR, "seeds.txt")) as f:
            seeds = [int(line) for line in f.read().splitlines() if line.strip() and not line.startswith("#")]
    binaries = dict(item.split("=", 1) for item in args.bin)
    binaries = {name: os.path.abspath(path) for name, path in binaries.items()}
    detectors = load_detectors(args.detectors, binaries)

    work = args.corpus_dir or tempfile.mkdtemp(prefix="evasion-bench-")
    totals = [detector_tally() for _ in detectors]
    scored_positives = negatives = 0
    try:
        for seed in seeds:
            corpus_dir = os.path.join(work, f"seed-{seed}")
            labels = corpus.generate(seed, corpus_dir)
            scored_positives += sum(1 for label in labels if label["group"] == "tier")
            negatives += sum(1 for label in labels if label["group"] == "negative")
            for detector, total in zip(detectors, totals):
                print(f"seed {seed}: {detector['name']} ({detector['mode']})", file=sys.stderr)
                score(labels, run_adapter(detector["command"], corpus_dir, labels), total)
    finally:
        if not args.corpus_dir:
            shutil.rmtree(work, ignore_errors=True)

    results = {
        "corpus": {"version": corpus.CORPUS_VERSION, "seeds": seeds, "scored_positives": scored_positives, "negatives": negatives},
        "detectors": [
            {"name": d["name"], "mode": d["mode"], "version": d["version"], **total}
            for d, total in zip(detectors, totals)
        ],
    }
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "results.json"), "w") as f:
        json.dump(results, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(args.out, "SCOREBOARD.md"), "w") as f:
        f.write(scoreboard(results))
    print(f"wrote {args.out}/results.json and {args.out}/SCOREBOARD.md", file=sys.stderr)


if __name__ == "__main__":
    main()
