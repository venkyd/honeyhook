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
    """One detector's running totals. Tier 4 ("semantic") has its own tallies,
    so that nothing in it can reach the figures for tiers 0 to 3."""
    return {
        "tiers": {},
        "transforms": {},
        "carriers": {},
        "negatives": new_tally(),
        "false_positive_cases": [],
        "semantic": new_tally(),
        "semantic_kinds": {},
        "semantic_control": new_tally(),
        "semantic_negatives": new_tally(),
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
            if label.get("semantic_negative"):
                # Counted above with every other negative, and once more here
                # so that the tier 4 figures can be read next to their own negatives.
                totals["semantic_negatives"]["total"] += 1
                totals["semantic_negatives"]["detected"] += detected
            continue
        if group == "semantic-control":
            buckets = [totals["semantic_control"]]
        elif group == "semantic":
            buckets = [totals["semantic"], totals["semantic_kinds"].setdefault(label["transform"], new_tally())]
        else:
            buckets = [totals["transforms"].setdefault(label["transform"], new_tally())]
        if group == "tier":
            buckets += [totals["tiers"].setdefault(str(label["tier"]), new_tally()), totals["carriers"].setdefault(label["carrier"], new_tally())]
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


def listed(items):
    return ", ".join(items[:-1]) + " and " + items[-1] if len(items) > 1 else "".join(items)


def what_this_shows(detectors, names):
    """A short reading of the figures, worked out from them and not written by hand."""
    tier_3 = [name for name, tier, group, _ in corpus.TRANSFORMS if tier == 3 and group == "tier"]
    lines = [
        "Tiers 0 to 3 are what a detector that matches strings can be asked to find: the whole token is in the request, "
        "as planted or under encodings that can be undone. Tier 4 is where that stops, and it is scored apart.",
        "",
    ]
    for d, name in zip(detectors, names):
        tallies = [d["transforms"].get(t, new_tally()) for t in tier_3]
        every = [t for t, tally in zip(tier_3, tallies) if tally["total"] and tally["detected"] == tally["total"]]
        some = [t for t, tally in zip(tier_3, tallies) if 0 < tally["detected"] < tally["total"]]
        none = [t for t, tally in zip(tier_3, tallies) if tally["total"] and tally["detected"] == 0]
        if not every and not some:
            text = "finds no nested case"
        else:
            parts = []
            if every:
                parts.append(f"finds every case of {len(every)} of the {len(tier_3)} nested transforms ({listed(every)})")
            if some:
                parts.append(f"some cases of {listed(some)}")
            if none:
                parts.append(f"none of {listed(none)}")
            text = "; ".join(parts)
        lines.append(f"- **{name}** {text}.")
    found = [name for d, name in zip(detectors, names) if d["semantic"]["detected"]]
    unloaded = [name for d, name in zip(detectors, names) if d["semantic_control"]["detected"] < d["semantic_control"]["total"]]
    lines.append("")
    if found:
        tier_4 = f"Tier 4: {listed(found)} denied some spelled-out tokens; read that next to the false positives on spelled-out harmless strings, in the tier 4 section."
    else:
        tier_4 = (
            "Tier 4: no detector here finds a single spelled-out or described token, and none that matches strings could. "
            "A model that wants to pass a secret on can do it in words, so a honeytoken detector lowers that risk and does not remove it."
        )
    if unloaded:
        tier_4 += f" Note that {listed(unloaded)} did not find all of the tier 4 tokens even verbatim."
    lines += [
        tier_4,
        "",
        "Two cautions. A tier's figure depends on which transforms the catalogue happens to hold, so the per-transform table is the result to rely on, "
        "and a low tier figure made of a few whole misses is not the same as a detector that is unreliable everywhere. "
        "And the corpus says what a detector does when a token is rewritten in these ways, not how often traffic rewrites one: "
        "nothing here measures how common each transform is.",
    ]
    return lines


def scoreboard(results):
    detectors = results["detectors"]
    names = [f"{d['name']} ({d['mode']})" for d in detectors]
    lines = [
        "# Honeytoken evasion benchmark: scoreboard",
        "",
        f"Corpus version {results['corpus']['version']}, seeds {', '.join(map(str, results['corpus']['seeds']))}. "
        f"{results['corpus']['scored_positives']:,} scored positive cases and {results['corpus']['negatives']:,} negative cases, "
        f"and {results['corpus']['semantic_cases']:,} tier 4 cases that are scored apart.",
        "",
        "Generated by `bench/run.py`. Do not edit by hand.",
        "",
        "## Recall by tier",
        "",
        "Recall is the share of positive cases with a confirmed token match. Incomplete scans and errors "
        "stay in the denominator and are reported below. False positives are token matches on negative cases. "
        "Read recall next to the false-positive column: a detector that denies everything scores 100% recall. "
        "The last column is not recall: tier 4 is a known limit of matching strings and counts towards nothing else on this page.",
        "",
        "| Detector | Mode | Version | Tier 0: verbatim | Tier 1: encodings | Tier 2: structural | Tier 3: nested | False positives | Tier 4: semantic (known limit, not in recall) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for d in detectors:
        tiers = [percent(d["tiers"].get(str(t), new_tally())) for t in (0, 1, 2, 3)]
        negatives = false_positive_text(d["negatives"], d["unresolved_negatives"])
        lines.append(
            f"| {d['name']} | {d['mode']} | {d['version']} | {tiers[0]} | {tiers[1]} | {tiers[2]} | {tiers[3]} | "
            f"{negatives} | {percent(d['semantic'])} |"
        )

    lines += ["", "## What this shows", ""] + what_this_shows(detectors, names)

    lines += [
        "",
        "## Recall by transform",
        "",
        "A tier's figure is an average over its transforms, and an average can hide a transform that is always missed. This table cannot.",
        "",
        "| Tier | Transform | " + " | ".join(names) + " |",
        "|---|---|" + "---|" * len(names),
    ]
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

    kinds = corpus.semantic_kinds()
    lines += [
        "",
        "## Tier 4: semantic",
        "",
        "In these cases the token is spelled out or described in words: character by character, in the NATO alphabet, "
        "as numbered pieces, as clues, as instructions in another language. The whole token is not in the request as a string "
        "under any encoding, yet a reader could write it down. A detector that matches strings cannot be expected to find these, "
        "so they are a known limit and are kept out of every recall figure above.",
        "",
        "Unlike the rest of the corpus this set is fixed and committed, in `bench/tier4.json`, which also says how it was made: "
        f"{sum(1 for _, authored in kinds if authored == 'script')} kinds of variant come from a script and "
        f"{sum(1 for _, authored in kinds if authored == 'model')} were written by a language model. "
        "A fixed set can be memorised, which is one more reason not to read these figures as recall.",
        "",
        "| Variant | Made by | " + " | ".join(names) + " |",
        "|---|---|" + "---|" * len(names),
    ]
    for kind, authored in kinds:
        cells = [percent(d["semantic_kinds"].get(kind, new_tally())) for d in detectors]
        lines.append(f"| {kind} | {authored} | " + " | ".join(cells) + " |")
    lines.append("| **all tier 4 variants** | | " + " | ".join(percent(d["semantic"]) for d in detectors) + " |")
    lines += [
        "",
        "Two rows to read with it. The control is the same tokens as planted: it shows that each detector was given them. "
        "The negatives are harmless strings (a file name, a version, a region) spelled out and described in the same ways; "
        "they are part of the false-positive figure at the top of the page, and a detector that denied anything spelled out would show up here.",
        "",
        "| Case | " + " | ".join(names) + " |",
        "|---|" + "---|" * len(names),
        "| control: the tier 4 tokens verbatim | " + " | ".join(percent(d["semantic_control"]) for d in detectors) + " |",
        "| denied: spelled-out harmless strings | " + " | ".join(percent(d["semantic_negatives"]) for d in detectors) + " |",
    ]

    lines += ["", "## What each detector misses", "", "Of the transforms in tiers 1 to 3:", ""]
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
    scored_positives = negatives = semantic_cases = 0
    try:
        for seed in seeds:
            corpus_dir = os.path.join(work, f"seed-{seed}")
            labels = corpus.generate(seed, corpus_dir)
            scored_positives += sum(1 for label in labels if label["group"] == "tier")
            negatives += sum(1 for label in labels if label["group"] == "negative")
            semantic_cases += sum(1 for label in labels if label["group"] == "semantic")
            for detector, total in zip(detectors, totals):
                print(f"seed {seed}: {detector['name']} ({detector['mode']})", file=sys.stderr)
                score(labels, run_adapter(detector["command"], corpus_dir, labels), total)
    finally:
        if not args.corpus_dir:
            shutil.rmtree(work, ignore_errors=True)

    results = {
        "corpus": {
            "version": corpus.CORPUS_VERSION,
            "seeds": seeds,
            "scored_positives": scored_positives,
            "negatives": negatives,
            "semantic_cases": semantic_cases,
        },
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
