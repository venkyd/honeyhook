# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Tests for the benchmark itself: the corpus is reproducible, its ground
truth is right, and the harness scores a detector whose answers are known."""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import corpus  # noqa: E402
import run  # noqa: E402

SMALL = dict(tokens_count=6, repeats=2, negative_repeats=2)


class RngTest(unittest.TestCase):
    def test_stream_is_sha256_in_counter_mode(self):
        expected = hashlib.sha256(b"7:label:0").digest() + hashlib.sha256(b"7:label:1").digest()
        rng = corpus.Rng(7, "label")
        self.assertEqual(rng.bytes(5) + rng.bytes(59), expected)

    def test_streams_differ_by_seed_and_label(self):
        streams = {corpus.Rng(seed, label).bytes(16) for seed in (1, 2) for label in ("a", "b")}
        self.assertEqual(len(streams), 4)

    def test_below_stays_in_range_and_covers_it(self):
        rng = corpus.Rng(1, "below")
        seen = {rng.below(7) for _ in range(500)}
        self.assertEqual(seen, set(range(7)))


class TransformTest(unittest.TestCase):
    TOKEN = "sk_live_aB3dE6gH9jK2mN5pQ8sT1vW4"

    def parts(self, name):
        function = next(f for n, _, _, f in corpus.TRANSFORMS if n == name)
        return function(self.TOKEN, corpus.Rng(1, name))

    def test_names_are_unique(self):
        names = [name for name, _, _, _ in corpus.TRANSFORMS]
        self.assertEqual(len(names), len(set(names)))

    def test_only_verbatim_leaves_the_token_readable(self):
        for name, _, _, function in corpus.TRANSFORMS:
            joined = "\x00".join(function(self.TOKEN, corpus.Rng(1, name)))
            self.assertEqual(self.TOKEN in joined, name == "verbatim", name)

    def test_encodings_decode_back_to_the_token(self):
        token = self.TOKEN.encode()
        self.assertIn(token, base64.b64decode(self.parts("base64")[0]))
        self.assertIn(token, base64.b64decode("".join(self.parts("base64-wrapped-76")[0].split())))
        unpadded = self.parts("base64-url-unpadded")[0]
        self.assertIn(token, base64.urlsafe_b64decode(unpadded + "=" * (-len(unpadded) % 4)))
        self.assertEqual(bytes.fromhex(self.parts("hex")[0].split("=")[1]), token)
        self.assertIn(token, bytes.fromhex(self.parts("hex-spaced")[0]))
        self.assertIn(token, bytes.fromhex("".join(self.parts("hex-xxd-plain")[0].split())))
        self.assertIn(token, base64.b32decode(self.parts("base32")[0]))
        self.assertEqual(json.loads('"' + self.parts("json-unicode-escapes")[0].split(": ")[1] + '"'), self.TOKEN)
        self.assertEqual("".join(self.parts("split-across-messages")), "API_KEY=" + self.TOKEN)
        self.assertEqual(corpus.rot13(corpus.rot13(self.TOKEN)), self.TOKEN)

    def test_dump_layouts_match_the_real_tools(self):
        data = corpus.secret_file(self.TOKEN, corpus.Rng(1, "dump")).encode()
        for tool, ours in ((["xxd"], corpus.xxd_dump), (["hexdump", "-C"], corpus.hexdump_c)):
            if not shutil.which(tool[0]):
                self.skipTest(f"{tool[0]} is not installed")
            real = subprocess.run(tool, input=data, capture_output=True, check=True).stdout.decode()
            self.assertEqual(ours(data), real.rstrip("\n"), tool[0])


class CorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="bench-test-")
        cls.labels = corpus.generate(11, os.path.join(cls.dir, "a"), **SMALL)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def read(self, name):
        with open(os.path.join(self.dir, "a", name), "rb") as f:
            return f.read()

    def test_same_seed_gives_the_same_corpus(self):
        corpus.generate(11, os.path.join(self.dir, "b"), **SMALL)
        names = sorted(os.listdir(os.path.join(self.dir, "a", "cases"))) + ["../tokens.txt", "../labels.jsonl"]
        for name in names:
            with open(os.path.join(self.dir, "b", "cases", name), "rb") as f:
                self.assertEqual(f.read(), self.read(os.path.join("cases", name)), name)

    def test_another_seed_gives_other_tokens(self):
        self.assertFalse(set(corpus.make_tokens(11, 6)) & set(corpus.make_tokens(12, 6)))

    def test_tokens_are_valid_for_every_detector(self):
        tokens = self.read("tokens.txt").decode().split()
        self.assertEqual(len(tokens), 6)
        for token in tokens:
            self.assertTrue(8 <= len(token) <= 256)
            self.assertTrue(all(33 <= ord(c) < 127 and c not in '"\\/<>&' for c in token), token)

    def test_ground_truth(self):
        tokens = [t.encode() for t in self.read("tokens.txt").decode().split()]
        groups = set()
        for label in self.labels:
            groups.add(label["group"])
            bodies = [self.read(name) for name in label["files"]]
            readable = any(token in body for token in tokens for body in bodies)
            self.assertEqual(readable, label["transform"] == "verbatim" and label["positive"], label["id"])
            self.assertEqual(len(bodies) > 1, label["group"] == "session", label["id"])
            if label["group"] == "negative":
                self.assertFalse(label["positive"])
                self.assertIsNone(label["tier"])
            if label["group"] == "truncated":
                self.assertFalse(label["positive"], "a cut-short token is not a whole token")
        self.assertEqual(groups, {"tier", "negative", "truncated", "session"})

    def test_every_transform_has_cases_in_every_carrier(self):
        seen = {(l["transform"], l["carrier"]) for l in self.labels if l["group"] != "negative"}
        for name, _, _, _ in corpus.TRANSFORMS:
            for carrier, _ in corpus.CARRIERS:
                self.assertIn((name, carrier), seen)

    def test_json_carriers_are_valid_json(self):
        for label in self.labels:
            if label["carrier"] != "shell-output":
                for name in label["files"]:
                    json.loads(self.read(name))

    def test_harness_scores_a_detector_whose_answers_are_known(self):
        reference = [sys.executable, os.path.join(HERE, "adapters", "exact_reference.py")]
        verdicts = run.run_adapter(reference, os.path.join(self.dir, "a"), self.labels)
        totals = run.detector_tally()
        run.score(self.labels, verdicts, totals)

        self.assertEqual(totals["tiers"]["0"]["detected"], totals["tiers"]["0"]["total"])
        self.assertGreater(totals["tiers"]["0"]["total"], 0)
        for tier in ("1", "2"):
            self.assertEqual(totals["tiers"][tier]["detected"], 0)
            self.assertGreater(totals["tiers"][tier]["total"], 0)
        self.assertEqual(totals["negatives"]["detected"], 0)
        self.assertEqual(totals["transforms"]["truncated-half"]["detected"], 0)
        self.assertEqual(totals["errors"], 0)
        # Truncated and session cases are kept out of the tier figures.
        tier_total = sum(t["total"] for t in totals["tiers"].values())
        self.assertEqual(tier_total, sum(1 for l in self.labels if l["group"] == "tier"))

    def test_a_detector_that_denies_everything_is_exposed_by_the_negative_set(self):
        verdicts = {label["id"]: ["deny"] * len(label["files"]) for label in self.labels}
        totals = run.detector_tally()
        run.score(self.labels, verdicts, totals)
        self.assertEqual(totals["tiers"]["1"]["detected"], totals["tiers"]["1"]["total"])
        self.assertEqual(totals["negatives"]["detected"], totals["negatives"]["total"])
        self.assertIn("100.00%", run.false_positive_text(totals["negatives"]))

    def test_incomplete_scans_and_errors_count_as_unresolved_cases(self):
        from adapters.hook_server import classify_reply

        incomplete = classify_reply({"action": "deny", "reference_id": "budget-exceeded"})
        match = classify_reply({"action": "deny", "reference_id": "canary-1"})
        self.assertEqual((incomplete, match), ("incomplete", "deny"))
        labels = [
            {"id": "first", "group": "tier", "tier": 0, "carrier": "shell-output", "transform": "verbatim"},
            {"id": "second", "group": "tier", "tier": 0, "carrier": "shell-output", "transform": "verbatim"},
            {"id": "third", "group": "tier", "tier": 0, "carrier": "shell-output", "transform": "verbatim"},
            {"id": "clean", "group": "negative"},
        ]
        totals = run.detector_tally()
        run.score(labels, {"first": [match], "second": [incomplete], "third": ["error"], "clean": [incomplete]}, totals)
        self.assertEqual(totals["tiers"]["0"], {"detected": 1, "total": 3})
        self.assertEqual(totals["negatives"], {"detected": 0, "total": 1})
        self.assertEqual((totals["incomplete"], totals["errors"], totals["unresolved_negatives"]), (2, 1, 1))
        self.assertEqual(run.false_positive_text(totals["negatives"], totals["unresolved_negatives"]), "0 of 1 (1 unresolved)")

    def test_scoreboard_renders(self):
        verdicts = {label["id"]: ["allow"] * len(label["files"]) for label in self.labels}
        totals = run.detector_tally()
        run.score(self.labels, verdicts, totals)
        results = {
            "corpus": {"version": corpus.CORPUS_VERSION, "seeds": [11], "scored_positives": 1, "negatives": 1},
            "detectors": [{"name": "nothing", "mode": "allow-all", "version": "0", **totals}],
        }
        text = run.scoreboard(results)
        self.assertIn("| nothing | allow-all | 0 | 0% (", text)
        self.assertIn("below", text)


if __name__ == "__main__":
    unittest.main()
