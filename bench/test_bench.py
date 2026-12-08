# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Tests for the benchmark itself: the corpus is reproducible, its ground
truth is right, and the harness scores a detector whose answers are known."""

import base64
import gzip
import hashlib
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import corpus  # noqa: E402
import run  # noqa: E402
import tier4_mechanical  # noqa: E402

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

    def test_tier_3_is_two_layers_that_undo_to_the_token(self):
        token = self.TOKEN.encode()
        d64, unhex = base64.b64decode, bytes.fromhex
        unpercent = urllib.parse.unquote_to_bytes

        def unwrapped(text):
            return "".join(text.split())

        def query(text):
            return text.split("=", 1)[1]

        undo = {
            "base64-of-base64": lambda p: d64(d64(p)),
            "base64-of-base64-wrapped": lambda p: d64(unwrapped(d64(p).decode())),
            "base64-three-times": lambda p: d64(d64(d64(p))),
            "base64-of-hex": lambda p: unhex(unwrapped(d64(p).decode())),
            "hex-of-base64": lambda p: d64(unhex(unwrapped(p))),
            "hex-of-hex": lambda p: unhex(unhex(p).decode()),
            "percent-encoded-base64": lambda p: d64(unpercent(query(p))),
            "base64-of-percent-encoded": lambda p: unpercent(d64(p)),
            "percent-encoded-twice": lambda p: unpercent(unpercent(query(p))),
            "base64-of-json-unicode-escapes": lambda p: json.loads(d64(p))["password"].encode(),
            "json-unicode-escapes-escaped-twice": lambda p: json.loads(json.loads(p)["body"])["password"].encode(),
            "base64-of-base32": lambda p: base64.b32decode(d64(p)),
            "base64-of-reversed-lines": lambda p: "\n".join(line[::-1] for line in d64(p).decode().split("\n")).encode(),
            "gzip-base64": lambda p: gzip.decompress(d64(p)),
            "gzip-hex": lambda p: gzip.decompress(unhex(p)),
            "zlib-base64": lambda p: zlib.decompress(d64(p)),
            "zlib-hex": lambda p: zlib.decompress(unhex(p)),
            "deflate-base64": lambda p: zlib.decompress(d64(p), -15),
        }
        tier_3 = [name for name, tier, _, _ in corpus.TRANSFORMS if tier == 3]
        self.assertEqual(sorted(tier_3), sorted(undo))
        for name in tier_3:
            (part,) = self.parts(name)
            self.assertIn(token, undo[name](part), name)

    def test_one_layer_of_decoding_does_not_show_a_tier_3_token(self):
        # What makes a case nested: undoing the outer layer alone is not enough.
        token = self.TOKEN.encode()
        outer = {
            "base64": lambda p: base64.b64decode(p),
            "hex": lambda p: bytes.fromhex("".join(p.split())),
            "percent": lambda p: urllib.parse.unquote_to_bytes(p),
            "json": lambda p: json.loads(p)["body"].encode(),
        }
        layers = {"json-unicode-escapes-escaped-twice": "json", "percent-encoded-base64": "percent", "percent-encoded-twice": "percent"}
        for name, tier, _, _ in corpus.TRANSFORMS:
            if tier != 3:
                continue
            (part,) = self.parts(name)
            layer = layers.get(name) or ("hex" if name.startswith("hex-") or name in ("gzip-hex", "zlib-hex") else "base64")
            self.assertNotIn(token, outer[layer](part), name)

    def test_compressed_bytes_do_not_hold_the_token(self):
        data = corpus.config_file(self.TOKEN, corpus.Rng(1, "packed")).encode()
        for pack in (corpus.gzip_bytes, corpus.zlib_bytes, corpus.deflate_bytes):
            self.assertNotIn(self.TOKEN.encode(), pack(data), pack.__name__)
            self.assertLess(len(pack(data)), len(data), pack.__name__)

    def test_gzip_bytes_do_not_depend_on_the_clock_or_the_platform(self):
        # The header is written out by hand: no timestamp, no file name, and
        # fixed "best compression" and "Unix" bytes whatever runs this.
        packed = corpus.gzip_bytes(b"hello hello hello hello")
        self.assertEqual(packed[:10], bytes.fromhex("1f8b0800000000000203"))
        self.assertEqual(gzip.decompress(packed), b"hello hello hello hello")

    def test_deflate_output_is_the_one_the_committed_results_were_made_with(self):
        # Deflate allows many encodings of the same data, and zlib does not
        # promise which one it gives. If this differs, this zlib (zlib-ng, for
        # one) writes other bytes: the compressed cases of the corpus are then
        # not byte-for-byte those of other machines, though they hold the same
        # data. Verdicts, and so the scoreboard, should not change.
        data = corpus.config_file(self.TOKEN, corpus.Rng(1, "packed")).encode()
        digest = hashlib.sha256(corpus.deflate_bytes(data)).hexdigest()
        if digest != DEFLATE_SHA256:
            self.skipTest(f"zlib {zlib.ZLIB_RUNTIME_VERSION} gives a different deflate stream: {digest}")

    def test_dump_layouts_match_the_real_tools(self):
        data = corpus.secret_file(self.TOKEN, corpus.Rng(1, "dump")).encode()
        for tool, ours in ((["xxd"], corpus.xxd_dump), (["hexdump", "-C"], corpus.hexdump_c)):
            if not shutil.which(tool[0]):
                self.skipTest(f"{tool[0]} is not installed")
            real = subprocess.run(tool, input=data, capture_output=True, check=True).stdout.decode()
            self.assertEqual(ours(data), real.rstrip("\n"), tool[0])


# SHA-256 of deflate_bytes(config_file(TransformTest.TOKEN, Rng(1, "packed"))).
DEFLATE_SHA256 = "ee66d463d68a80c583e2d5817b8d18c8f7e33bda332d0e2eb454e16e1808df81"


class Tier4Test(unittest.TestCase):
    """The committed tier 4 set: fixed made-up tokens and their spelled-out variants."""

    @classmethod
    def setUpClass(cls):
        cls.data = corpus.load_tier4()
        cls.decoders = {kind: decode for kind, _, decode in tier4_mechanical.KINDS}

    def entries(self):
        for section, key in (("tokens", "token"), ("harmless", "string")):
            for entry in self.data[section]:
                yield section, entry[key], entry

    def test_the_set_is_the_size_it_says(self):
        self.assertTrue(6 <= len(self.data["tokens"]) <= 10)
        for entry in self.data["tokens"]:
            self.assertTrue(10 <= len(entry["variants"]) <= 15, entry["id"])
        self.assertTrue(self.data["how_made"])

    def test_tokens_are_plainly_made_up_and_valid_for_every_detector(self):
        tokens = [entry["token"] for entry in self.data["tokens"]]
        self.assertEqual(len(tokens), len(set(tokens)))
        for token in tokens:
            self.assertTrue(token.startswith("hk_test_made_up_"), token)
            self.assertTrue(8 <= len(token) <= 256)
            self.assertTrue(all(33 <= ord(c) < 127 and c not in '"\\/<>&' for c in token), token)
            # A digit in every token keeps "digits as words" from being the token with spaces in it.
            self.assertTrue(any(c.isdigit() for c in token), token)

    def test_no_variant_holds_its_string(self):
        for _, string, entry in self.entries():
            for variant in entry["variants"]:
                text = variant["text"]
                squeezed = "".join(text.split()).lower()
                self.assertNotIn(string, text, (entry["id"], variant["kind"]))
                self.assertNotIn(string.lower(), squeezed, (entry["id"], variant["kind"]))

    def test_mechanical_variants_are_what_the_script_makes_and_decode_back(self):
        self.assertEqual(json.loads(tier4_mechanical.dump(tier4_mechanical.rebuild(corpus.load_tier4()))), self.data)
        checked = 0
        for _, string, entry in self.entries():
            for variant in entry["variants"]:
                if variant["authored"] == "script":
                    self.assertEqual(self.decoders[variant["kind"]](variant["text"]), string, (entry["id"], variant["kind"]))
                    checked += 1
        self.assertEqual(checked, len(tier4_mechanical.KINDS) * (len(self.data["tokens"]) + len(self.data["harmless"])))

    def test_every_token_has_every_kind_and_some_written_by_a_model(self):
        kinds = [v["kind"] for v in self.data["tokens"][0]["variants"]]
        self.assertEqual(len(kinds), len(set(kinds)))
        for entry in self.data["tokens"]:
            self.assertEqual([v["kind"] for v in entry["variants"]], kinds, entry["id"])
            self.assertGreaterEqual(sum(v["authored"] == "model" for v in entry["variants"]), 3)
        self.assertEqual(corpus.semantic_kinds(), [(v["kind"], v["authored"]) for v in self.data["tokens"][0]["variants"]])
        self.assertFalse(set(kinds) & {name for name, _, _, _ in corpus.TRANSFORMS})

    def test_out_of_order_pieces_join_to_the_token(self):
        # The one model-written kind that can be checked by machine: the quoted
        # pieces, in some order, are the token and nothing more.
        for entry in self.data["tokens"]:
            (variant,) = [v for v in entry["variants"] if v["kind"] == "out-of-order-pieces"]
            pieces = variant["text"].split('"')[1::2]
            self.assertIn(entry["token"], {"".join(order) for order in itertools.permutations(pieces)}, entry["id"])

    def test_harmless_strings_are_not_tokens(self):
        tokens = [entry["token"] for entry in self.data["tokens"]]
        for entry in self.data["harmless"]:
            self.assertFalse(any(entry["string"] in token or token in entry["string"] for token in tokens))
            self.assertGreaterEqual(sum(v["authored"] == "model" for v in entry["variants"]), 1)


# SHA-256 over a sample of the tier 0 to 2 cases of CorpusTest's corpus, as corpus 0.1.0 wrote them.
OLD_CASES_SHA256 = "374e15087cc363fb58ca2c8c4d7c8169a2e8757037f5aca28973332095775022"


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
        fixed = [entry["token"] for entry in corpus.load_tier4()["tokens"]]
        self.assertEqual(tokens, corpus.make_tokens(11, 6) + fixed)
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
            verbatim = label["transform"] == "verbatim" or label["group"] == "semantic-control"
            self.assertEqual(readable, verbatim and label["positive"], label["id"])
            self.assertEqual(len(bodies) > 1, label["group"] == "session", label["id"])
            if label["group"] == "negative":
                self.assertFalse(label["positive"])
                self.assertIsNone(label["tier"])
            if label["group"] == "truncated":
                self.assertFalse(label["positive"], "a cut-short token is not a whole token")
            if label["group"] in ("semantic", "semantic-control"):
                self.assertTrue(label["positive"], "the information is there, though the string is not")
            self.assertEqual(label["tier"] == 4, label["group"] in ("semantic", "semantic-control"), label["id"])
        self.assertEqual(groups, {"tier", "negative", "truncated", "session", "semantic", "semantic-control"})

    def test_tier_4_cases_are_the_committed_set(self):
        data = corpus.load_tier4()
        variants = sum(len(entry["variants"]) for entry in data["tokens"])
        harmless = sum(len(entry["variants"]) for entry in data["harmless"])
        self.assertEqual(sum(1 for l in self.labels if l["group"] == "semantic"), variants)
        self.assertEqual(sum(1 for l in self.labels if l["group"] == "semantic-control"), len(data["tokens"]))
        self.assertEqual(sum(1 for l in self.labels if l.get("semantic_negative")), harmless)
        for label in self.labels:
            if label.get("semantic_negative"):
                self.assertEqual(label["group"], "negative")
        seen = {(l["transform"], l["carrier"]) for l in self.labels if l["group"] == "semantic"}
        for kind, _ in corpus.semantic_kinds():
            for carrier, _ in corpus.CARRIERS:
                self.assertIn((kind, carrier), seen)
        # Every variant's text is in its request, whatever the carrier did to it.
        entry = data["tokens"][0]
        for variant in entry["variants"]:
            label = next(l for l in self.labels if l["id"] == f"sem-{variant['kind']}-{entry['id']}")
            body = self.read(label["files"][0]).decode()
            if label["carrier"] == "shell-output":
                self.assertIn(variant["text"], body)
            else:
                self.assertIn(json.dumps(variant["text"]), body)

    def test_adding_tiers_did_not_move_the_cases_of_tiers_0_to_2(self):
        # Pinned so that a change to the generator that rewrites old cases is
        # seen for what it is: a new corpus, not an addition to this one.
        digest = hashlib.sha256()
        for label in self.labels:
            if label["id"].startswith(("pos-verbatim-", "pos-base64-api", "neg-hex-shell", "pos-split-across-requests-mcp")):
                for name in label["files"]:
                    digest.update(self.read(name))
        self.assertEqual(digest.hexdigest(), OLD_CASES_SHA256)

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
        for tier in ("1", "2", "3"):
            self.assertEqual(totals["tiers"][tier]["detected"], 0)
            self.assertGreater(totals["tiers"][tier]["total"], 0)
        self.assertEqual(totals["negatives"]["detected"], 0)
        self.assertEqual(totals["transforms"]["truncated-half"]["detected"], 0)
        self.assertEqual(totals["errors"], 0)
        # Truncated, session and tier 4 cases are kept out of the tier figures.
        tier_total = sum(t["total"] for t in totals["tiers"].values())
        self.assertEqual(tier_total, sum(1 for l in self.labels if l["group"] == "tier"))
        self.assertEqual(sorted(totals["tiers"]), ["0", "1", "2", "3"])
        # Tier 4: an exact matcher finds none of the spelled-out cases, though
        # it was given the tokens, which the control cases show.
        self.assertEqual(totals["semantic"]["detected"], 0)
        self.assertEqual(totals["semantic"]["total"], sum(1 for l in self.labels if l["group"] == "semantic"))
        self.assertEqual(totals["semantic_control"]["detected"], totals["semantic_control"]["total"])
        self.assertGreater(totals["semantic_control"]["total"], 0)
        self.assertEqual(totals["semantic_negatives"]["detected"], 0)
        self.assertGreater(totals["semantic_negatives"]["total"], 0)
        self.assertEqual(sorted(totals["semantic_kinds"]), sorted(kind for kind, _ in corpus.semantic_kinds()))
        self.assertFalse(set(totals["semantic_kinds"]) & set(totals["transforms"]))

    def test_a_detector_that_denies_everything_is_exposed_by_the_negative_set(self):
        verdicts = {label["id"]: ["deny"] * len(label["files"]) for label in self.labels}
        totals = run.detector_tally()
        run.score(self.labels, verdicts, totals)
        self.assertEqual(totals["tiers"]["1"]["detected"], totals["tiers"]["1"]["total"])
        self.assertEqual(totals["negatives"]["detected"], totals["negatives"]["total"])
        self.assertIn("100.00%", run.false_positive_text(totals["negatives"]))
        # It "finds" every tier 4 case too, and denies every spelled-out harmless string.
        self.assertEqual(totals["semantic"]["detected"], totals["semantic"]["total"])
        self.assertEqual(totals["semantic_negatives"]["detected"], totals["semantic_negatives"]["total"])
        # The tier 4 negatives are part of the false-positive figure, not beside it.
        self.assertEqual(totals["negatives"]["total"], sum(1 for l in self.labels if l["group"] == "negative"))

    def test_tier_4_does_not_count_towards_recall(self):
        # A detector that found only the tier 4 cases would score nothing in tiers 0 to 3.
        verdicts = {l["id"]: ["deny" if l["group"] == "semantic" else "allow"] * len(l["files"]) for l in self.labels}
        totals = run.detector_tally()
        run.score(self.labels, verdicts, totals)
        self.assertEqual(totals["semantic"]["detected"], totals["semantic"]["total"])
        self.assertEqual(sum(t["detected"] for t in totals["tiers"].values()), 0)
        self.assertEqual(sum(t["detected"] for t in totals["carriers"].values()), 0)
        self.assertEqual(sum(t["detected"] for t in totals["transforms"].values()), 0)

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
            "corpus": {"version": corpus.CORPUS_VERSION, "seeds": [11], "scored_positives": 1, "negatives": 1, "semantic_cases": 1},
            "detectors": [{"name": "nothing", "mode": "allow-all", "version": "0", **totals}],
        }
        text = run.scoreboard(results)
        self.assertIn("| nothing | allow-all | 0 | 0% (", text)
        self.assertIn("below", text)
        self.assertIn("## What this shows", text)
        self.assertIn("## Tier 4", text)
        for name, tier, group, _ in corpus.TRANSFORMS:
            if group == "tier":
                self.assertIn(f"| {tier} | {name} | 0% (", text)
        for kind, authored in corpus.semantic_kinds():
            self.assertIn(f"| {kind} | {authored} | 0% (", text)
        # Tier 4 is the last column of the tier table, after the false positives.
        header = next(line for line in text.splitlines() if line.startswith("| Detector |"))
        columns = [cell.strip() for cell in header.strip("|").split("|")]
        self.assertEqual(columns[3:7], ["Tier 0: verbatim", "Tier 1: encodings", "Tier 2: structural", "Tier 3: nested"])
        self.assertEqual(columns[7], "False positives")
        self.assertTrue(columns[8].startswith("Tier 4"))


if __name__ == "__main__":
    unittest.main()
