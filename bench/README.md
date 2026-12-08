# Honeytoken evasion benchmark

A corpus and a harness that score any honeytoken detector on the same inputs. A honeytoken detector is given a list of planted strings and must deny every request that holds one.

It stands alone: nothing here depends on honeyhook, and it needs only Python 3 and its standard library. The same code, with its history, is in its own repository, `honeytoken-evasion-bench`. While both repositories are private, honeyhook's CI runs this folder; once both are public, CI will check that repository out and this folder will go.

Current results: [results/latest/SCOREBOARD.md](results/latest/SCOREBOARD.md).

## Run it

```sh
cargo build --release -p honeyhook-server
UPSTREAM=$(bench/build_upstream.sh /tmp/honeytokens-upstream)
python3 bench/run.py --bin honeyhook=target/release/honeyhook-server --bin upstream="$UPSTREAM"
```

That generates the corpus for each seed in `seeds.txt`, runs every detector in `detectors.json` over it, and writes `results.json` and `SCOREBOARD.md` into `results/latest/`. It takes about 20 seconds.

To look at a corpus: `python3 bench/corpus.py --seed 1 --out /tmp/corpus`.

## The corpus

Everything comes from a seed. No token list is committed, so there are no fixed answers to memorise, and the same seed always gives the same bytes. The random stream is SHA-256 in counter mode, written out in `corpus.py`, so the corpus can be reproduced in any language.

Each case is built in three steps:

1. **A token.** Three shapes: 32 hex characters, 24 letters and digits, and a `sk_live_` key.
2. **A transform**, which rewrites the token the way a tool or an agent might. They are grouped in tiers.
3. **A carrier**, which places the result in a request shaped like real traffic, surrounded by filler: a model API request, an MCP tool result, or raw shell output. Requests run from 2 KB to 512 KB.

| Tier | Covers | Transforms |
|---|---|---|
| 0 | Verbatim | The token as planted |
| 1 | Encodings | Base64 (five layouts), hex (four layouts), `xxd` and `hexdump -C` dumps, percent-encoding, JSON unicode escapes, base32, ROT13, reversal |
| 2 | Structural | Wrapped across lines, split across messages or tool results, separators inserted, case changed |

Tiers 3 (nested encodings) and 4 (paraphrase) are planned.

The transform list is not any detector's feature list. It includes transforms honeyhook does not decode, and the scoreboard says which.

**The negative set** is as large as the positive set. Each negative is a request with no planted token in it but plenty that resembles one: every transform applied to a string that was never planted, near misses that differ from a real token by one character, and lookalikes such as base64 attachments, hashes, UUIDs, JWTs, PEM blocks and hex dumps. Without it, a detector that denies everything would score perfectly.

## Ground truth

- The scoring unit is one request. A case is positive if a whole token, under some transform, is in that request.
- **Truncated tokens** are not whole tokens. Those cases are reported on their own and do not count towards recall, because rewarding prefix matches would reward false positives.
- **Tokens split across separate requests** cannot be seen by a detector that looks at one request at a time. Those cases are reported on their own too.

## Metrics

- Recall per tier, per transform and per carrier. Confirmed token matches count toward recall. Incomplete scans and errors stay in the denominator and have their own counts.
- False positives on the negative set. The scoreboard gives a 95% upper bound when there are zero false positives and every negative was screened. Otherwise, it reports any unresolved negatives or the observed false-positive rate.

Speed is measured separately; see [Speed](#speed) below.

## Adding a detector

An adapter is a program the harness starts once:

```
adapter <tokens-file>
```

It prints `ready` when it can take requests. The harness writes the path of one request file per line to its stdin. The adapter responds with `allow` for a clean verdict, `deny` for a token match, `incomplete` for an unfinished scan, or `error` if it did not get a verdict. It exits when stdin closes.

[`adapters/exact_reference.py`](adapters/exact_reference.py) is a complete adapter in twenty lines. [`adapters/hook_server.py`](adapters/hook_server.py) drives any server that speaks the Claude Inference hooks protocol through its real interface, signing each request.

Add an entry to `detectors.json` with the detector's name, mode, exact version and command, and open a pull request.

## Fairness

- honeyhook's misses are published in the same table as its hits.
- Every detector is pinned to an exact version or commit.
- Maintainers of other detectors can correct their adapters.
- Seeds are fixed within a release cycle, so changes compare like with like, and change at each release, so results cannot be fitted to one corpus.

## Tests

```sh
python3 -m unittest discover -s bench -p 'test_*.py'
```

They check that the corpus is reproducible, that its ground truth is right, that the dump layouts match the real `xxd` and `hexdump`, and that the harness scores a detector whose answers are known.

## Python and Rust equivalence

`equivalence.py` checks that honeyhook's Python package answers every request of the corpus the way the Rust server does, in exact mode and with all decoding passes. It compares answers request by request and fails on any difference.

```sh
python3 bench/equivalence.py --bin honeyhook=target/release/honeyhook-server
```

Run it with a Python that has the `honeyhook` package installed. The result is in [results/latest/EQUIVALENCE.md](results/latest/EQUIVALENCE.md).

## Speed

`speed.py` measures hook servers end to end: signed HTTP requests in, verdicts out, across token counts, request sizes and concurrency. It takes about 15 minutes and its figures depend on the machine, so CI does not run it.

```sh
python3 bench/speed.py --bin honeyhook=target/release/honeyhook-server --bin upstream="$UPSTREAM"
```

Results: [results/latest/SPEED.md](results/latest/SPEED.md).
