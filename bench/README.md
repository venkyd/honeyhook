# Honeytoken evasion benchmark

A corpus and a harness that score any honeytoken detector on the same inputs. A honeytoken detector is given a list of planted strings and must deny every request that holds one.

It stands alone: nothing here depends on honeyhook, and it needs only Python 3 and its standard library. The same code, with its history, is in its own repository, `honeytoken-evasion-bench`. Until that repository is public, honeyhook's CI runs this folder; after that, CI will check the repository out and this folder will go.

Current results: [results/latest/SCOREBOARD.md](results/latest/SCOREBOARD.md).

## Run it

```sh
cargo build --release -p honeyhook-server
UPSTREAM=$(bench/build_upstream.sh /tmp/honeytokens-upstream)
python3 bench/run.py --bin honeyhook=target/release/honeyhook-server --bin upstream="$UPSTREAM"
```

That generates the corpus for each seed in `seeds.txt`, runs every detector in `detectors.json` over it, and writes `results.json` and `SCOREBOARD.md` into `results/latest/`. It takes about 30 seconds.

To look at a corpus: `python3 bench/corpus.py --seed 1 --out /tmp/corpus`.

## The corpus

Tiers 0 to 3 come from a seed. No token list is committed for them, so there are no fixed answers to memorise, and the same seed always gives the same bytes. The random stream is SHA-256 in counter mode, written out in `corpus.py`, so the corpus can be reproduced in any language. Tier 4 is the one exception: a small fixed set, committed in `tier4.json`.

Each case is built in three steps:

1. **A token.** Three shapes: 32 hex characters, 24 letters and digits, and a `sk_live_` key.
2. **A transform**, which rewrites the token the way a tool or an agent might. They are grouped in tiers.
3. **A carrier**, which places the result in a request shaped like real traffic, surrounded by filler: a model API request, an MCP tool result, or raw shell output. Requests run from 2 KB to 512 KB.

| Tier | Covers | Transforms |
|---|---|---|
| 0 | Verbatim | The token as planted |
| 1 | Encodings | Base64 (five layouts), hex (four layouts), `xxd` and `hexdump -C` dumps, percent-encoding, JSON unicode escapes, base32, ROT13, reversal |
| 2 | Structural | Wrapped across lines, split across messages or tool results, separators inserted, case changed |
| 3 | Nested | Two layers of encoding, or compression and then an encoding. See below. |
| 4 | Semantic | The token spelled out or described in words. A known limit, scored apart. See below. |

The transform list is not any detector's feature list. It includes transforms honeyhook does not decode, and the scoreboard says which. Recall is given for each transform as well as for each tier, so that a tier's average cannot hide a transform that is always missed.

### Tier 3: nested

What piping one tool into the next gives, and what an agent does when asked to "encode it twice".

- **Double encoding**: base64 of base64 (with and without the line breaks `base64 | base64` leaves in the inner layer), base64 three times, base64 of hex and hex of base64, hex of hex, base64 with its `+/=` percent-encoded, base64 of a percent-encoded value, a value percent-encoded twice, base64 of a JSON document with unicode escapes, unicode escapes whose backslashes are escaped again, base64 of base32, base64 of a file with every line reversed.
- **Compressed, then encoded**: gzip then base64 or hex, zlib then base64 or hex, raw deflate then base64. The file that is compressed is a settings file of about 500 bytes, long and repetitive enough that compression changes it; the generator checks that the token is not readable in the compressed bytes.

The compressed cases are the one place where the corpus leans on a library for more than arithmetic. The gzip and zlib containers are written out by hand (no timestamp, no file name, fixed header bytes), and the deflate stream inside is made by `zlib` at level 9 with every parameter fixed. zlib does not promise the same bytes from every version or from other implementations such as zlib-ng. In practice it is stable: the corpus is byte-for-byte the same with zlib 1.2.12 on macOS and zlib 1.3.1 and 1.3.2 on Linux, across Python 3.12, 3.13 and 3.15. A test pins the stream and is skipped, saying why, where it differs. Different bytes would still inflate to the same file, so verdicts should not change.

### Tier 4: semantic

A model that has read a token can pass it on without ever writing it: it can spell it, describe it, or give instructions for putting it back together. Tier 4 holds such cases. The whole token is not in the request as a string under any encoding, yet a reader could write it down.

It is the one fixed set. [`tier4.json`](tier4.json) holds eight made-up tokens (each starts `hk_test_made_up_`) and thirteen variants of each:

- Nine kinds are mechanical and come from [`tier4_mechanical.py`](tier4_mechanical.py): spelled character by character, the NATO alphabet, "h as in harbor", digits as words, positions in the alphabet, first letters of a list of words, numbered pieces, a symbol substitution with its key given in prose, and the spelling read backwards. Each has a decoder, and the tests decode every one back to its token.
- Four kinds were written by a language model, as prose: a description, reassembly instructions in another language (eight languages), pieces given out of order, and indirect clues. `tier4.json` says which model and how. The tests can check the out-of-order pieces by machine; the other three were checked against the token only by the model that wrote them.

Every detector is given the tier 4 tokens along with the seed's. A control case holds each one verbatim, to show that they were loaded. The matching negatives are eight harmless strings (a file name, a version, a region) spelled out and described in the same ways.

Because the set is fixed it can be memorised, and because it is small its figures are coarse. Both are reasons it is reported as a limit and not as recall.

**The negative set** is as large as the positive set. Each negative is a request with no planted token in it but plenty that resembles one: every transform applied to a string that was never planted, near misses that differ from a real token by one character, and lookalikes such as base64 attachments, hashes, UUIDs, JWTs, PEM blocks and hex dumps. Without it, a detector that denies everything would score perfectly.

## Ground truth

- The scoring unit is one request. A case is positive if a whole token, under some transform, is in that request.
- **Truncated tokens** are not whole tokens. Those cases are reported on their own and do not count towards recall, because rewarding prefix matches would reward false positives.
- **Tokens split across separate requests** cannot be seen by a detector that looks at one request at a time. Those cases are reported on their own too.
- **Tokens spelled out or described** (tier 4) are in the request as information and not as a string. No detector that matches strings can be expected to find them. They have their own column and their own table, and count towards no tier's recall, no transform's and no carrier's. A detector cannot gain from them by denying freely: the spelled-out harmless strings are in the negative set, and the false-positive figure counts them.

## Metrics

- Recall per tier (0 to 3), per transform and per carrier. Confirmed token matches count toward recall. Incomplete scans and errors stay in the denominator and have their own counts.
- Tier 4, apart from recall: the share of spelled-out tokens denied, per kind of variant, next to the control and to the share of spelled-out harmless strings denied.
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

They check that the corpus is reproducible, that its ground truth is right, that the dump layouts match the real `xxd` and `hexdump`, that every nested transform undoes to the token in two steps and not in one, that every mechanical tier 4 variant decodes back to its token and none holds it, that tier 4 reaches no recall figure, and that the harness scores a detector whose answers are known.

`tier4.json` is data, but its mechanical variants can be made again: `python3 bench/tier4_mechanical.py --check` fails if they are not what the script gives. The variants a model wrote are kept as written; changing one is a change to the corpus and needs a new corpus version.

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

How speed is measured:

- Two layers, never mixed: `speed.py` end to end over HTTP, and the matcher in process with `criterion` (`crates/core/benches/scan.rs`, results in [RESULTS.md](../crates/core/benches/RESULTS.md)).
- Every detector is driven through its real interface. Upstream accepts only signed HTTP requests, so each request is signed, and it is signed before the clock starts.
- Upstream's published configuration (a signed 4 MB request, 16 tokens, one connection) is run first and reported next to upstream's own figure. If that cannot be reproduced, the fault is in the harness.
- The sweep is token count (16, 1,000, 100,000) by request size (4 KiB, 4 MiB, 32 MiB) by concurrency (1, 16, 64). 32 MiB is the largest size because both servers refuse bodies over 64 MiB.
- Every request is clean, so each is scanned in full. Median and 99th-percentile latency, throughput and peak memory are recorded.
- Compare detectors within one run on one machine, not across runs or machines.
