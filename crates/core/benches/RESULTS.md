# Matcher speed, in process

Results of `cargo bench -p honeyhook-core --bench scan` on 7 Dec 2026: Apple M3 Pro (12 cores), macOS, Rust 1.85.1, release build. One thread, no HTTP and no signature check. Tokens are 32 random hex characters. Every body is clean, so every scan reads the whole body.

These figures depend on the machine. Compare rows with each other, not with figures from elsewhere. End-to-end speed through the server, against upstream, is in [`bench/results/latest/SPEED.md`](../../../bench/results/latest/SPEED.md).

## Exact pass

Throughput in MiB/s (criterion's middle estimate).

| Tokens  | 4 KiB body | 4 MiB body | 64 MiB body |
|---------|-----------:|-----------:|------------:|
| 16      |        673 |        673 |         691 |
| 1,000   |        677 |        607 |         599 |
| 100,000 |        452 |         95 |          92 |

- Up to 1,000 tokens, speed does not depend on body size and barely on token count.
- At 100,000 tokens the automaton is about 555 MiB and no longer fits in the processor's cache. A small body touches little of it and stays fast; a large body is about seven times slower.
- The matcher builds a full DFA, as upstream does, up to 4 MiB of token text, and a compact automaton above that. An earlier build switched at 64 KiB. With 100,000 tokens the compact automaton measured 117 and 113 MiB/s on the 4 MiB and 64 MiB bodies here, a little faster than the DFA, because these bodies are full of hex strings that resemble the tokens. End to end, on prose-like bodies, the DFA was 1.3 to 1.5 times faster and used about twice the memory. The limit was set to match upstream; which automaton is better at this scale depends on the traffic, and has not been settled.

## Decoding passes

4 MiB body, 16 tokens, throughput in MiB/s.

| Passes enabled | Log-like transcript | One large base64 attachment |
|----------------|--------------------:|----------------------------:|
| exact only     |                 693 |                         688 |
| json           |                 339 |                         688 |
| base64         |                 471 |                          70 |
| all            |                 222 |                          29 |

- Decoding is optional cost: with it off, the figures are the exact pass's.
- On ordinary text, all passes together cost about a factor of three.
- A body that is one long base64 run is the expensive case, about 24 times slower than exact-only with every pass on. The run is decoded at each of its four alignments, and each decoded copy is then normalised and searched again. This is the first thing to optimise.

## Streaming

The same 4 MiB transcript handed to a `StreamScanner` in pieces, against one whole-body scan. 16 tokens of 32 characters, throughput in MiB/s.

| Passes enabled | Whole body | 256 KiB pieces | 16 KiB pieces | 1 KiB pieces |
|----------------|-----------:|---------------:|--------------:|-------------:|
| exact only     |        713 |            703 |           688 |          672 |
| all            |        207 |            206 |           184 |           95 |

- For the exact pass the scanner carries over 31 bytes per piece, so streaming costs a few percent at most.
- With decoding on it carries over 36 times the longest token plus 64 bytes (1,216 bytes here) and scans that again with each piece. Pieces much larger than that cost nothing extra; pieces smaller than it cost about half the throughput.

## Hashed manifests

The same 4 MiB transcript and tokens of 32 characters, with the tokens loaded through a hashed manifest. Throughput in MiB/s; the plaintext exact figures from above are repeated for comparison.

| Tokens  | Plaintext, exact | Hashed, exact | Hashed, all passes |
|---------|-----------------:|--------------:|-------------------:|
| 16      |              673 |           419 |                175 |
| 1,000   |              607 |           390 |                142 |
| 100,000 |               95 |            17 |                  8 |

- Up to a few thousand tokens, hashed mode costs about a third of the exact pass's speed.
- At 100,000 tokens it is about five times slower than plaintext. The tag has 20 bits, so 100,000 tokens fill a tenth of the tag space, and one window in ten needs a full HMAC. Hashed mode is meant for token sets in the thousands; a wider tag would fix this at the cost of giving away more about each token.
