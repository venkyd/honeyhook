# Python and Rust equivalence

<!-- Written by bench/equivalence.py. Do not edit by hand. -->

The Python package and the Rust hook server were sent every request of the evasion corpus, and their answers compared request by request.

Corpus version 0.2.0, seeds 20261221, 20261222, 20261223.

| Mode | Requests | Denied by Rust | Denied by Python | Errors | Cases answered differently |
|---|---:|---:|---:|---:|---:|
| exact | 6,216 | 78 | 78 | 0 | 0 |
| all decoding passes | 6,216 | 1,212 | 1,212 | 0 | 0 |

Result: the two entry points gave the same answer to every request.
