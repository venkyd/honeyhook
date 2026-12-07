# Python and Rust equivalence

<!-- Written by bench/equivalence.py. Do not edit by hand. -->

The Python package and the Rust hook server were sent every request of the evasion corpus, and their answers compared request by request.

Corpus version 0.1.0, seeds 20261207, 20261208, 20261209.

| Mode | Requests | Denied by Rust | Denied by Python | Errors | Cases answered differently |
|---|---:|---:|---:|---:|---:|
| exact | 3,348 | 54 | 54 | 0 | 0 |
| all decoding passes | 3,348 | 648 | 648 | 0 | 0 |

Result: the two entry points gave the same answer to every request.
