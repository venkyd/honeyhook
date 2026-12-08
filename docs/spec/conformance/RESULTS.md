# Conformance results: honeyhook

Written by `run.py --results`; do not edit. Spec 1.1.

Claims: `manifest`, `manifest-hashed`, `signature`, `scan`, `scan-hashed`, `scan-stream`, `pass-json`, `pass-percent`, `pass-base64`, `pass-hex`, `deny-reply-hook`, `deny-reply-http`, `alert`, `alert-context`, `trace`, `placement`.

Levels required of it: exact, decoding.

| area | group | level | cases | pass | fail | unsupported |
|---|---|---|---:|---:|---:|---:|
| alert | event | - | 11 | 11 | 0 | 0 |
| alert | event-decoding | - | 1 | 1 | 0 | 0 |
| alert | context | - | 48 | 48 | 0 | 0 |
| alert | context-decoding | - | 3 | 3 | 0 | 0 |
| alert | context-hashed | - | 3 | 3 | 0 | 0 |
| deny-reply | hook | - | 9 | 9 | 0 | 0 |
| deny-reply | http | - | 13 | 13 | 0 | 0 |
| manifest | plaintext-valid | exact | 13 | 13 | 0 | 0 |
| manifest | plaintext-invalid | exact | 56 | 56 | 0 | 0 |
| manifest | hashed-valid | exact | 5 | 5 | 0 | 0 |
| manifest | hashed-invalid | exact | 32 | 32 | 0 | 0 |
| placement | valid | - | 11 | 11 | 0 | 0 |
| placement | refused | - | 31 | 31 | 0 | 0 |
| signature | valid | - | 5 | 5 | 0 | 0 |
| signature | refused | - | 25 | 25 | 0 | 0 |
| trace | valid | - | 25 | 25 | 0 | 0 |
| trace | refused | - | 72 | 72 | 0 | 0 |
| verdict | json | decoding | 12 | 12 | 0 | 0 |
| verdict | percent | decoding | 11 | 11 | 0 | 0 |
| verdict | base64 | decoding | 15 | 15 | 0 | 0 |
| verdict | hex | decoding | 12 | 12 | 0 | 0 |
| verdict | combined | decoding | 8 | 8 | 0 | 0 |
| verdict | exact | exact | 30 | 30 | 0 | 0 |
| verdict | tenant | exact | 8 | 8 | 0 | 0 |
| verdict | hashed | exact | 20 | 20 | 0 | 0 |
| verdict | stream | exact | 11 | 11 | 0 | 0 |
| total |  |  | 490 | 490 | 0 | 0 |

No case failed.
