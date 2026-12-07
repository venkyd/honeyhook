# honeyhook open spec (draft)

Status: **draft 1, not stable.** These documents describe what honeyhook 0.2 reads and writes, so that another tool can produce a manifest honeyhook will load, or answer a request the way honeyhook does. They may change before 1.0. Nobody outside this project has implemented them yet; if you try, please open an issue with what was unclear.

| Document | What it defines |
|---|---|
| [manifest-format.md](manifest-format.md) | The token manifest (plaintext and hashed), the signature file, and key encodings |
| [verdict-protocol.md](verdict-protocol.md) | What an enforcement point decides, what it answers on each transport, and the alert it raises |
| [trace-format.md](trace-format.md) | The trace of agent tool calls that `honeyhook coverage` replays |
| [vectors/](vectors/) | Test vectors. The code is checked against them by `crates/core/tests/spec_vectors.rs` |

The words "must", "should" and "may" are used in their ordinary sense: "must" marks what an implementation needs to do to interoperate.

Not specified yet: the placement file, how tokens are generated, and the decoding passes in enough detail to reproduce their recall exactly. The benchmark in `bench/` is the working definition of the last one.
