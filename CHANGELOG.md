# Changelog

Pre-1.0: the library API, the manifest format and the command line may change between minor versions.

## 0.2.0 (release candidate)

Added:

- **Streaming matcher.** `Matcher::stream()` screens a body that arrives in pieces; the exact pass gives the same verdict however the body is split.
- **Hot reload.** `honeyhook-server --reload-secs <n>` picks up a changed tokens file without a restart. A file that fails to load leaves the old tokens in force.
- **Alerts.** One OCSF Detection Finding per refused or not-fully-screened request, to stdout, a file or a webhook (`--alerts`).
- **Signed manifests.** `honeyhook keygen` and `honeyhook sign`; servers check with `--manifest-key`.
- **Hashed manifests.** `honeyhook hash` writes a manifest with no token text; a server loaded from it finds the same tokens.
- **Gateway middleware** (`honeyhook-gateway`): a Tower layer that screens request bodies in front of any model vendor.
- **Envoy filter** (`honeyhook-envoy-filter`): an external-processing server for Envoy-based gateways.
- **MCP proxy** (`honeyhook-mcp-proxy`): screens what an MCP server returns over stdio and quarantines the session on a hit.
- **Python package** (`python/`): the same core as an extension module for CPython 3.11 and later. Not on PyPI.
- **Equivalence check**: the Python package and the Rust server give the same answer to every request of the benchmark corpus.
- **Gateway demo** (`demo/gateway`): an agent on an OpenAI-style model API behind a screening gateway.
- **Draft open spec** (`docs/spec`): manifest format and verdict protocol, with test vectors.

Changed:

- `Entry::token()` and `Hit::token()` return `Option`: a hashed registry has no token to give. **Breaking** for users of the core library.
- The matcher uses its fastest automaton up to 4 MiB of token text (was 64 KiB).

Known limits of this release:

- Hashed mode is slow above a few thousand tokens, cannot echo the token, needs tokens of 20 characters or more, and gives away each token's length and 20 bits about it.
- A signed manifest can be replaced by an older signed manifest.
- In Envoy's streamed body mode, earlier chunks reach the upstream before a later token is found.
- An agent that can reach the MCP proxy's state directory can release its own quarantine.
- The alert webhook is plain HTTP only.
- The Envoy filter and the Tower middleware do not take `--manifest-key`; the Envoy filter has no TLS on its own listener.
- The gateway demo has run only with a scripted stand-in for the model. The MCP proxy has run only against a fake server. The Envoy filter has run against Envoy v1.40.2 only.
- Nothing is published to crates.io or PyPI, and release archives are not signed while the repository is private.

## 0.1.0 (release candidate)

- Core library: token generator, registry and manifest, exact matcher, decoding passes (JSON, percent, base64, hex) with a decode budget.
- Hook server compatible with `anthropics/honeytokens`, passing its tests unchanged.
- `honeyhook` CLI: `generate` and `verify`.
- Evasion benchmark with a committed scoreboard, speed sweep, five-minute Docker demo.
