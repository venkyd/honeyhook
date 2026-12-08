# honeyhook-server

The hook server: answers Claude Enterprise inference hooks with allow or deny, and denies a request whose transcript contains a honeytoken. Install with `cargo install honeyhook-server`. See the [deployment guide](https://github.com/venkyd/honeyhook/blob/main/docs/CLAUDE.md).

Part of [honeyhook](https://github.com/venkyd/honeyhook), a tripwire for AI agents: it screens model requests for decoy credentials (honeytokens) and, on a match, can block the request before it reaches the model and send a security alert.

Pre-1.0: the API may change between minor versions. Licence: Apache-2.0.
