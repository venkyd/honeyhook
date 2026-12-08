# honeyhook-core

The matcher at the centre of honeyhook: a honeytoken generator, a registry loaded from a manifest, a matcher that can undo common encodings, and the verdict. It has no network code and no async runtime, so it can be embedded anywhere.

Part of [honeyhook](https://github.com/venkyd/honeyhook), a tripwire for AI agents: it screens model requests for decoy credentials (honeytokens) and, on a match, can block the request before it reaches the model and send a security alert.

Pre-1.0: the API may change between minor versions. Licence: Apache-2.0.
