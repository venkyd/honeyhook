# honeyhook-gateway

Tower middleware that denies an HTTP request whose body contains a honeytoken. Put it in a Rust gateway in front of any AI provider's API. See the [Axum example](https://github.com/venkyd/honeyhook/blob/main/crates/gateway/examples/axum_gateway.rs).

Part of [honeyhook](https://github.com/venkyd/honeyhook), a tripwire for AI agents: it screens model requests for decoy credentials (honeytokens) and, on a match, can block the request before it reaches the model and send a security alert.

Pre-1.0: the API may change between minor versions. Licence: Apache-2.0.
