# honeyhook-enforce

What honeyhook's enforcement points share: loading and reloading the tokens file, the common command-line options, expiry warnings and the deny reply. Most users want one of the enforcement points, not this crate.

Part of [honeyhook](https://github.com/venkyd/honeyhook), a tripwire for AI agents: it screens model requests for decoy credentials (honeytokens) and, on a match, can block the request before it reaches the model and send a security alert.

Pre-1.0: the API may change between minor versions. Licence: Apache-2.0.
