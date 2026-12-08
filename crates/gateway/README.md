# honeyhook-gateway

Tower middleware that denies an HTTP request whose body contains a honeytoken. Put it in a Rust gateway in front of any AI provider's API. See the [Axum example](https://github.com/venkyd/honeyhook/blob/main/crates/gateway/examples/axum_gateway.rs).

Part of [honeyhook](https://github.com/venkyd/honeyhook), a tripwire for AI agents: it screens model requests for decoy credentials (honeytokens) and, on a match, can block the request before it reaches the model and send a security alert.

Pre-1.0: the API may change between minor versions. Licence: Apache-2.0.

## Who made the request

An alert can say who and what made a request, when your own front end puts that in request headers. Name the headers on the layer: `actor_header`, `source_application_header`, `session_header`, `model_header`, `agent_header`, `run_header` and `task_header` give the alert's `unmapped.actor_id`, `source_application`, `session_id`, `model`, `agent_id`, `run_id` and `task_id`. `alert_label(key, value)` adds a fixed label to every alert and `alert_label_header(key, header)` one read from a header; both return a `Result`, because a label has rules (a key of 1 to 64 characters from `a-z`, `0-9`, `_`, `.`, `-` that starts with a letter or a digit; at most 16 labels). None is set by default, and the alert is then unchanged.

```rust,ignore
let layer = ScreenLayer::new(matchers, BudgetPolicy::Deny)
    .actor_header(HeaderName::from_static("x-user-id"))
    .agent_header(HeaderName::from_static("x-agent-id"))
    .run_header(HeaderName::from_static("x-run-id"))
    .alert_label("env", "prod")?;
```

A header's value is used only if the request has it once, it is UTF-8 of 1 to 256 bytes without control or invisible format characters, and nothing is found in it; otherwise the member is left out, never cut short. It is screened with the matcher for every tenant and with the request's own, and the values that pass are screened once more joined together: if a token turns up across two of them, the alert carries none. With small decode limits a clean value that looks like base64 or hex (a 48-character hexadecimal trace id, say) can itself exceed the decode budget when it is screened, and is then left out. These headers describe the caller and do not authenticate it: use ones your trusted front end sets or overwrites. The members are specified in the [alert format](https://github.com/venkyd/honeyhook/blob/main/docs/spec/alert-format.md#caller-context).
