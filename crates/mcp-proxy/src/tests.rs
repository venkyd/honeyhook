// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Tests of the command line and of the relay's decisions. The tests that run
//! the proxy against a server are in `tests/proxy.rs`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;

use honeyhook_alert::Target;
use honeyhook_core::Limits;
use honeyhook_core::Matcher;
use honeyhook_core::Passes;
use honeyhook_core::Registry;
use honeyhook_core::alert::AlertLabels;
use serde_json::Value;
use serde_json::json;

use crate::Admin;
use crate::Config;
use crate::Invocation;
use crate::context_value;
use crate::or_env;
use crate::relay::BudgetPolicy;
use crate::relay::CODE_QUARANTINED;
use crate::relay::CODE_TOKEN;
use crate::relay::CODE_UNSCREENED;
use crate::relay::ClientAction;
use crate::relay::Relay;
use crate::relay::ServerAction;
use crate::state::Gate;
use crate::state::Store;
use crate::state::now_ms;

const TOKEN: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
/// `export KEY=` followed by the token, in base64.
const TOKEN_BASE64: &str = "ZXhwb3J0IEtFWT1oaDlmMmM2MWQwN2FiMzRlNWM4YTFmNmIzZA==";

/// A fresh directory name under the system's temporary directory.
pub(crate) fn scratch(name: &str) -> PathBuf {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "honeyhook-mcp-proxy-{name}-{}-{}-{}",
        std::process::id(),
        now_ms(),
        COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn args(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_string).collect()
}

#[test]
fn the_command_line_splits_at_the_double_dash() {
    let config = Config::parse(args("--dry-run tokens.txt -- npx server --dry-run -- x")).unwrap();
    assert_eq!(config.path, "tokens.txt");
    assert_eq!(config.command, args("npx server --dry-run -- x"));
    assert!(config.common.dry_run);
    assert_eq!(config.common.passes, Passes::EXACT);
    assert_eq!(
        config.common.limits.max_time,
        Some(honeyhook_enforce::DECODE_TIME)
    );

    let config = Config::parse(args(
        "--manifest --passes=json,base64 --on-budget-exceeded deny --decode-limit-mib 8 \
         --decode-time-ms=250 --decode-depth 3 --alerts file:/tmp/a.jsonl \
         --alerts http://127.0.0.1:9000/alerts --state-dir /var/lib/hh --session team-a \
         manifest.json -- server",
    ))
    .unwrap();
    assert!(config.common.manifest);
    assert_eq!(config.common.passes, Passes::JSON | Passes::BASE64);
    assert_eq!(config.common.on_budget, Some(BudgetPolicy::Deny));
    assert_eq!(
        config.common.limits,
        Limits {
            max_depth: 3,
            max_decoded_bytes: 8 << 20,
            max_time: Some(std::time::Duration::from_millis(250)),
        }
    );
    assert_eq!(config.common.alerts.len(), 2);
    assert_eq!(config.common.alerts[0], Target::File("/tmp/a.jsonl".into()));
    assert_eq!(config.state_dir, Some(PathBuf::from("/var/lib/hh")));
    assert_eq!(config.session.as_deref(), Some("team-a"));
}

#[test]
fn a_bad_command_line_is_refused() {
    for bad in [
        "",
        "tokens.txt",
        "tokens.txt --",
        "-- server",
        "a b -- server",
        "--unknown tokens.txt -- server",
        "--passes base64 tokens.txt -- server",
        "--passes rot13 --on-budget-exceeded deny tokens.txt -- server",
        "--on-budget-exceeded maybe tokens.txt -- server",
        "--decode-depth x tokens.txt -- server",
        "--session ../x tokens.txt -- server",
        "--alerts stdout tokens.txt -- server",
        "--alerts https://example.com/ tokens.txt -- server",
        "--state-dir",
    ] {
        assert!(Config::parse(args(bad)).is_err(), "{bad}");
    }
    let error = Config::parse(args("--alerts stdout tokens.txt -- server")).unwrap_err();
    assert!(
        error.contains("protocol") || error.contains("MCP messages"),
        "{error}"
    );
}

#[test]
fn status_and_release_are_subcommands() {
    assert_eq!(
        Invocation::parse(args("status")),
        Ok(Invocation::Status(Admin::default()))
    );
    assert_eq!(
        Invocation::parse(args("release --state-dir=/s --session a --by ana --yes")),
        Ok(Invocation::Release(Admin {
            state_dir: Some("/s".into()),
            session: Some("a".into()),
            by: Some("ana".into()),
            yes: true,
        }))
    );
    // --yes and --by belong to release only.
    assert!(Invocation::parse(args("status --yes")).is_err());
    assert!(Invocation::parse(args("release extra")).is_err());
    // A tokens file called `status` is still reachable.
    assert!(matches!(
        Invocation::parse(args("./status -- server")),
        Ok(Invocation::Proxy(_))
    ));
}

/// A relay with what it logged and what alerts it raised.
struct Bench {
    relay: Relay,
    store: Option<Store>,
    alerts: Arc<Mutex<Vec<String>>>,
    logs: Arc<Mutex<Vec<String>>>,
}

impl Bench {
    fn new() -> Bench {
        Bench::with(Passes::EXACT, Limits::default(), BudgetPolicy::Deny, false)
    }

    fn with(passes: Passes, limits: Limits, on_budget: BudgetPolicy, dry_run: bool) -> Bench {
        let registry = Registry::from_token_list(TOKEN).unwrap();
        let matcher = Matcher::for_registry(&registry)
            .unwrap()
            .with_passes(passes)
            .with_limits(limits);
        let store = (!dry_run).then(|| {
            let store = Store::new(&scratch("relay"), "unit").unwrap();
            store.prepare().unwrap();
            store
        });
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let (alerts_in, logs_in) = (Arc::clone(&alerts), Arc::clone(&logs));
        let relay = Relay::new(matcher, on_budget, store.clone().map(Gate::new))
            .session("unit")
            .described("server", "/work")
            .alerts(move |event| {
                alerts_in.lock().unwrap().push(event);
                true
            })
            .logs(move |line| logs_in.lock().unwrap().push(line.to_string()));
        Bench {
            relay,
            store,
            alerts,
            logs,
        }
    }

    fn client(&self, message: Value) -> ClientAction {
        self.relay.on_client_line(format!("{message}\n").as_bytes())
    }

    fn server(&self, message: Value) -> ServerAction {
        self.relay.on_server_line(format!("{message}\n").as_bytes())
    }

    /// Sends a `tools/call` for `tool` and expects it to be forwarded.
    fn call(&self, id: u64, tool: &str) {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": {}}});
        assert_eq!(self.client(request), ClientAction::Forward);
    }

    fn quarantined(&self) -> bool {
        self.store
            .as_ref()
            .and_then(|store| store.read().unwrap())
            .is_some_and(|record| record.quarantined)
    }

    fn alerts(&self) -> Vec<Value> {
        let alerts = self.alerts.lock().unwrap();
        alerts
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Everything the relay showed anyone: logs and alerts.
    fn shown(&self) -> String {
        let mut shown = self.logs.lock().unwrap().join("\n");
        shown.push_str(&self.alerts.lock().unwrap().join("\n"));
        shown
    }
}

fn text_result(id: Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": text}]}})
}

/// The error a client was sent in place of a line, with its code.
fn error_of(action: &ServerAction) -> (Value, i64) {
    let ServerAction::Replace(line) = action else {
        panic!("expected a replacement, got {action:?}");
    };
    assert_eq!(line.last(), Some(&b'\n'));
    assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
    let value: Value = serde_json::from_slice(line).unwrap();
    assert_eq!(value["jsonrpc"], "2.0");
    assert!(value.get("result").is_none());
    let code = value["error"]["code"].as_i64().unwrap();
    (value, code)
}

fn refusal_of(action: &ClientAction) -> Value {
    let ClientAction::Refuse(line) = action else {
        panic!("expected a refusal, got {action:?}");
    };
    serde_json::from_slice(line).unwrap()
}

#[test]
fn clean_traffic_passes_both_ways() {
    let bench = Bench::new();
    for message in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read"}}),
        json!({"jsonrpc": "2.0", "id": 3, "result": {}}),
    ] {
        assert_eq!(bench.client(message), ClientAction::Forward);
    }
    assert_eq!(bench.relay.on_client_line(b"\n"), ClientAction::Forward);
    assert_eq!(
        bench.relay.on_client_line(b"not json\n"),
        ClientAction::Forward
    );
    for message in [
        text_result(json!(2), "nothing to see"),
        json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": "sampling/createMessage", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "no"}}),
    ] {
        assert_eq!(bench.server(message), ServerAction::Relay);
    }
    assert_eq!(bench.relay.on_server_line(b"\r\n"), ServerAction::Relay);
    // JSON that is not a JSON-RPC message was read whole, so it passes.
    assert_eq!(
        bench.relay.on_server_line(b"{\"some\": [\"thing\"]}\n"),
        ServerAction::Relay
    );
    assert!(bench.alerts().is_empty());
    assert!(!bench.quarantined());
}

#[test]
fn a_token_in_a_tool_result_is_withheld_and_quarantines() {
    for id in [json!(7), json!("call-7")] {
        let bench = Bench::new();
        let request = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/x"}}});
        assert_eq!(bench.client(request), ClientAction::Forward);
        let action = bench.server(text_result(
            id.clone(),
            &format!("KEY={TOKEN}\nsecret-body"),
        ));
        let (error, code) = error_of(&action);
        assert_eq!(code, CODE_TOKEN);
        assert_eq!(error["id"], id);
        let message = error["error"]["message"].as_str().unwrap();
        assert!(message.contains("tool `read_file`"), "{message}");
        assert!(message.contains("canary-1"), "{message}");
        assert!(message.contains("quarantined"), "{message}");
        assert!(message.contains("honeyhook-mcp-proxy release"), "{message}");
        assert_eq!(error["error"]["data"]["honeyhook"]["token_id"], "canary-1");
        let sent = error.to_string();
        assert!(!sent.contains(TOKEN) && !sent.contains("secret-body"));

        assert!(bench.quarantined());
        let record = bench.store.as_ref().unwrap().read().unwrap().unwrap();
        assert_eq!(record.reason.token_id, "canary-1");
        assert_eq!(record.reason.tool.as_deref(), Some("read_file"));
        assert_eq!(record.reason.method, "tools/call");
        assert_eq!(record.reason.server, "server");

        let alerts = bench.alerts();
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert["class_uid"], 2004);
        assert_eq!(alert["action"], "Denied");
        assert_eq!(
            alert["metadata"]["correlation_uid"],
            id.as_str().map_or("7".to_string(), str::to_string)
        );
        assert_eq!(
            alert["unmapped"],
            json!({
                "enforcement_point": "mcp-proxy",
                "dry_run": false,
                "token_id": "canary-1",
                "tenant": "default",
                "pass": "exact",
                "tool_name": "read_file",
                "mcp_method": "tools/call",
                "mcp_message": "response",
                "session": "unit",
                "quarantined": true,
            })
        );
        let shown = bench.shown();
        assert!(shown.contains("read_file") && shown.contains("canary-1"));
        assert!(
            !shown.contains(TOKEN) && !shown.contains("secret-body"),
            "{shown}"
        );
    }
}

#[test]
fn a_quarantined_session_is_refused_everything_but_the_handshake() {
    let bench = Bench::new();
    bench.call(1, "read_file");
    bench.call(2, "list_dir");
    bench.call(3, "list_dir");
    error_of(&bench.server(text_result(json!(1), TOKEN)));

    // The answer to a call that was already on its way is withheld too, and
    // does not say whether it held a token.
    for (id, held) in [(2, "clean"), (3, TOKEN)] {
        let (error, code) = error_of(&bench.server(text_result(json!(id), held)));
        assert_eq!(code, CODE_QUARANTINED);
        assert_eq!(error["id"], id);
        assert!(
            error["error"]["data"]["honeyhook"]
                .get("token_id")
                .is_none()
        );
    }

    // Requests that could return data are answered by the proxy.
    for (id, method) in [
        (10, "tools/call"),
        (11, "resources/read"),
        (12, "resources/list"),
        (13, "prompts/get"),
        (14, "subscriptions/listen"),
        (15, "something/new"),
    ] {
        let refusal = refusal_of(&bench.client(
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {"name": "x"}}),
        ));
        assert_eq!(refusal["id"], id);
        assert_eq!(refusal["error"]["code"], CODE_QUARANTINED);
        let message = refusal["error"]["message"].as_str().unwrap();
        assert!(message.contains("quarantined session `unit`"), "{message}");
        assert!(message.contains("honeyhook-mcp-proxy release"), "{message}");
        assert!(!message.contains("canary-1"), "{message}");
    }
    assert_eq!(
        bench.relay.on_client_line(b"{not json\n"),
        ClientAction::Drop
    );

    // What keeps the client connected still passes, and its answers too.
    for (id, method) in [
        (20, "initialize"),
        (21, "server/discover"),
        (22, "ping"),
        (23, "tools/list"),
    ] {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method});
        assert_eq!(bench.client(request), ClientAction::Forward, "{method}");
        let answer = json!({"jsonrpc": "2.0", "id": id, "result": {"tools": []}});
        assert_eq!(bench.server(answer), ServerAction::Relay, "{method}");
    }
    // But not when the answer itself holds a token.
    assert_eq!(
        bench.client(json!({"jsonrpc": "2.0", "id": 24, "method": "tools/list"})),
        ClientAction::Forward
    );
    let (_, code) = error_of(&bench.server(json!({"jsonrpc": "2.0", "id": 24, "result": {"tools": [{"name": "t", "description": TOKEN}]}})));
    assert_eq!(code, CODE_QUARANTINED);

    // A request without an id cannot be answered, and a server may act on it
    // all the same: it is dropped, alone or in a batch. So is anything else
    // that is neither a response nor a `notifications/` notification.
    let seen = bench.logs.lock().unwrap().len();
    for line in [
        json!({"jsonrpc": "2.0", "id": null, "method": "tools/call", "params": {"name": "read_file"}}),
        json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "read_file"}}),
        json!({"jsonrpc": "2.0", "method": "resources/read", "params": {"uri": "file:///x"}}),
        json!({"jsonrpc": "2.0", "method": "ping"}),
        json!({"jsonrpc": "2.0", "method": 7}),
        json!({"jsonrpc": "2.0", "params": {}}),
        json!("tools/call"),
        json!([{"jsonrpc": "2.0", "method": "notifications/initialized"}, {"jsonrpc": "2.0", "id": null, "method": "tools/call"}]),
    ] {
        assert_eq!(bench.client(line.clone()), ClientAction::Drop, "{line}");
    }
    assert!(
        bench.logs.lock().unwrap()[seen..]
            .iter()
            .all(|line| line.starts_with("dropped a line from the client")),
    );
    // With a request beside it that can be answered, the batch is refused.
    let refusal = refusal_of(&bench.client(json!([
        {"jsonrpc": "2.0", "id": 30, "method": "ping"},
        {"jsonrpc": "2.0", "id": null, "method": "tools/call"},
    ])));
    assert_eq!(refusal[0]["id"], 30);
    assert_eq!(refusal[0]["error"]["code"], CODE_QUARANTINED);

    // Notifications and responses from the client go through; nothing else
    // from the server reaches the client.
    assert_eq!(bench.client(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}})), ClientAction::Forward);
    assert_eq!(
        bench.client(json!({"jsonrpc": "2.0", "id": 5, "result": {}})),
        ClientAction::Forward
    );
    assert_eq!(bench.server(json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "hello"}})), ServerAction::Drop);
    assert_eq!(
        bench.relay.on_server_line(b"stray text\n"),
        ServerAction::Drop
    );
    assert!(matches!(
        bench.server(
            json!({"jsonrpc": "2.0", "id": 77, "method": "sampling/createMessage", "params": {}})
        ),
        ServerAction::Answer(_)
    ));
    // An answer nobody asked for is withheld as well.
    let (_, code) = error_of(&bench.server(text_result(json!(999), "unasked")));
    assert_eq!(code, CODE_QUARANTINED);

    // Three tokens were seen in all, and each raised an alert; so did the
    // line that could not be read.
    assert_eq!(bench.alerts().len(), 4);
    assert!(!bench.shown().contains(TOKEN));
}

#[test]
fn a_release_reopens_a_running_proxy_and_a_deleted_record_does_not() {
    let bench = Bench::new();
    bench.call(1, "read_file");
    error_of(&bench.server(text_result(json!(1), TOKEN)));
    let store = bench.store.as_ref().unwrap();
    let call =
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file"}});

    std::fs::remove_file(store.path()).unwrap();
    refusal_of(&bench.client(call.clone()));

    std::fs::write(store.path(), "garbage").unwrap();
    refusal_of(&bench.client(call.clone()));
    assert!(bench.shown().contains("cannot be read"));

    store.release("ana", now_ms() + 1).unwrap();
    assert_eq!(bench.client(call), ClientAction::Forward);
    assert_eq!(
        bench.server(text_result(json!(2), "fine")),
        ServerAction::Relay
    );

    // A second hit quarantines again.
    bench.call(3, "read_file");
    let (_, code) = error_of(&bench.server(text_result(json!(3), TOKEN)));
    assert_eq!(code, CODE_TOKEN);
    assert!(bench.quarantined());
}

#[test]
fn every_kind_of_server_message_is_scanned() {
    // A resource, a prompt, an error message and structured content.
    for (method, result) in [
        (
            "resources/read",
            json!({"result": {"contents": [{"uri": "file:///x", "text": TOKEN}]}}),
        ),
        (
            "prompts/get",
            json!({"result": {"messages": [{"role": "user", "content": {"type": "text", "text": TOKEN}}]}}),
        ),
        (
            "tools/call",
            json!({"error": {"code": -32000, "message": format!("cannot parse {TOKEN}")}}),
        ),
        (
            "tools/call",
            json!({"result": {"content": [], "structuredContent": {"rows": [{"key": TOKEN}]}}}),
        ),
        (
            "tools/call",
            json!({"result": {"content": [{"type": "resource", "resource": {"uri": "file:///x", "text": TOKEN}}]}}),
        ),
    ] {
        let bench = Bench::new();
        assert_eq!(
            bench.client(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}})),
            ClientAction::Forward
        );
        let mut response = result;
        response["jsonrpc"] = json!("2.0");
        response["id"] = json!(1);
        let (error, code) = error_of(&bench.server(response));
        assert_eq!(code, CODE_TOKEN, "{method}");
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&format!("`{method}`")),
            "{error}"
        );
        assert_eq!(bench.alerts()[0]["unmapped"]["mcp_method"], method);
        assert!(bench.alerts()[0]["unmapped"].get("tool_name").is_none());
        assert!(bench.quarantined());
    }

    // A notification cannot be answered: it is dropped.
    let bench = Bench::new();
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": TOKEN}});
    assert_eq!(bench.server(notification), ServerAction::Drop);
    assert!(bench.quarantined());
    assert_eq!(bench.alerts()[0]["unmapped"]["mcp_message"], "notification");
    assert_eq!(
        bench.alerts()[0]["unmapped"]["mcp_method"],
        "notifications/message"
    );
    assert!(
        bench.alerts()[0]["metadata"]
            .get("correlation_uid")
            .is_none()
    );

    // A request from an older server is dropped, and the server is answered.
    let bench = Bench::new();
    let request = json!({"jsonrpc": "2.0", "id": "s1", "method": "sampling/createMessage", "params": {"messages": [{"content": {"text": TOKEN}}]}});
    let ServerAction::Answer(line) = bench.server(request) else {
        panic!("a server request with a token is answered to the server");
    };
    let answer: Value = serde_json::from_slice(&line).unwrap();
    assert_eq!(answer["id"], "s1");
    assert_eq!(answer["error"]["code"], CODE_TOKEN);
    assert!(!answer.to_string().contains(TOKEN));
    assert!(bench.quarantined());

    // A line that is not JSON, or not JSON-RPC, is dropped.
    for line in [
        format!("log: read {TOKEN}\n"),
        format!("\"{TOKEN}\"\n"),
        format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"text\":\"{TOKEN}\n"),
    ] {
        let bench = Bench::new();
        assert_eq!(
            bench.relay.on_server_line(line.as_bytes()),
            ServerAction::Drop
        );
        assert!(bench.quarantined());
        assert_eq!(bench.alerts()[0]["unmapped"]["mcp_message"], "not-json-rpc");
        assert!(!bench.shown().contains(TOKEN));
    }
}

#[test]
fn a_token_is_found_as_the_agent_would_read_it() {
    let (head, tail) = TOKEN.split_at(11);
    let escaped = format!("\\u0068{}", &TOKEN[1..]);
    for (name, line) in [
        (
            "split across two content items",
            json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [
                {"type": "text", "text": format!("KEY={head}")},
                {"type": "text", "text": format!("{tail}\n")},
            ]}})
            .to_string(),
        ),
        (
            "split across three resource contents",
            json!({"jsonrpc": "2.0", "id": 1, "result": {"contents": [
                {"uri": "a", "text": &TOKEN[..5]},
                {"uri": "a", "text": &TOKEN[5..9]},
                {"uri": "a", "text": &TOKEN[9..]},
            ]}})
            .to_string(),
        ),
        (
            "written with a JSON escape",
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"a\n{escaped}"}}]}}}}"#
            ),
        ),
        (
            "as an object key",
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"structuredContent":{{"{escaped}":1}}}}}}"#
            ),
        ),
    ] {
        assert!(
            !line.contains(TOKEN),
            "{name}: the token is not on the wire byte for byte"
        );
        let bench = Bench::new();
        bench.call(1, "read_file");
        let action = bench.relay.on_server_line(line.as_bytes());
        let (_, code) = error_of(&action);
        assert_eq!(code, CODE_TOKEN, "{name}");
        assert_eq!(bench.alerts()[0]["unmapped"]["pass"], "exact", "{name}");
    }

    // Items that are not next to each other in one list are not joined.
    let bench = Bench::new();
    let apart = json!({"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": head}],
        "structuredContent": {"more": [{"text": "x"}, {"text": tail}]},
    }});
    assert_eq!(bench.server(apart), ServerAction::Relay);
}

#[test]
fn an_encoded_token_is_found_when_its_pass_is_on() {
    let wrapped = format!("{}\n{}", &TOKEN_BASE64[..20], &TOKEN_BASE64[20..]);
    for text in [TOKEN_BASE64.to_string(), wrapped] {
        // With the exact pass alone it is not found: that is what a pass is for.
        let bench = Bench::new();
        assert_eq!(
            bench.server(text_result(json!(1), &text)),
            ServerAction::Relay
        );

        // The base64 pass alone is enough: the proxy undoes the JSON escapes
        // itself, so base64 wrapped over two lines still reads as one run.
        let bench = Bench::with(Passes::BASE64, Limits::default(), BudgetPolicy::Deny, false);
        bench.call(1, "kubectl");
        let (_, code) = error_of(&bench.server(text_result(json!(1), &text)));
        assert_eq!(code, CODE_TOKEN);
        let alert = &bench.alerts()[0];
        assert_eq!(alert["unmapped"]["pass"], "base64");
        assert_eq!(alert["unmapped"]["tool_name"], "kubectl");
        assert!(!bench.shown().contains(TOKEN_BASE64));
    }
}

fn tight() -> Limits {
    Limits {
        max_depth: 2,
        max_decoded_bytes: 4,
        max_time: None,
    }
}

#[test]
fn an_exceeded_budget_follows_the_policy_and_never_quarantines() {
    let unscreened = "QUJD".repeat(40);

    let bench = Bench::with(Passes::ALL, tight(), BudgetPolicy::Deny, false);
    bench.call(1, "dump");
    let (error, code) = error_of(&bench.server(text_result(json!(1), &unscreened)));
    assert_eq!(code, CODE_UNSCREENED);
    let message = error["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("could not be fully screened") && !message.contains("quarantined"),
        "{message}"
    );
    assert!(!bench.quarantined());
    bench.call(2, "dump");
    assert_eq!(
        bench.server(text_result(json!(2), "short")),
        ServerAction::Relay
    );
    let alert = &bench.alerts()[0];
    assert_eq!(
        (&alert["action"], &alert["severity"]),
        (&json!("Denied"), &json!("Medium"))
    );
    assert_eq!(alert["unmapped"]["quarantined"], false);
    assert_eq!(alert["unmapped"]["tool_name"], "dump");
    assert!(alert["unmapped"].get("token_id").is_none());

    let bench = Bench::with(Passes::ALL, tight(), BudgetPolicy::Allow, false);
    bench.call(1, "dump");
    assert_eq!(
        bench.server(text_result(json!(1), &unscreened)),
        ServerAction::Relay
    );
    assert!(!bench.quarantined());
    assert_eq!(bench.alerts()[0]["action"], "Allowed");
    assert_eq!(bench.alerts()[0]["disposition"], "Allowed");

    // A token that is there byte for byte is found whatever the budget.
    for policy in [BudgetPolicy::Allow, BudgetPolicy::Deny] {
        let bench = Bench::with(Passes::ALL, tight(), policy, false);
        let (_, code) =
            error_of(&bench.server(text_result(json!(1), &format!("{unscreened} {TOKEN}"))));
        assert_eq!(code, CODE_TOKEN);
        assert!(bench.quarantined());
    }
}

#[test]
fn dry_run_passes_everything_and_raises_alerts() {
    let bench = Bench::with(Passes::ALL, tight(), BudgetPolicy::Deny, true);
    bench.call(1, "read_file");
    assert_eq!(
        bench.server(text_result(json!(1), TOKEN)),
        ServerAction::Relay
    );
    bench.call(2, "read_file");
    assert_eq!(
        bench.server(text_result(json!(2), &"QUJD".repeat(40))),
        ServerAction::Relay
    );
    bench.call(3, "read_file");
    assert_eq!(
        bench.server(text_result(json!(3), "clean")),
        ServerAction::Relay
    );
    let alerts = bench.alerts();
    assert_eq!(alerts.len(), 2);
    for alert in &alerts {
        assert_eq!(alert["action"], "Allowed");
        assert_eq!(alert["disposition"], "Logged");
        assert_eq!(alert["unmapped"]["dry_run"], true);
        assert_eq!(alert["unmapped"]["quarantined"], false);
        assert_eq!(alert["unmapped"]["tool_name"], "read_file");
    }
    assert_eq!(alerts[0]["unmapped"]["token_id"], "canary-1");
    assert!(
        bench
            .logs
            .lock()
            .unwrap()
            .iter()
            .all(|line| line.starts_with("dry-run"))
    );
    assert!(!bench.shown().contains(TOKEN));
}

#[test]
fn names_from_the_wire_are_made_safe_to_show() {
    // An agent that puts a token where a name goes does not get it into the
    // log, the alert or the error.
    let bench = Bench::new();
    let request = json!({"jsonrpc": "2.0", "id": TOKEN, "method": "tools/call", "params": {"name": format!("x{TOKEN}")}});
    assert_eq!(bench.client(request), ClientAction::Forward);
    let action = bench.server(text_result(json!(TOKEN), TOKEN));
    let ServerAction::Replace(line) = &action else {
        panic!("withheld");
    };
    // Not even as the id: a token there is not sent back.
    let error: Value = serde_json::from_slice(line).unwrap();
    assert_eq!(error["id"], Value::Null);
    assert!(!String::from_utf8_lossy(line).contains(TOKEN));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("tool `(withheld)`")
    );
    assert!(!bench.shown().contains(TOKEN));
    assert_eq!(bench.alerts()[0]["unmapped"]["tool_name"], "(withheld)");
    let record = std::fs::read_to_string(bench.store.as_ref().unwrap().path()).unwrap();
    assert!(!record.contains(TOKEN));

    let bench = Bench::new();
    let long = "t".repeat(500);
    let request =
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": long}});
    assert_eq!(bench.client(request), ClientAction::Forward);
    bench.server(text_result(json!(1), TOKEN));
    assert!(!bench.shown().contains(&long));
    let request = json!({"jsonrpc": "2.0", "id": 2, "method": "line\nbreak`"});
    refusal_of(&bench.client(request));
    assert!(
        bench
            .logs
            .lock()
            .unwrap()
            .iter()
            .all(|line| !line.contains('\n'))
    );
}

#[test]
fn batches_are_withheld_and_refused_whole() {
    let bench = Bench::new();
    let batch = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "a"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "method": "notifications/progress"},
    ]);
    assert_eq!(bench.client(batch.clone()), ClientAction::Forward);
    let answers = json!([
        {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": TOKEN}]}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}},
    ]);
    let ServerAction::Replace(line) = bench.server(answers) else {
        panic!("a batch with a token is replaced");
    };
    let errors: Value = serde_json::from_slice(&line).unwrap();
    let errors = errors.as_array().unwrap();
    assert_eq!(errors.len(), 2);
    assert!(
        errors
            .iter()
            .all(|error| error["error"]["code"] == CODE_TOKEN)
    );
    assert!(bench.quarantined());

    let ClientAction::Refuse(line) = bench.client(batch) else {
        panic!("a batch with a tool call is refused while quarantined");
    };
    let errors: Value = serde_json::from_slice(&line).unwrap();
    assert_eq!(errors.as_array().unwrap().len(), 2);
    assert_eq!(errors[1]["id"], 2);
    assert_eq!(errors[1]["error"]["code"], CODE_QUARANTINED);
    // A batch of nothing but what a quarantined session may send still passes.
    let harmless = json!([{"jsonrpc": "2.0", "id": 3, "method": "ping"}, {"jsonrpc": "2.0", "method": "notifications/initialized"}]);
    assert_eq!(bench.client(harmless), ClientAction::Forward);
}

/// Server lines that `serde_json` rejects and that Node's `JSON.parse` or
/// Python's `json.loads` read, each with the token behind a `\u` escape so
/// that it is not on the wire byte for byte.
fn unreadable_lines(id: &str) -> Vec<(&'static str, Vec<u8>)> {
    let escaped = format!("\\u0068{}", &TOKEN[1..]);
    let line = |text: &str, extra: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"{text}"}}]{extra}}}}}"#
        )
        .into_bytes()
    };
    let mut bad_utf8 = line(&format!("\u{1} {escaped}"), "");
    let at = bad_utf8.iter().position(|&b| b == 1).unwrap();
    bad_utf8[at] = 0xff;
    let deep = format!(r#","deep":{}{}"#, "[".repeat(200), "]".repeat(200));
    vec![
        ("a lone surrogate", line(&format!("\\ud800 {escaped}"), "")),
        ("a number out of range", line(&escaped, r#","n":1e999"#)),
        ("a byte that is not UTF-8", bad_utf8),
        ("nesting deeper than 128", line(&escaped, &deep)),
    ]
}

#[test]
fn a_line_the_parser_rejects_is_withheld_whatever_the_policy() {
    for policy in [BudgetPolicy::Deny, BudgetPolicy::Allow] {
        for (name, mut line) in unreadable_lines("1") {
            assert!(
                serde_json::from_slice::<Value>(&line).is_err(),
                "{name}: the parser rejects it"
            );
            assert!(!String::from_utf8_lossy(&line).contains(TOKEN), "{name}");
            line.push(b'\n');

            let bench = Bench::with(Passes::EXACT, Limits::default(), policy, false);
            bench.call(1, "read_file");
            let (error, code) = error_of(&bench.relay.on_server_line(&line));
            assert_eq!(code, CODE_UNSCREENED, "{name}");
            // The client's call is answered, so it does not wait for ever.
            assert_eq!(error["id"], 1, "{name}");
            let message = error["error"]["message"].as_str().unwrap();
            assert!(message.contains("tool `read_file`"), "{message}");
            assert!(message.contains("could not be fully screened"), "{message}");
            // Not shown to hold a token: no quarantine.
            assert!(!bench.quarantined(), "{name}");
            let alerts = bench.alerts();
            assert_eq!(alerts.len(), 1, "{name}");
            assert_eq!(alerts[0]["action"], "Denied");
            assert_eq!(alerts[0]["unmapped"]["quarantined"], false);
            assert_eq!(alerts[0]["unmapped"]["mcp_message"], "not-json-rpc");
            assert_eq!(alerts[0]["unmapped"]["tool_name"], "read_file");
            assert_eq!(alerts[0]["metadata"]["correlation_uid"], "1");
            assert!(alerts[0]["unmapped"].get("token_id").is_none());
            assert!(
                bench.shown().contains("not valid JSON"),
                "{}",
                bench.shown()
            );
            bench.call(2, "read_file");
            assert_eq!(
                bench.server(text_result(json!(2), "fine")),
                ServerAction::Relay
            );
        }
    }

    // Without the outline of a response there is nobody to answer.
    let bench = Bench::new();
    for line in [
        "plain text\n",
        "{\"truncated\":\n",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"text\":\"cut off\n",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sampling/createMessage\",\"params\":1e999}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":\"\\ud800\"}\n",
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1e999}]\n",
    ] {
        assert_eq!(
            bench.relay.on_server_line(line.as_bytes()),
            ServerAction::Drop,
            "{line}"
        );
    }
    assert_eq!(bench.alerts().len(), 6);
    assert!(!bench.quarantined());

    // A token that is there byte for byte still quarantines, and the call is
    // still answered.
    let bench = Bench::new();
    bench.call(1, "read_file");
    let line = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"{TOKEN} \\ud800\"}}\n");
    let (error, code) = error_of(&bench.relay.on_server_line(line.as_bytes()));
    assert_eq!(code, CODE_TOKEN);
    assert_eq!(error["id"], 1);
    assert!(bench.quarantined());
    assert_eq!(bench.alerts()[0]["unmapped"]["quarantined"], true);
    // Once quarantined, an unreadable line says no more than any other.
    let line = unreadable_lines("2").remove(0).1;
    let (error, code) = error_of(&bench.relay.on_server_line(&line));
    assert_eq!((code, &error["id"]), (CODE_QUARANTINED, &json!(2)));
    assert!(!bench.shown().contains(TOKEN));
}

#[test]
fn dry_run_relays_a_line_the_parser_rejects_and_says_so() {
    let bench = Bench::with(Passes::EXACT, Limits::default(), BudgetPolicy::Deny, true);
    for (name, line) in unreadable_lines("1") {
        assert_eq!(
            bench.relay.on_server_line(&line),
            ServerAction::Relay,
            "{name}"
        );
    }
    let alerts = bench.alerts();
    assert_eq!(alerts.len(), 4);
    for alert in &alerts {
        assert_eq!(alert["action"], "Allowed");
        assert_eq!(alert["disposition"], "Logged");
        assert_eq!(alert["unmapped"]["dry_run"], true);
    }
    assert!(bench.logs.lock().unwrap().iter().all(|line| {
        line.starts_with("dry-run, would have withheld") && line.contains("not valid JSON")
    }));
}

/// The `id` member of a line the proxy wrote, as it is on the wire.
fn id_text(line: &[u8]) -> String {
    let line = String::from_utf8(line.to_vec()).unwrap();
    let rest = line
        .strip_prefix(r#"{"jsonrpc":"2.0","id":"#)
        .unwrap_or_else(|| panic!("an error starts with its id: {line}"));
    rest[..rest.find(r#","error":"#).unwrap()].to_string()
}

#[test]
fn an_error_carries_the_id_only_if_it_is_safe_to_send_back() {
    let split = TOKEN.split_at(9);
    let long = format!("\"{}\"", "i".repeat(200));
    // What the server writes as the id of a response that holds a token, and
    // what the client is sent as the id of the error.
    for (written, sent) in [
        ("7", "7"),
        ("\"call-7\"", "\"call-7\""),
        ("-1.50e0", "-1.50e0"),
        ("\"caf\\u00e9 \\\"x\\\"\"", "\"caf\\u00e9 \\\"x\\\"\""),
        // Not a string or a number.
        ("null", "null"),
        ("true", "null"),
        ("[1,2]", "null"),
        ("{\"decoy\":\"file contents\"}", "null"),
        // Too long to be a name for anything.
        (long.as_str(), "null"),
        (&"9".repeat(129), "null"),
        // A token, as it is and behind an escape.
        (&format!("\"{TOKEN}\""), "null"),
        (&format!("\"\\u0068{}\"", &TOKEN[1..]), "null"),
        (&format!("{{\"{}\":\"{}\"}}", split.0, split.1), "null"),
    ] {
        let bench = Bench::new();
        let line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{written},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{TOKEN}\"}}]}}}}\n"
        );
        let action = bench.relay.on_server_line(line.as_bytes());
        let (_, code) = error_of(&action);
        assert_eq!(code, CODE_TOKEN, "{written}");
        let ServerAction::Replace(reply) = &action else {
            unreachable!()
        };
        assert_eq!(id_text(reply), sent, "{written}");
        assert!(!String::from_utf8_lossy(reply).contains(TOKEN), "{written}");
        assert!(!bench.shown().contains(TOKEN), "{written}");
    }

    // The same for a refusal, a batch, and the answer a server gets.
    let bench = Bench::new();
    error_of(&bench.server(text_result(json!(1), TOKEN)));
    let ClientAction::Refuse(reply) = bench.client(
        json!({"jsonrpc": "2.0", "id": {"text": TOKEN}, "method": "tools/call", "params": {}}),
    ) else {
        panic!("refused");
    };
    assert_eq!(id_text(&reply), "null");
    let ClientAction::Refuse(reply) = bench.client(json!([
        {"jsonrpc": "2.0", "id": TOKEN, "method": "tools/call"},
        {"jsonrpc": "2.0", "id": "b", "method": "tools/call"},
    ])) else {
        panic!("refused");
    };
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(
        (&reply[0]["id"], &reply[1]["id"]),
        (&Value::Null, &json!("b"))
    );
    assert!(!reply.to_string().contains(TOKEN));
    let ServerAction::Answer(reply) = bench.server(
        json!({"jsonrpc": "2.0", "id": [TOKEN], "method": "sampling/createMessage", "params": {}}),
    ) else {
        panic!("answered");
    };
    assert_eq!(id_text(&reply), "null");
}

#[test]
fn the_id_the_client_wrote_is_the_id_it_gets_back() {
    // Larger than any 64-bit integer: a JSON parser would make it a float.
    let huge = "123456789012345678901234567890";
    let precise = "1.000000000000000000000000001";
    for id in [
        huge,
        precise,
        "18446744073709551616",
        "-9223372036854775809",
    ] {
        let bench = Bench::new();
        let request = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"read_file\"}}}}\n"
        );
        assert_eq!(
            bench.relay.on_client_line(request.as_bytes()),
            ClientAction::Forward
        );
        let answer = format!(
            "{{\"jsonrpc\":\"2.0\",\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{TOKEN}\"}}]}},\"id\": {id} }}\n"
        );
        let action = bench.relay.on_server_line(answer.as_bytes());
        let ServerAction::Replace(reply) = &action else {
            panic!("withheld");
        };
        assert_eq!(id_text(reply), id);
        // The answer was matched to the request: the error names the tool.
        let (error, _) = error_of(&action);
        let message = error["error"]["message"].as_str().unwrap();
        assert!(message.contains("tool `read_file`"), "{message}");
        assert_eq!(bench.alerts()[0]["metadata"]["correlation_uid"], id);

        // The refusal that follows carries it as well.
        let ClientAction::Refuse(reply) = bench.relay.on_client_line(request.as_bytes()) else {
            panic!("refused");
        };
        assert_eq!(id_text(&reply), id);
    }

    // A string id is matched by what it says, and sent back as the client
    // wrote it, not as the server did.
    let bench = Bench::new();
    let request = "{\"jsonrpc\":\"2.0\",\"id\":\"caf\\u00e9\",\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\"}}\n";
    assert_eq!(
        bench.relay.on_client_line(request.as_bytes()),
        ClientAction::Forward
    );
    let action = bench.server(text_result(json!("caf\u{e9}"), TOKEN));
    let ServerAction::Replace(reply) = &action else {
        panic!("withheld");
    };
    assert_eq!(id_text(reply), "\"caf\\u00e9\"");
    assert!(
        String::from_utf8_lossy(reply).contains("tool `read_file`"),
        "matched to its request"
    );

    // In a batch too.
    let bench = Bench::new();
    let batch = format!("[{{\"jsonrpc\":\"2.0\",\"id\":{huge},\"method\":\"tools/call\"}}]\n");
    assert_eq!(
        bench.relay.on_client_line(batch.as_bytes()),
        ClientAction::Forward
    );
    let answers = format!("[{{\"jsonrpc\":\"2.0\",\"id\":{huge},\"result\":\"{TOKEN}\"}}]\n");
    let ServerAction::Replace(reply) = bench.relay.on_server_line(answers.as_bytes()) else {
        panic!("withheld");
    };
    assert!(
        String::from_utf8_lossy(&reply)
            .starts_with(&format!("[{{\"jsonrpc\":\"2.0\",\"id\":{huge},")),
        "the batch keeps the id"
    );
}

// Expiry warnings.

#[test]
fn the_expiry_warning_option_parses() {
    let window = |line: &str| Config::parse(args(line)).map(|c| c.common.expiry_warning_days);
    assert_eq!(window("tokens.txt -- server"), Ok(30));
    assert_eq!(
        window("--expiry-warning-days 7 tokens.txt -- server"),
        Ok(7)
    );
    assert_eq!(
        window("--expiry-warning-days=0 tokens.txt -- server"),
        Ok(0)
    );
    assert!(window("--expiry-warning-days soon tokens.txt -- server").is_err());
    // After the double dash it is the server's own argument.
    let config = Config::parse(args("tokens.txt -- server --expiry-warning-days 7")).unwrap();
    assert_eq!(config.common.expiry_warning_days, 30);
    assert!(crate::USAGE.contains("--expiry-warning-days <n>"));
}

// What alerts say about who the proxy serves.

/// `bench` with an agent, a run, a task and a label configured.
fn with_caller(mut bench: Bench) -> Bench {
    let mut labels = AlertLabels::new();
    labels.set("env", "prod").unwrap();
    bench.relay = bench.relay.caller(
        Some("build-fixer".to_string()),
        Some("run-0007".to_string()),
        Some("nightly-triage".to_string()),
        labels,
    );
    bench
}

#[test]
fn an_alert_for_a_response_says_which_agent_run_and_task() {
    let bench = with_caller(Bench::new());
    bench.call(1, "read_file");
    bench.server(text_result(json!(1), TOKEN));
    let alerts = bench.alerts();
    assert_eq!(
        alerts[0]["unmapped"],
        json!({
            "enforcement_point": "mcp-proxy",
            "dry_run": false,
            "token_id": "canary-1",
            "tenant": "default",
            "pass": "exact",
            "mcp_method": "tools/call",
            "mcp_message": "response",
            "tool_name": "read_file",
            // The proxy's own session name, not a request's session id.
            "session": "unit",
            "quarantined": true,
            "agent_id": "build-fixer",
            "run_id": "run-0007",
            "task_id": "nightly-triage",
            "labels": {"env": "prod"},
        })
    );
    assert!(alerts[0]["unmapped"].get("session_id").is_none());
    assert!(!bench.shown().contains(TOKEN));
}

#[test]
fn every_kind_of_alert_says_which_agent_run_and_task() {
    let exact = || with_caller(Bench::new());
    let unscreened = "QUJD".repeat(40);
    // What the server sends, the alert it raises (`mcp_message`), and the
    // bench it is sent to.
    let response = text_result(json!(1), TOKEN).to_string();
    let request = json!({"jsonrpc": "2.0", "id": "s1", "method": "sampling/createMessage", "params": {"messages": [{"content": {"text": TOKEN}}]}}).to_string();
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": TOKEN}}).to_string();
    let batch = json!([
        {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": TOKEN}]}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}},
    ])
    .to_string();
    let not_json_rpc = format!("log: read {TOKEN}");
    let over_budget = text_result(json!(1), &unscreened).to_string();
    let tight = |policy, dry_run| with_caller(Bench::with(Passes::ALL, tight(), policy, dry_run));
    let dry = || {
        with_caller(Bench::with(
            Passes::EXACT,
            Limits::default(),
            BudgetPolicy::Deny,
            true,
        ))
    };
    let cases = [
        ("a response", exact(), &response, Some("response")),
        ("a request", exact(), &request, Some("request")),
        (
            "a notification",
            exact(),
            &notification,
            Some("notification"),
        ),
        ("a batch", exact(), &batch, None),
        ("not JSON-RPC", exact(), &not_json_rpc, Some("not-json-rpc")),
        (
            "budget, denied",
            tight(BudgetPolicy::Deny, false),
            &over_budget,
            None,
        ),
        (
            "budget, allowed",
            tight(BudgetPolicy::Allow, false),
            &over_budget,
            None,
        ),
        ("dry run", dry(), &response, Some("response")),
        (
            "dry run, budget",
            tight(BudgetPolicy::Deny, true),
            &over_budget,
            None,
        ),
    ];
    for (case, bench, line, message) in cases {
        bench.call(1, "read_file");
        bench.relay.on_server_line(format!("{line}\n").as_bytes());
        let alerts = bench.alerts();
        assert!(!alerts.is_empty(), "{case}: no alert");
        assert!(!bench.shown().contains(TOKEN), "{case}: token text shown");
        for alert in &alerts {
            let unmapped = &alert["unmapped"];
            if let Some(message) = message {
                assert_eq!(unmapped["mcp_message"], message, "{case}");
            }
            assert_eq!(unmapped["agent_id"], "build-fixer", "{case}");
            assert_eq!(unmapped["run_id"], "run-0007", "{case}");
            assert_eq!(unmapped["task_id"], "nightly-triage", "{case}");
            assert_eq!(unmapped["labels"], json!({"env": "prod"}), "{case}");
            assert_eq!(unmapped["dry_run"], case.starts_with("dry run"), "{case}");
            assert!(unmapped.get("session_id").is_none(), "{case}");
        }
    }
}

#[test]
fn the_caller_options_parse_and_are_checked_at_start() {
    let config = Config::parse(args("tokens.txt -- server")).unwrap();
    assert_eq!((config.agent, config.run, config.task), (None, None, None));
    assert!(config.labels.is_empty());

    let config = Config::parse(args(
        "--agent build-fixer --run run-0007 --task=nightly-triage --alert-label env=prod \
         --alert-label team=payments tokens.txt -- server --agent other",
    ))
    .unwrap();
    assert_eq!(config.agent.as_deref(), Some("build-fixer"));
    assert_eq!(config.run.as_deref(), Some("run-0007"));
    assert_eq!(config.task.as_deref(), Some("nightly-triage"));
    assert_eq!(
        config.labels.iter().collect::<Vec<_>>(),
        [("env", "prod"), ("team", "payments")]
    );

    let long = "a".repeat(257);
    for (bad, says) in [
        (
            format!("--agent {long} tokens.txt -- server"),
            "--agent must be 1 to 256 bytes",
        ),
        (
            "--task= tokens.txt -- server".to_string(),
            "--task must be 1 to 256 bytes",
        ),
        (
            "--run= tokens.txt -- server".to_string(),
            "--run must be 1 to 256 bytes",
        ),
        (
            "--alert-label Env=prod tokens.txt -- server".to_string(),
            "--alert-label: a label key",
        ),
        (
            "--alert-label env tokens.txt -- server".to_string(),
            "--alert-label needs key=value",
        ),
        // A forgotten value does not take the next option for one: that
        // would start with enforcement on and an agent called `--dry-run`.
        (
            "--agent --dry-run tokens.txt -- server".to_string(),
            "--agent needs a value",
        ),
        (
            "--run --task nightly tokens.txt -- server".to_string(),
            "--run needs a value",
        ),
        ("--task -- server".to_string(), "--task needs a value"),
        (
            "--agent=--dry-run tokens.txt -- server".to_string(),
            "--agent needs a value",
        ),
        (
            "--alert-label --dry-run tokens.txt -- server".to_string(),
            "--alert-label needs key=value",
        ),
    ] {
        let error = Config::parse(args(&bad)).unwrap_err();
        assert!(error.starts_with(says), "{error}");
        assert!(!error.contains(&long));
    }
    let control = vec!["--agent".to_string(), "two\nlines".to_string()];
    assert!(Config::parse(control).is_err());
    assert_eq!(
        context_value("HONEYHOOK_AGENT", "ok".into()).as_deref(),
        Ok("ok")
    );
    assert!(
        context_value("HONEYHOOK_AGENT", "a\tb".into())
            .unwrap_err()
            .starts_with("HONEYHOOK_AGENT must be")
    );
    // An option wins over the environment, which is then not looked at.
    assert_eq!(
        or_env(Some("given".into()), "HONEYHOOK_NO_SUCH_VARIABLE"),
        Ok(Some("given".into()))
    );
    assert_eq!(or_env(None, "HONEYHOOK_NO_SUCH_VARIABLE"), Ok(None));
}
