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
use serde_json::Value;
use serde_json::json;

use crate::Admin;
use crate::Config;
use crate::Invocation;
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
    assert!(config.dry_run);
    assert_eq!(config.passes, Passes::EXACT);
    assert_eq!(config.limits.max_time, Some(crate::DECODE_TIME));

    let config = Config::parse(args(
        "--manifest --passes=json,base64 --on-budget-exceeded deny --decode-limit-mib 8 \
         --decode-time-ms=250 --decode-depth 3 --alerts file:/tmp/a.jsonl \
         --alerts http://127.0.0.1:9000/alerts --state-dir /var/lib/hh --session team-a \
         manifest.json -- server",
    ))
    .unwrap();
    assert!(config.manifest);
    assert_eq!(config.passes, Passes::JSON | Passes::BASE64);
    assert_eq!(config.on_budget, Some(BudgetPolicy::Deny));
    assert_eq!(
        config.limits,
        Limits {
            max_depth: 3,
            max_decoded_bytes: 8 << 20,
            max_time: Some(std::time::Duration::from_millis(250)),
        }
    );
    assert_eq!(config.alerts.len(), 2);
    assert_eq!(config.alerts[0], Target::File("/tmp/a.jsonl".into()));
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
    assert_eq!(
        bench.relay.on_server_line(b"plain text\n"),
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

    // Two tokens were seen in all; each raised an alert.
    assert_eq!(bench.alerts().len(), 3);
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
    for line in [format!("log: read {TOKEN}\n"), format!("\"{TOKEN}\"\n")] {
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
    // The id is the client's own and is sent back to it as it was.
    let error: Value = serde_json::from_slice(line).unwrap();
    assert_eq!(error["id"], TOKEN);
    assert!(!error["error"].to_string().contains(TOKEN));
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
