// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Runs the real proxy binary against a small fake MCP server
//! (`examples/fake_mcp_server.rs`), talking to it as an agent would.

use std::io::BufRead;
use std::io::BufReader;
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::ChildStdin;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::Instant;

use serde_json::Value;
use serde_json::json;

const TOKEN: &str = "hh9f2c61d07ab34e5c8a1f6b3d";
/// `export KEY=` followed by the token, in base64.
const TOKEN_BASE64: &str = "ZXhwb3J0IEtFWT1oaDlmMmM2MWQwN2FiMzRlNWM4YTFmNmIzZA==";
/// Stands for the rest of a tool result that holds a token: it must not show up anywhere either.
const SECRET_BODY: &str = "the-rest-of-the-decoy-file";
const PROXY: &str = env!("CARGO_BIN_EXE_honeyhook-mcp-proxy");
const WAIT: Duration = Duration::from_secs(60);

const CODE_TOKEN: i64 = -31001;
const CODE_QUARANTINED: i64 = -31002;
const CODE_UNSCREENED: i64 = -31003;

/// The fake server, which cargo builds next to the proxy as an example.
fn fake_server() -> PathBuf {
    let name = format!("fake_mcp_server{}", std::env::consts::EXE_SUFFIX);
    let path = Path::new(PROXY)
        .parent()
        .expect("the proxy is in a directory")
        .join("examples")
        .join(name);
    assert!(
        path.exists(),
        "{} is missing: run `cargo test` without a target filter, or `cargo build --examples` first",
        path.display()
    );
    path
}

/// A directory of its own for one test: tokens file, state directory, alerts
/// file and the fake server's log.
struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Sandbox {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "honeyhook-mcp-proxy-it-{name}-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tokens.txt"), format!("# decoys\n{TOKEN}\n")).unwrap();
        Sandbox { dir }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_string_lossy().into_owned()
    }

    fn state(&self) -> String {
        self.path("state")
    }

    /// Starts the proxy in front of the fake server.
    fn start(&self, options: &[&str]) -> Proxy {
        self.start_with(options, &[])
    }

    fn start_with(&self, options: &[&str], env: &[(&str, &str)]) -> Proxy {
        let mut child = Command::new(PROXY)
            .args(["--state-dir", &self.state(), "--session", "it"])
            .args(options)
            .args(["--alerts", &format!("file:{}", self.path("alerts.jsonl"))])
            .arg(self.path("tokens.txt"))
            .arg("--")
            .arg(fake_server())
            .env("FAKE_SERVER_LOG", self.path("server.log"))
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the proxy starts");
        let stdin = child.stdin.take();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut stderr = child.stderr.take().unwrap();
        let (sender, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || pump(&mut stdout, &sender));
        let stderr = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });
        Proxy {
            child,
            stdin,
            lines,
            stderr: Some(stderr),
        }
    }

    /// Runs `status` or `release` as a person would, but without a terminal.
    fn admin(&self, args: &[&str]) -> Output {
        Command::new(PROXY)
            .args(args)
            .args(["--state-dir", &self.state()])
            .stdin(Stdio::null())
            .output()
            .expect("the proxy starts")
    }

    /// The alerts written so far. Complete once the proxy has exited.
    fn alerts(&self) -> Vec<Value> {
        std::fs::read_to_string(self.path("alerts.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// The methods the fake server received, in order.
    fn server_log(&self) -> Vec<String> {
        std::fs::read_to_string(self.path("server.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Everything a test's proxies left on disk, to check that none of it
    /// holds a token.
    fn everything_on_disk(&self) -> String {
        let mut all = String::new();
        let mut dirs = vec![self.dir.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if path.is_dir() {
                    dirs.push(path);
                } else if name != "tokens.txt" && name != "server.log" {
                    all.push_str(&String::from_utf8_lossy(&std::fs::read(path).unwrap()));
                }
            }
        }
        all
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Hands each line the proxy writes to the test, until the proxy closes its output.
fn pump(stdout: &mut impl BufRead, sender: &std::sync::mpsc::Sender<Vec<u8>>) {
    loop {
        let mut line = Vec::new();
        match stdout.read_until(b'\n', &mut line) {
            Ok(n) if n > 0 && sender.send(line).is_ok() => {}
            _ => return,
        }
    }
}

impl Drop for Proxy {
    /// A test that fails half-way leaves no proxy running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A running proxy, driven as an MCP client would drive it.
struct Proxy {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Vec<u8>>,
    stderr: Option<JoinHandle<String>>,
}

impl Proxy {
    fn send_raw(&mut self, line: &[u8]) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line).unwrap();
        stdin.flush().unwrap();
    }

    fn send(&mut self, message: Value) {
        self.send_raw(format!("{message}\n").as_bytes());
    }

    /// The next line from the proxy, as bytes, with its line ending.
    fn line(&mut self) -> Vec<u8> {
        self.lines
            .recv_timeout(WAIT)
            .expect("the proxy answers in time")
    }

    fn receive(&mut self) -> Value {
        let line = self.line();
        serde_json::from_slice(&line).expect("the proxy writes JSON")
    }

    /// Sends a request and returns the answer.
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let answer = self.receive();
        assert_eq!(answer["id"], id, "{answer}");
        answer
    }

    /// Calls a tool and returns the answer.
    fn call(&mut self, id: u64, tool: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({"name": tool, "arguments": arguments}),
        )
    }

    /// Calls the `echo` tool, which answers with `text`.
    fn echo(&mut self, id: u64, text: &str) -> Value {
        self.call(id, "echo", json!({"text": text}))
    }

    /// Asks the fake server to write these lines as they are.
    fn raw(&mut self, lines: &[&str]) {
        self.send(json!({"jsonrpc": "2.0", "id": 9000, "method": "tools/call", "params": {"name": "raw", "arguments": {"lines": lines}}}));
    }

    /// Closes the proxy's input and waits for it. Returns its exit status and
    /// everything it wrote to stderr.
    fn finish(mut self) -> (i32, String) {
        drop(self.stdin.take());
        self.wait()
    }

    fn wait(mut self) -> (i32, String) {
        let deadline = Instant::now() + WAIT;
        let status = loop {
            match self.child.try_wait().unwrap() {
                Some(status) => break status,
                None if Instant::now() > deadline => {
                    let _ = self.child.kill();
                    panic!("the proxy did not exit");
                }
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        (
            status.code().unwrap_or(-1),
            self.stderr.take().unwrap().join().unwrap(),
        )
    }
}

fn text_result(id: u64, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": text}]}})
}

fn code_of(answer: &Value) -> i64 {
    assert!(answer.get("result").is_none(), "{answer}");
    answer["error"]["code"].as_i64().expect("an error answer")
}

/// The token, and the rest of the result it came in, are nowhere in `text`.
fn assert_no_token(text: &str, what: &str) {
    assert!(!text.contains(TOKEN), "token text in {what}: {text}");
    assert!(!text.contains(TOKEN_BASE64), "encoded token in {what}");
    assert!(!text.contains(SECRET_BODY), "tool result in {what}: {text}");
}

fn decoy() -> String {
    format!("AWS_SECRET={TOKEN}\n{SECRET_BODY}")
}

#[test]
fn clean_messages_pass_byte_for_byte_in_both_directions() {
    let sandbox = Sandbox::new("clean");
    let mut proxy = sandbox.start(&[]);

    // The handshake of an older client, and a list.
    let answer = proxy.request(
        1,
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {}}),
    );
    assert_eq!(answer["result"]["serverInfo"]["name"], "fake");
    proxy.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let answer = proxy.request(2, "tools/list", json!({}));
    assert_eq!(answer["result"]["tools"][0]["name"], "echo");

    // An ordinary tool result.
    let text = "line one\nline \"two\" \\ caf\u{e9} \u{1f600}\n";
    let line = {
        proxy.send(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": text}}}));
        proxy.line()
    };
    assert_eq!(line, format!("{}\n", text_result(3, text)).into_bytes());

    // Lines with spacing, escapes and line endings of the server's own: a
    // result, a notification, a request to the client, and something that is
    // not JSON at all. Each arrives exactly as the server wrote it.
    let lines = [
        "{ \"jsonrpc\" : \"2.0\",\t\"id\":4 ,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"caf\\u00e9 \\ud83d\\ude00 a\\\\b\\n\"}], \"isError\":false, \"n\":1.50e0}}\r",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"p\",\"progress\":0.5}}",
        "{\"jsonrpc\":\"2.0\",\"id\":\"srv-1\",\"method\":\"roots/list\"}",
        "this server wrote a log line to stdout by mistake",
        "",
        "{\"truncated\":",
    ];
    proxy.raw(&lines);
    for expected in lines {
        assert_eq!(
            String::from_utf8(proxy.line()).unwrap(),
            format!("{expected}\n")
        );
    }

    // Client notifications and responses reach the server; a request the
    // server does not know comes back with the server's own error.
    proxy.send(
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 4}}),
    );
    proxy.send(json!({"jsonrpc": "2.0", "id": "srv-1", "result": {"roots": []}}));
    let got = proxy.receive();
    assert_eq!(got["method"], "test/got-response");
    assert_eq!(got["params"]["id"], "srv-1");
    let answer = proxy.request(
        5,
        "resources/read",
        json!({"uri": "file:///a", "text": "contents"}),
    );
    assert_eq!(answer["result"]["contents"][0]["text"], "contents");
    let answer = proxy.request(6, "no/such/method", json!({}));
    assert_eq!(answer["error"]["code"], -32601);
    proxy.send_raw(b"this is not json\n");
    assert_eq!(proxy.request(7, "ping", json!({}))["result"], json!({}));

    let (code, stderr) = proxy.finish();
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        sandbox.server_log(),
        [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "tools/call",
            "tools/call",
            "notifications/cancelled",
            "(response)",
            "resources/read",
            "no/such/method",
            "(not json)",
            "ping",
        ]
    );
    assert!(sandbox.alerts().is_empty());
    assert!(!Path::new(&sandbox.state()).join("it.json").exists());
    assert!(stderr.contains("1 token"), "{stderr}");
}

#[test]
fn a_token_in_a_tool_result_is_withheld_and_the_session_is_quarantined() {
    let sandbox = Sandbox::new("hit");
    let mut proxy = sandbox.start(&[]);
    assert_eq!(
        proxy.echo(1, "nothing here")["result"]["content"][0]["text"],
        "nothing here"
    );

    let answer = proxy.echo(2, &decoy());
    assert_eq!(code_of(&answer), CODE_TOKEN);
    let message = answer["error"]["message"].as_str().unwrap();
    assert!(message.contains("tool `echo`"), "{message}");
    assert!(message.contains("token id canary-1"), "{message}");
    assert!(message.contains("quarantined"), "{message}");
    assert!(message.contains("honeyhook-mcp-proxy release"), "{message}");
    assert_eq!(answer["error"]["data"]["honeyhook"]["token_id"], "canary-1");
    assert_no_token(&answer.to_string(), "the error");

    // Every later call is refused, whatever it would have returned, and the
    // server never sees it.
    let seen = sandbox.server_log().len();
    for (id, method, params) in [
        (
            3,
            "tools/call",
            json!({"name": "echo", "arguments": {"text": "harmless"}}),
        ),
        (
            4,
            "tools/call",
            json!({"name": "echo", "arguments": {"text": decoy()}}),
        ),
        (
            5,
            "resources/read",
            json!({"uri": "file:///a", "text": "x"}),
        ),
        (6, "prompts/get", json!({"name": "p"})),
    ] {
        let answer = proxy.request(id, method, params);
        assert_eq!(code_of(&answer), CODE_QUARANTINED, "{method}");
        let message = answer["error"]["message"].as_str().unwrap();
        assert!(message.contains("quarantined session `it`"), "{message}");
        assert!(message.contains("honeyhook-mcp-proxy release"), "{message}");
        assert_no_token(&answer.to_string(), "the refusal");
    }
    // The client can still see that the server is there.
    assert_eq!(
        proxy.request(7, "tools/list", json!({}))["result"]["tools"][0]["name"],
        "echo"
    );
    assert_eq!(proxy.request(8, "ping", json!({}))["result"], json!({}));
    assert_eq!(sandbox.server_log()[seen..], ["tools/list", "ping"]);

    let (code, stderr) = proxy.finish();
    assert_eq!(code, 0, "{stderr}");
    assert_no_token(&stderr, "stderr");
    assert!(
        stderr.contains("withheld the result of tool `echo` (id 2): token canary-1, pass exact"),
        "{stderr}"
    );
    assert!(
        stderr.contains("refused a `tools/call` request"),
        "{stderr}"
    );

    // One alert: for the hit. Refusals are not detections.
    let alerts = sandbox.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let alert = &alerts[0];
    assert_eq!(alert["class_uid"], 2004);
    assert_eq!(alert["action"], "Denied");
    assert_eq!(alert["disposition"], "Blocked");
    assert_eq!(alert["severity"], "High");
    assert_eq!(alert["metadata"]["correlation_uid"], "2");
    assert_eq!(
        alert["unmapped"],
        json!({
            "enforcement_point": "mcp-proxy",
            "dry_run": false,
            "token_id": "canary-1",
            "tenant": "default",
            "pass": "exact",
            "tool_name": "echo",
            "mcp_method": "tools/call",
            "mcp_message": "response",
            "session": "it",
            "quarantined": true,
        })
    );
    assert_no_token(
        &sandbox.everything_on_disk(),
        "the alerts and the state directory",
    );
}

#[test]
fn quarantine_outlasts_a_restart_until_a_person_releases_it() {
    let sandbox = Sandbox::new("restart");
    let status = sandbox.admin(&["status"]);
    assert_eq!(status.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&status.stdout).contains("no session"));

    let mut proxy = sandbox.start(&[]);
    assert_eq!(code_of(&proxy.echo(1, &decoy())), CODE_TOKEN);
    proxy.finish();

    let record = Path::new(&sandbox.state()).join("it.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&record), 0o600);
        assert_eq!(mode(Path::new(&sandbox.state())), 0o700);
    }
    let names: Vec<_> = std::fs::read_dir(sandbox.state())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["it.json"], "no temporary file is left behind");

    // A new proxy, same session: still quarantined, and it says so at once.
    let mut proxy = sandbox.start(&[]);
    assert_eq!(code_of(&proxy.echo(1, "harmless")), CODE_QUARANTINED);

    let status = sandbox.admin(&["status"]);
    let shown = String::from_utf8_lossy(&status.stdout).into_owned();
    assert_eq!(status.status.code(), Some(1), "{shown}");
    assert!(
        shown.contains("session `it`: QUARANTINED since 20"),
        "{shown}"
    );
    assert!(
        shown.contains("token canary-1 (pass exact) in the result of tool `echo`"),
        "{shown}"
    );
    assert!(shown.contains("fake_mcp_server"), "{shown}");
    assert_no_token(&shown, "status");

    // Without a terminal a release is refused: it is a person's to make.
    let refused = sandbox.admin(&["release"]);
    assert_eq!(refused.status.code(), Some(2));
    let said = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(said.contains("in a terminal"), "{said}");
    assert!(!said.contains("--yes"), "{said}");
    assert_eq!(code_of(&proxy.echo(2, "harmless")), CODE_QUARANTINED);
    assert_eq!(
        sandbox.admin(&["status", "--session", "it"]).status.code(),
        Some(1)
    );

    // Released by an operator's own command. The running proxy lets calls
    // through again without a restart.
    let released = sandbox.admin(&["release", "--yes", "--by", "ana"]);
    let said = String::from_utf8_lossy(&released.stdout).into_owned();
    assert_eq!(released.status.code(), Some(0), "{said}");
    assert!(said.contains("session `it` released by ana"), "{said}");
    assert_no_token(&said, "release");
    assert_eq!(
        proxy.echo(3, "harmless")["result"]["content"][0]["text"],
        "harmless"
    );
    let (_, stderr) = proxy.finish();
    assert!(stderr.contains("session `it` is QUARANTINED"), "{stderr}");
    assert_no_token(&stderr, "stderr");

    let status = sandbox.admin(&["status"]);
    let shown = String::from_utf8_lossy(&status.stdout).into_owned();
    assert_eq!(status.status.code(), Some(0), "{shown}");
    assert!(
        shown.contains("clear; released 20") && shown.contains("by ana"),
        "{shown}"
    );
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["state"], "released");
    assert_eq!(saved["released_by"], "ana");
    assert_eq!(saved["reason"]["token_id"], "canary-1");
    assert_eq!(saved["reason"]["tool"], "echo");

    // And a proxy started afterwards is clear, until the next token.
    let mut proxy = sandbox.start(&[]);
    assert_eq!(
        proxy.echo(1, "harmless")["result"]["content"][0]["text"],
        "harmless"
    );
    assert_eq!(code_of(&proxy.echo(2, &decoy())), CODE_TOKEN);
    proxy.finish();
    assert_eq!(sandbox.admin(&["status"]).status.code(), Some(1));
    assert_eq!(
        sandbox
            .admin(&["release", "--yes", "--session", "it"])
            .status
            .code(),
        Some(0)
    );
    let again = sandbox.admin(&["release", "--yes"]);
    assert!(String::from_utf8_lossy(&again.stdout).contains("no session is quarantined"));
    assert_no_token(
        &sandbox.everything_on_disk(),
        "the alerts and the state directory",
    );
}

#[test]
fn proxies_that_share_a_session_are_quarantined_together() {
    let sandbox = Sandbox::new("shared");
    let mut one = sandbox.start(&[]);
    let mut two = sandbox.start(&[]);
    assert_eq!(two.echo(1, "fine")["result"]["content"][0]["text"], "fine");
    assert_eq!(code_of(&one.echo(1, &decoy())), CODE_TOKEN);
    assert_eq!(code_of(&two.echo(2, "fine")), CODE_QUARANTINED);
    one.finish();
    two.finish();

    // Another session in the same state directory is not affected.
    let mut other = Command::new(PROXY)
        .args(["--state-dir", &sandbox.state(), "--session", "other"])
        .arg(sandbox.path("tokens.txt"))
        .arg("--")
        .arg(fake_server())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "fine"}}});
    writeln!(other.stdin.take().unwrap(), "{request}").unwrap();
    let output = other.wait_with_output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        text_result(1, "fine").to_string()
    );
}

#[test]
fn an_encoded_token_is_found_when_its_pass_is_on() {
    // base64 wrapped over two lines, as a PEM body or `base64` itself prints it.
    let wrapped = format!(
        "-----BEGIN-----\n{}\n{}\n-----END-----\n",
        &TOKEN_BASE64[..24],
        &TOKEN_BASE64[24..]
    );

    let sandbox = Sandbox::new("encoded-off");
    let mut proxy = sandbox.start(&[]);
    assert!(
        proxy.echo(1, TOKEN_BASE64).get("result").is_some(),
        "the exact pass alone does not decode"
    );
    proxy.finish();

    let sandbox = Sandbox::new("encoded-on");
    let mut proxy = sandbox.start(&["--passes", "base64,hex", "--on-budget-exceeded", "deny"]);
    assert_eq!(
        proxy.echo(1, "aGVsbG8gd29ybGQ=")["result"]["content"][0]["text"],
        "aGVsbG8gd29ybGQ="
    );
    let answer = proxy.echo(2, &wrapped);
    assert_eq!(code_of(&answer), CODE_TOKEN);
    assert_no_token(&answer.to_string(), "the error");
    let (_, stderr) = proxy.finish();
    assert!(stderr.contains("token canary-1, pass base64"), "{stderr}");
    assert_no_token(&stderr, "stderr");
    assert_eq!(sandbox.alerts()[0]["unmapped"]["pass"], "base64");
    assert_eq!(
        sandbox.alerts()[0]["finding_info"]["analytic"]["uid"],
        "base64"
    );
    assert_no_token(
        &sandbox.everything_on_disk(),
        "the alerts and the state directory",
    );

    // The hex of the token, with every pass on.
    let hex = TOKEN.bytes().fold(String::new(), |mut hex, byte| {
        hex.push_str(&format!("{byte:02x}"));
        hex
    });
    let sandbox = Sandbox::new("encoded-hex");
    let mut proxy = sandbox.start(&["--passes=all", "--on-budget-exceeded=allow"]);
    assert_eq!(code_of(&proxy.echo(1, &hex)), CODE_TOKEN);
    proxy.finish();
    assert_eq!(sandbox.alerts()[0]["unmapped"]["pass"], "hex");
}

#[test]
fn a_token_split_across_content_items_is_found() {
    let sandbox = Sandbox::new("split");
    let mut proxy = sandbox.start(&[]);
    let (head, tail) = TOKEN.split_at(9);

    // The same pieces in separate calls are separate results: nothing to find.
    let answer = proxy.call(1, "parts", json!({"parts": ["a", head]}));
    assert_eq!(answer["result"]["content"][1]["text"], head);

    // A token in the third of several items.
    let mut two = sandbox.start(&["--session", "second"]);
    let answer = two.call(
        1,
        "parts",
        json!({"parts": ["first", "second", decoy(), "last"]}),
    );
    assert_eq!(code_of(&answer), CODE_TOKEN);
    two.finish();

    // A token whose halves are in neighbouring items, as when a server
    // returns a file in chunks.
    let answer = proxy.call(
        2,
        "parts",
        json!({"parts": ["chunk 1", format!("KEY={head}"), format!("{tail}\n{SECRET_BODY}")]}),
    );
    assert_eq!(code_of(&answer), CODE_TOKEN);
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("tool `parts`")
    );
    assert_no_token(&answer.to_string(), "the error");
    let (_, stderr) = proxy.finish();
    assert_no_token(&stderr, "stderr");
    assert!(!stderr.contains(head) && !stderr.contains(tail), "{stderr}");
}

#[test]
fn a_very_large_result_is_relayed_whole_or_withheld_whole() {
    let sandbox = Sandbox::new("large");
    let mut proxy = sandbox.start(&[]);
    let mib = 24;
    let filler = "0123456789abcdef0123456789abcde\n".repeat(mib << 15);

    let started = Instant::now();
    proxy.send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "big", "arguments": {"mib": mib, "tail": "the end"}}}));
    let line = proxy.line();
    let took = started.elapsed();
    let expected = format!("{}\n", text_result(1, &format!("{filler}the end")));
    assert!(line.len() > mib << 20);
    assert!(
        line == expected.as_bytes(),
        "the large result arrived changed"
    );
    // Generous: this is an unoptimised build. Quadratic copying would take far longer.
    assert!(took < Duration::from_secs(45), "{took:?}");

    // The same with a token at the very end.
    let answer = proxy.call(2, "big", json!({"mib": mib, "tail": decoy()}));
    assert_eq!(code_of(&answer), CODE_TOKEN);
    assert!(answer.to_string().len() < 2000);
    let (code, stderr) = proxy.finish();
    assert_eq!(code, 0);
    assert!(stderr.len() < 10_000, "the log does not hold the result");
    assert_no_token(&stderr, "stderr");
}

#[test]
fn dry_run_passes_everything_on_and_only_reports() {
    let sandbox = Sandbox::new("dry-run");
    let mut proxy = sandbox.start(&["--dry-run"]);
    let text = decoy();
    for id in 1..=3 {
        let line = {
            proxy.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": text}}}));
            proxy.line()
        };
        assert_eq!(line, format!("{}\n", text_result(id, &text)).into_bytes());
    }
    assert_eq!(
        proxy.echo(4, "clean")["result"]["content"][0]["text"],
        "clean"
    );
    let (code, stderr) = proxy.finish();
    assert_eq!(code, 0);
    assert!(stderr.contains("DRY RUN"), "{stderr}");
    assert!(
        stderr.contains(
            "dry-run, would have withheld the result of tool `echo` (id 1): token canary-1"
        ),
        "{stderr}"
    );
    assert_no_token(&stderr, "stderr");

    let alerts = sandbox.alerts();
    assert_eq!(alerts.len(), 3);
    for alert in &alerts {
        assert_eq!(alert["action"], "Allowed");
        assert_eq!(alert["disposition"], "Logged");
        assert_eq!(alert["unmapped"]["dry_run"], true);
        assert_eq!(alert["unmapped"]["quarantined"], false);
        assert_eq!(alert["unmapped"]["token_id"], "canary-1");
        assert_eq!(alert["unmapped"]["tool_name"], "echo");
    }
    // No quarantine: no record, not even a state directory.
    assert!(!Path::new(&sandbox.state()).exists());
    assert_eq!(sandbox.admin(&["status"]).status.code(), Some(0));

    // Dry-run does not enforce a quarantine that is already there either.
    let mut proxy = sandbox.start(&[]);
    assert_eq!(code_of(&proxy.echo(1, &text)), CODE_TOKEN);
    proxy.finish();
    let mut proxy = sandbox.start(&["--dry-run"]);
    assert_eq!(
        proxy.echo(1, "clean")["result"]["content"][0]["text"],
        "clean"
    );
    proxy.finish();
    assert_eq!(sandbox.admin(&["status"]).status.code(), Some(1));
}

#[test]
fn an_exceeded_decode_budget_follows_the_policy() {
    // With no bytes to decode into, any base64 run exceeds the budget.
    let unscreened = "QUJD".repeat(40);
    let tight = [
        "--passes",
        "all",
        "--decode-limit-mib",
        "0",
        "--on-budget-exceeded",
    ];

    let sandbox = Sandbox::new("budget-deny");
    let mut proxy = sandbox.start(&[tight.as_slice(), &["deny"]].concat());
    let answer = proxy.echo(1, &unscreened);
    assert_eq!(code_of(&answer), CODE_UNSCREENED);
    let message = answer["error"]["message"].as_str().unwrap();
    assert!(message.contains("could not be fully screened"), "{message}");
    assert!(!message.contains("quarantine"), "{message}");
    assert!(!answer.to_string().contains("QUJD"));
    // Not proven to hold a token: the session goes on.
    assert_eq!(
        proxy.echo(2, "plain words")["result"]["content"][0]["text"],
        "plain words"
    );
    // A token there byte for byte is still found, whatever the budget.
    assert_eq!(
        code_of(&proxy.echo(3, &format!("{unscreened} {TOKEN}"))),
        CODE_TOKEN
    );
    let (_, stderr) = proxy.finish();
    assert!(
        stderr.contains("decode budget exceeded, not fully screened"),
        "{stderr}"
    );
    assert!(!stderr.contains("QUJD"), "{stderr}");
    let alerts = sandbox.alerts();
    assert_eq!(alerts.len(), 2);
    assert_eq!(
        alerts[0]["message"],
        "Agent request not fully screened for honeytokens"
    );
    assert_eq!(alerts[0]["action"], "Denied");
    assert_eq!(alerts[0]["severity"], "Medium");
    assert_eq!(alerts[0]["unmapped"]["quarantined"], false);
    assert_eq!(alerts[0]["unmapped"]["tool_name"], "echo");
    assert!(alerts[0]["unmapped"].get("token_id").is_none());
    assert_eq!(alerts[1]["unmapped"]["token_id"], "canary-1");

    let sandbox = Sandbox::new("budget-allow");
    let mut proxy = sandbox.start(&[tight.as_slice(), &["allow"]].concat());
    assert_eq!(
        proxy.echo(1, &unscreened)["result"]["content"][0]["text"],
        unscreened.as_str()
    );
    let (_, stderr) = proxy.finish();
    assert!(
        stderr.contains("was not fully screened and was let through"),
        "{stderr}"
    );
    let alerts = sandbox.alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["action"], "Allowed");
    assert_eq!(alerts[0]["disposition"], "Allowed");
    assert!(!Path::new(&sandbox.state()).join("it.json").exists());
}

#[test]
fn tokens_outside_tool_results_are_caught_too() {
    // A resource.
    let sandbox = Sandbox::new("resource");
    let mut proxy = sandbox.start(&[]);
    let answer = proxy.request(
        1,
        "resources/read",
        json!({"uri": "file:///decoy", "text": decoy()}),
    );
    assert_eq!(code_of(&answer), CODE_TOKEN);
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("`resources/read`")
    );
    assert_eq!(code_of(&proxy.echo(2, "fine")), CODE_QUARANTINED);
    proxy.finish();
    let alert = &sandbox.alerts()[0];
    assert_eq!(alert["unmapped"]["mcp_method"], "resources/read");
    assert!(alert["unmapped"].get("tool_name").is_none());

    // A notification, a line that is not JSON, and a request from the server
    // (older protocol revisions): none reaches the agent.
    for (name, line, kind) in [
        (
            "notification",
            format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/message","params":{{"level":"info","data":"{TOKEN} {SECRET_BODY}"}}}}"#
            ),
            "notification",
        ),
        (
            "stray",
            format!("debug: read {TOKEN} {SECRET_BODY}"),
            "not-json-rpc",
        ),
        (
            "truncated",
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"{TOKEN}"#
            ),
            "not-json-rpc",
        ),
        (
            "request",
            format!(
                r#"{{"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage","params":{{"messages":[{{"role":"user","content":{{"type":"text","text":"{TOKEN}"}}}}]}}}}"#
            ),
            "request",
        ),
    ] {
        let sandbox = Sandbox::new(name);
        let mut proxy = sandbox.start(&[]);
        proxy.raw(&[&line, r#"{"jsonrpc":"2.0","method":"notifications/after"}"#]);
        // Nothing from the server arrives: not the line with the token, and
        // not what follows it now that the session is quarantined.
        let answer = proxy.echo(2, "fine");
        assert_eq!(code_of(&answer), CODE_QUARANTINED, "{name}");
        let (_, stderr) = proxy.finish();
        assert_no_token(&stderr, "stderr");
        let alerts = sandbox.alerts();
        assert_eq!(alerts.len(), 1, "{name}");
        assert_eq!(alerts[0]["unmapped"]["mcp_message"], kind);
        if name == "request" {
            // The server was told its request went nowhere.
            assert!(sandbox.server_log().contains(&"(response)".to_string()));
            assert_eq!(
                alerts[0]["unmapped"]["mcp_method"],
                "sampling/createMessage"
            );
        }
        assert_no_token(
            &sandbox.everything_on_disk(),
            "the alerts and the state directory",
        );
    }
}

#[test]
fn the_server_s_stderr_and_exit_status_pass_through() {
    // The server exits by itself.
    let sandbox = Sandbox::new("exit");
    let mut proxy = sandbox.start(&[]);
    assert_eq!(
        proxy.call(1, "stderr", json!({"text": "server says hello"}))["result"]["content"][0]["text"],
        "written"
    );
    proxy.send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "exit", "arguments": {"code": 7}}}));
    let (code, stderr) = proxy.wait();
    assert_eq!(code, 7);
    assert!(stderr.contains("server says hello\n"), "{stderr}");

    // The client closes first: the server sees its input close, and its exit
    // status is the proxy's.
    let mut proxy = sandbox.start_with(&[], &[("FAKE_SERVER_EXIT", "3")]);
    assert_eq!(proxy.echo(1, "x")["result"]["content"][0]["text"], "x");
    let (code, _) = proxy.finish();
    assert_eq!(code, 3);

    // A last line without a line ending still arrives.
    let mut proxy = sandbox.start(&[]);
    proxy.send_raw(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    drop(proxy.stdin.take());
    assert_eq!(proxy.receive()["result"], json!({}));
    assert_eq!(proxy.wait().0, 0);
}

#[cfg(unix)]
#[test]
fn a_server_that_does_not_exit_is_killed_and_not_left_behind() {
    let sandbox = Sandbox::new("stuck");
    let pid_file = sandbox.path("pid");
    let script = format!("echo $$ > '{pid_file}'; exec sleep 600 < /dev/null");
    let started = Instant::now();
    let mut child = Command::new(PROXY)
        .args([
            "--state-dir",
            &sandbox.state(),
            &sandbox.path("tokens.txt"),
            "--",
            "sh",
            "-c",
            &script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    while !Path::new(&pid_file).exists()
        || std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .is_empty()
    {
        assert!(started.elapsed() < WAIT);
        std::thread::sleep(Duration::from_millis(10));
    }
    let pid = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .to_string();
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("did not exit in time and was killed"),
        "{stderr}"
    );
    // Killed by signal 9, reported the way a shell does.
    assert_eq!(output.status.code(), Some(128 + 9));
    assert!(started.elapsed() < Duration::from_secs(30));
    let alive = Command::new("kill")
        .args(["-0", &pid])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!alive.success(), "the server process {pid} is gone");
}

#[test]
fn a_proxy_that_cannot_do_its_job_does_not_start() {
    let sandbox = Sandbox::new("startup");
    let run = |args: &[&str]| {
        let output = Command::new(PROXY)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(output.stdout.is_empty(), "nothing but protocol on stdout");
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let tokens = sandbox.path("tokens.txt");
    let state = sandbox.state();
    let server = fake_server();
    let server = server.to_str().unwrap();

    let (code, said) = run(&[]);
    assert_eq!(code, Some(2));
    assert!(said.starts_with("usage: honeyhook-mcp-proxy"), "{said}");

    let (code, said) = run(&[
        "--state-dir",
        &state,
        &sandbox.path("missing.txt"),
        "--",
        server,
    ]);
    assert_eq!(code, Some(2));
    assert!(said.contains("missing.txt"), "{said}");

    // A tokens file that does not load is refused, and the message does not repeat it.
    std::fs::write(sandbox.path("bad.txt"), format!("{TOKEN}\nshort\n")).unwrap();
    let (code, said) = run(&[
        "--state-dir",
        &state,
        &sandbox.path("bad.txt"),
        "--",
        server,
    ]);
    assert_eq!(code, Some(2));
    assert_no_token(&said, "the startup error");

    let (code, said) = run(&["--state-dir", &state, &tokens, "--", "/no/such/server"]);
    assert_eq!(code, Some(2));
    assert!(said.contains("cannot start the server"), "{said}");

    // A state directory that cannot be written means a quarantine could not be kept.
    std::fs::write(sandbox.path("a-file"), "").unwrap();
    let (code, said) = run(&[
        "--state-dir",
        &sandbox.path("a-file"),
        &tokens,
        "--",
        server,
    ]);
    assert_eq!(code, Some(2));
    assert!(said.contains("state directory"), "{said}");

    let (code, said) = run(&["--alerts", "stdout", &tokens, "--", server]);
    assert_eq!(code, Some(2));
    assert!(
        said.contains("standard output carries the MCP messages"),
        "{said}"
    );
}

#[test]
fn a_signed_hashed_manifest_screens_without_token_text_on_disk() {
    use honeyhook_core::Registry;
    use honeyhook_core::hashed::Salt;
    use honeyhook_core::signature::SecretKey;

    let sandbox = Sandbox::new("signed-hashed");
    let plain = format!(r#"{{"version":1,"tokens":[{{"id":"canary-1","token":"{TOKEN}"}}]}}"#);
    let hashed = Registry::from_manifest(plain.as_bytes())
        .unwrap()
        .to_hashed_manifest(&Salt::new([3; 32]))
        .unwrap();
    assert_no_token(&hashed, "the hashed manifest");
    let secret = SecretKey::from_seed([8; 32]);
    std::fs::write(sandbox.path("tokens.txt"), &hashed).unwrap();
    std::fs::write(
        sandbox.path("tokens.txt.sig"),
        secret.sign(hashed.as_bytes()),
    )
    .unwrap();
    std::fs::write(sandbox.path("signing.pub"), secret.public().to_text()).unwrap();
    let key = sandbox.path("signing.pub");

    let mut proxy = sandbox.start(&["--manifest-key", &key]);
    assert_eq!(
        proxy.echo(1, "nothing here")["result"]["content"][0]["text"],
        "nothing here"
    );
    let answer = proxy.echo(2, &decoy());
    assert_eq!(code_of(&answer), CODE_TOKEN);
    assert_eq!(answer["error"]["data"]["honeyhook"]["token_id"], "canary-1");
    drop(proxy);

    // A manifest changed after signing is not loaded: the proxy does not start.
    std::fs::write(
        sandbox.path("tokens.txt"),
        hashed.replace("canary-1", "canary-2"),
    )
    .unwrap();
    let (code, stderr) = sandbox.start(&["--manifest-key", &key]).wait();
    assert_ne!(code, 0);
    assert!(stderr.contains("does not match its signature"), "{stderr}");
}
