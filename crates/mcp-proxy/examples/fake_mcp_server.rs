// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! A small MCP server over stdio for the proxy's integration tests. It is not
//! a real server: its tools return whatever the test asks for.
//!
//! Tools (`tools/call`, by `params.name`, reading `params.arguments`):
//!
//! - `echo`: one text item holding `text`.
//! - `parts`: one text item for each string in `parts`.
//! - `raw`: writes each string in `lines` to stdout as it is, and nothing else.
//! - `big`: one text item of `mib` MiB of filler followed by `tail`.
//! - `stderr`: writes `text` to stderr, then answers.
//! - `exit`: exits with `code` without answering.
//!
//! `resources/read` answers with `params.text` as the resource's text.
//! A response from the client is reported back as a `test/got-response`
//! notification that carries its error code.
//!
//! Environment: `FAKE_SERVER_LOG` names a file to which the method of every
//! message received is appended; `FAKE_SERVER_EXIT` is the exit status when
//! stdin closes (default 0); `FAKE_SERVER_STUCK=<n>` makes it a server that
//! has stopped listening: it writes `n` MiB of notifications, then sleeps
//! without ever reading stdin or exiting.

use std::io::BufRead;
use std::io::Write;

use serde_json::Value;
use serde_json::json;

fn main() {
    let log = std::env::var_os("FAKE_SERVER_LOG");
    let record = |what: &str| {
        if let Some(path) = &log {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .expect("the log opens");
            writeln!(file, "{what}").expect("the log is written");
        }
    };
    let send = |line: &str| {
        let mut out = std::io::stdout().lock();
        out.write_all(line.as_bytes()).expect("stdout is open");
        out.write_all(b"\n").expect("stdout is open");
        out.flush().expect("stdout is open");
    };
    if let Some(mib) = std::env::var("FAKE_SERVER_STUCK")
        .ok()
        .and_then(|mib| mib.parse::<usize>().ok())
    {
        let line = json!({
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": { "level": "info", "data": "x".repeat(4000) },
        })
        .to_string();
        for _ in 0..mib * 256 {
            send(&line);
        }
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin is text");
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            record("(not json)");
            continue;
        };
        let Some(method) = message["method"].as_str() else {
            record("(response)");
            send(
                &json!({
                    "jsonrpc": "2.0",
                    "method": "test/got-response",
                    "params": { "id": message["id"], "code": message["error"]["code"] },
                })
                .to_string(),
            );
            continue;
        };
        record(method);
        let id = &message["id"];
        if id.is_null() {
            continue;
        }
        let params = &message["params"];
        let arguments = &params["arguments"];
        let text = |text: &str| json!({ "content": [{ "type": "text", "text": text }] });
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2025-11-25",
                "capabilities": { "tools": {}, "resources": {} },
                "serverInfo": { "name": "fake", "version": "0" },
            }),
            "ping" => json!({}),
            "tools/list" => json!({
                "tools": [{ "name": "echo", "inputSchema": { "type": "object" } }],
            }),
            "resources/read" => json!({
                "contents": [{ "uri": params["uri"], "text": params["text"] }],
            }),
            "tools/call" => match params["name"].as_str().unwrap_or_default() {
                "echo" => text(arguments["text"].as_str().unwrap_or_default()),
                "parts" => json!({
                    "content": arguments["parts"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|part| json!({ "type": "text", "text": part }))
                        .collect::<Vec<_>>(),
                }),
                "raw" => {
                    for line in arguments["lines"].as_array().into_iter().flatten() {
                        send(line.as_str().unwrap_or_default());
                    }
                    continue;
                }
                "big" => {
                    let mib = arguments["mib"].as_u64().unwrap_or(1) as usize;
                    let mut body = "0123456789abcdef0123456789abcde\n".repeat(mib << 15);
                    body.push_str(arguments["tail"].as_str().unwrap_or_default());
                    text(&body)
                }
                "stderr" => {
                    eprintln!("{}", arguments["text"].as_str().unwrap_or_default());
                    text("written")
                }
                "exit" => std::process::exit(arguments["code"].as_i64().unwrap_or(0) as i32),
                _ => {
                    send(
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32602, "message": "Unknown tool" },
                        })
                        .to_string(),
                    );
                    continue;
                }
            },
            _ => {
                send(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": "Method not found" },
                    })
                    .to_string(),
                );
                continue;
            }
        };
        send(&json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string());
    }
    let code = std::env::var("FAKE_SERVER_EXIT")
        .ok()
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    std::process::exit(code);
}
