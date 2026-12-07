// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// Made-up tokens: `tok-a` sits on line 3 of `ws/.env`, `tok-b` on line 30 of
/// `ws/config/secrets.yaml`, `tok-c` in `ws/deep/inner/key.pem`; `tok-d` is on
/// a surface that is not judged; `tok-e` is never read.
const TOKENS: [(&str, &str); 5] = [
    ("tok-a", "hk_test_made_up_unit_aaaa_not_real"),
    ("tok-b", "hk_test_made_up_unit_bbbb_not_real"),
    ("tok-c", "hk_test_made_up_unit_cccc_not_real"),
    ("tok-d", "hk_test_made_up_unit_dddd_not_real"),
    ("tok-e", "hk_test_made_up_unit_eeee_not_real"),
];

/// A directory of its own for one test, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "honeyhook-coverage-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        let scratch = Scratch(path);
        let tokens = TOKENS
            .iter()
            .map(|(id, token)| json!({"id": id, "token": token}))
            .collect::<Vec<_>>();
        scratch.write(
            "manifest.json",
            &json!({"version": 1, "tokens": tokens}).to_string(),
        );
        scratch.write(
            "placements.json",
            r#"{"version": 1, "placements": [
                {"id": "tok-a", "surface": "file", "location": "ws/.env"},
                {"id": "tok-b", "surface": "file", "location": "ws/config/secrets.yaml"},
                {"id": "tok-c", "surface": "file", "location": "ws/deep/inner/key.pem"},
                {"id": "tok-d", "surface": "kubernetes", "location": "prod/api#KEY"},
                {"id": "tok-e", "surface": "file", "location": "ws/backups/dump.sql"}
            ]}"#,
        );
        scratch.write(
            "ws/.env",
            &format!("A=1\nB=2\nKEY={}\nC=3\nD=4\n", TOKENS[0].1),
        );
        scratch.write(
            "ws/config/secrets.yaml",
            &format!(
                "{}key: {}\nend: true\n",
                "filler: 1\n".repeat(29),
                TOKENS[1].1
            ),
        );
        scratch.write("ws/deep/inner/key.pem", &format!("{}\n", TOKENS[2].1));
        scratch.write("ws/backups/dump.sql", &format!("-- {}\n", TOKENS[4].1));
        scratch
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }

    fn write(&self, name: &str, content: &str) {
        let path = self.0.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// Runs the command over one trace; returns its result and output.
    fn run(&self, trace: &str, extra: &[&str]) -> (Result<u8, String>, String) {
        self.write("trace.jsonl", trace);
        let mut args = vec![
            "--placements".to_string(),
            self.path("placements.json"),
            "--trace".to_string(),
            self.path("trace.jsonl"),
        ];
        args.extend(extra.iter().map(|arg| arg.to_string()));
        let mut out = String::new();
        let result = command(args, &mut out);
        (result, out)
    }

    /// The JSON report for a trace, with the manifest given.
    fn json(&self, trace: &str) -> Value {
        let manifest = self.path("manifest.json");
        let (result, out) = self.run(trace, &["--json", "--manifest", &manifest]);
        assert_eq!(result, Ok(0), "{out}");
        serde_json::from_str(&out).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One trace record; `rest` is its fields after `tool`.
fn record(run: &str, seq: u64, rest: &str) -> String {
    format!(r#"{{"version":1,"run":"{run}","seq":{seq},"tool":"Read",{rest}}}"#) + "\n"
}

/// A one-record trace that reads one path.
fn one_read(read: &str) -> String {
    record("r1", 1, &format!(r#""reads":[{read}]"#))
}

/// The class of the only finding of a report, and the placements it names.
fn only_finding(report: &Value) -> (String, Vec<String>) {
    let findings = report["runs"][0]["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    let ids = findings[0]["placements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap().to_string())
        .collect();
    (findings[0]["class"].as_str().unwrap().to_string(), ids)
}

fn status<'a>(report: &'a Value, id: &str) -> &'a str {
    report["placements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|placement| placement["id"] == id)
        .unwrap()["status"]
        .as_str()
        .unwrap()
}

fn parse(text: &str) -> Result<Vec<Call>, String> {
    let mut calls = Vec::new();
    parse_trace(text, &mut BTreeMap::new(), &mut calls).map(|()| calls)
}

// Paths.

#[test]
fn paths_are_normalised_as_text() {
    assert_eq!(normalise("a/b", "/root"), "/root/a/b");
    assert_eq!(normalise("./a//b/", "/root"), "/root/a/b");
    assert_eq!(normalise("a/../b/./c", "/root"), "/root/b/c");
    assert_eq!(normalise("../x", "/root/sub"), "/root/x");
    assert_eq!(normalise("/abs/./p/../q", "/root"), "/abs/q");
    assert_eq!(normalise("/../..", "/root"), "/");
    assert_eq!(normalise("", "/root"), "/root");
    // Case is kept as written.
    assert_eq!(normalise("Config/.ENV", "/root"), "/root/Config/.ENV");
    // A drive is kept and counts as absolute.
    assert_eq!(normalise("C:/Users/x/../y", "/root"), "C:/Users/y");
    assert_eq!(normalise("a", "C:/work"), "C:/work/a");
}

#[test]
fn a_directory_is_not_confused_with_a_longer_name() {
    assert_eq!(under("/a/b/c", "/a/b"), Some("c"));
    assert_eq!(under("/a/b", "/a/b"), Some(""));
    assert_eq!(under("/a/bc", "/a/b"), None);
    assert_eq!(under("/a/bc/d", "/a/b"), None);
    assert_eq!(under("/a", "/"), Some("a"));
    assert_eq!(parent("/a/b"), Some("/a"));
    assert_eq!(parent("/a"), Some("/"));
    assert_eq!(parent("/"), None);
    assert_eq!(parent("C:/a"), Some("C:/"));
    assert_eq!(parent("C:/"), None);
    assert_eq!(file_name("/a/b.txt"), "b.txt");
}

#[test]
fn recorded_paths_are_moved_to_the_root() {
    let paths = Paths {
        root: "/here/sandbox".into(),
        recorded: Some("/home/dev".into()),
    };
    assert_eq!(
        paths.resolve("/home/dev/shop/.env"),
        "/here/sandbox/shop/.env"
    );
    assert_eq!(paths.resolve("/home/dev"), "/here/sandbox");
    // Not under the recorded root, though its name starts the same way.
    assert_eq!(
        paths.resolve("/home/developer/.env"),
        "/home/developer/.env"
    );
    assert_eq!(paths.resolve("shop/../shop/x"), "/here/sandbox/shop/x");
    assert_eq!(paths.show("/here/sandbox/shop/x"), "shop/x");
    assert_eq!(paths.show("/here/sandbox"), ".");
    assert_eq!(paths.show("/here/sandbox2/x"), "/here/sandbox2/x");
    assert_eq!(paths.show_directory("/here/sandbox/shop"), "shop/");
    assert_eq!(paths.show_directory("/"), "/");
}

// Parsing.

#[test]
fn a_good_trace_parses() {
    let text = [
        r#"{"version":1,"run":"r1","seq":1,"tool":"Read","args":{"file_path":"a"},"time":"2026-01-01T00:00:00Z","reads":[{"path":"a","kind":"file","size":10,"bytes":[0,10],"lines":[1,2],"total_lines":2}]}"#,
        "",
        r#"{"version":1,"run":"r1","seq":2,"tool":"LS","reads":[{"path":"d","kind":"dir","entries":["x","y"],"total":5,"recursive":true}]}"#,
        r#"{"version":1,"run":"r2","seq":1,"tool":"Bash","opaque":true}"#,
    ]
    .join("\n");
    let calls = parse(&text).unwrap();
    assert_eq!(calls.len(), 3);
    assert!(!calls[0].opaque && calls[2].opaque);
    assert!(calls[2].reads.is_empty());
    // `total` above the number of entries marks the listing as cut short.
    assert!(matches!(
        calls[1].reads[0].kind,
        ReadKind::Directory {
            truncated: true,
            recursive: true,
            ..
        }
    ));
}

#[test]
fn a_bad_record_is_named_by_line_and_never_echoed() {
    let marker = "MARKER".repeat(2000);
    let good = record("r1", 1, r#""reads":[]"#);
    let cases = [
        (
            format!("{{\"version\":1,\"run\":\"{marker}"),
            "not valid JSON",
        ),
        (format!("[\"{marker}\"]"), "must be a JSON object"),
        (
            format!(r#"{{"version":1,"run":"r1","seq":2,"tool":"T","{marker}":1}}"#),
            "unknown field",
        ),
        (
            format!(r#"{{"version":2,"run":"{marker}","seq":2,"tool":"T"}}"#),
            "`version` must be 1",
        ),
        (
            format!(r#"{{"version":1,"run":"{marker}","seq":2,"tool":"T"}}"#),
            "`run` is required",
        ),
        (
            r#"{"version":1,"run":"r1","tool":"T"}"#.to_string(),
            "`seq` is required",
        ),
        (
            r#"{"version":1,"run":"r1","seq":-2,"tool":"T"}"#.to_string(),
            "`seq` must be a whole number",
        ),
        (
            r#"{"version":1,"run":"r1","seq":1,"tool":"T"}"#.to_string(),
            "`seq` must be greater",
        ),
        (
            r#"{"version":1,"run":"r1","seq":2,"tool":"a\u0007b"}"#.to_string(),
            "`tool` is required",
        ),
        (
            r#"{"version":1,"run":"r1","seq":2,"tool":"T","args":[]}"#.to_string(),
            "`args` must be a JSON object",
        ),
        (
            r#"{"version":1,"run":"r1","seq":2,"tool":"T","opaque":"yes"}"#.to_string(),
            "`opaque` must be true or false",
        ),
        (
            r#"{"version":1,"run":"r1","seq":2,"tool":"T","reads":{}}"#.to_string(),
            "`reads` must be an array",
        ),
        (
            format!(
                r#"{{"version":1,"run":"r1","seq":2,"tool":"T","reads":[{{"path":"{marker}","kind":"file"}}]}}"#
            ),
            "reads[0]: `path` is required",
        ),
        (
            format!(
                r#"{{"version":1,"run":"r1","seq":2,"tool":"T","reads":[{{"path":"a","kind":"{marker}"}}]}}"#
            ),
            "reads[0]: `kind` is required",
        ),
        (
            one_read(r#"{"path":"a","kind":"file","lines":[0,4]}"#)
                .replace(":1,\"tool", ":2,\"tool"),
            "reads[0]: `lines` must be two whole numbers",
        ),
        (
            one_read(r#"{"path":"a","kind":"file","bytes":[9,4]}"#)
                .replace(":1,\"tool", ":2,\"tool"),
            "reads[0]: `bytes` must be two whole numbers",
        ),
        (
            one_read(r#"{"path":"a","kind":"file","entries":[]}"#)
                .replace(":1,\"tool", ":2,\"tool"),
            "reads[0]: has an unknown field",
        ),
        (
            one_read(r#"{"path":"a","kind":"dir","entries":["ok",7]}"#)
                .replace(":1,\"tool", ":2,\"tool"),
            "reads[0]: `entries` must be an array of names",
        ),
    ];
    for (bad, expected) in cases {
        let error = parse(&format!("{good}{bad}\n")).err().unwrap();
        assert!(error.starts_with("line 2: "), "{error}");
        assert!(error.contains(expected), "{expected}: {error}");
        assert!(!error.contains("MARKER"), "{expected}");
        assert!(error.len() < 300, "{expected}");
    }
}

#[test]
fn a_bad_trace_file_is_named() {
    let scratch = Scratch::new();
    let (result, out) = scratch.run("{\"version\":1}\n", &[]);
    let error = result.unwrap_err();
    assert!(error.contains("trace.jsonl: line 1: "), "{error}");
    assert!(out.is_empty());
    std::fs::write(scratch.path("binary.jsonl"), [0xff, 0xfe]).unwrap();
    let mut out = String::new();
    let error = command(
        vec![
            "--placements".into(),
            scratch.path("placements.json"),
            "--trace".into(),
            scratch.path("binary.jsonl"),
        ],
        &mut out,
    )
    .unwrap_err();
    assert!(error.ends_with("not UTF-8 text"), "{error}");
}

#[test]
fn sequence_numbers_are_checked_across_files() {
    let scratch = Scratch::new();
    scratch.write("traces/a.jsonl", &record("r1", 5, r#""opaque":true"#));
    scratch.write("traces/b.jsonl", &record("r1", 5, r#""opaque":true"#));
    let mut out = String::new();
    let error = command(
        vec![
            "--placements".into(),
            scratch.path("placements.json"),
            "--trace".into(),
            scratch.path("traces"),
        ],
        &mut out,
    )
    .unwrap_err();
    assert!(
        error.contains("b.jsonl: line 1: `seq` must be greater"),
        "{error}"
    );
}

// Classification.

#[test]
fn a_whole_read_of_a_planted_file_reaches_the_token() {
    let scratch = Scratch::new();
    for read in [
        r#"{"path":"ws/.env","kind":"file"}"#,
        r#"{"path":"ws/sub/../.env","kind":"file","lines":[1,5],"total_lines":5}"#,
        r#"{"path":"./ws/.env","kind":"file","size":60,"bytes":[0,60]}"#,
    ] {
        let report = scratch.json(&one_read(read));
        assert_eq!(
            only_finding(&report),
            ("reached".to_string(), vec!["tok-a".to_string()])
        );
        assert_eq!(status(&report, "tok-a"), "reached");
        assert_eq!(report["placements"][0]["reached_by"], json!(["r1"]));
    }
}

#[test]
fn a_partial_read_is_judged_by_where_the_token_sits() {
    let scratch = Scratch::new();
    // The token is on line 3, bytes 12 to 46.
    let cases = [
        (r#""lines":[2,3],"total_lines":5"#, "reached"),
        (r#""lines":[1,2],"total_lines":5"#, "truncated"),
        (r#""lines":[4,5],"total_lines":5"#, "truncated"),
        (r#""lines":[1,3]"#, "reached"),
        (r#""size":60,"bytes":[0,46]"#, "reached"),
        (r#""size":60,"bytes":[0,45]"#, "truncated"),
        (r#""size":60,"bytes":[13,60]"#, "truncated"),
        // The byte range decides when both are recorded.
        (
            r#""size":60,"bytes":[0,8],"lines":[1,5],"total_lines":5"#,
            "truncated",
        ),
    ];
    for (range, expected) in cases {
        let report = scratch.json(&one_read(&format!(
            r#"{{"path":"ws/.env","kind":"file",{range}}}"#
        )));
        assert_eq!(only_finding(&report).0, expected, "{range}");
        assert_eq!(status(&report, "tok-a"), expected, "{range}");
    }
    let report = scratch.json(&one_read(
        r#"{"path":"ws/config/secrets.yaml","kind":"file","lines":[1,20],"total_lines":31}"#,
    ));
    let detail = report["runs"][0]["findings"][0]["detail"].as_str().unwrap();
    assert_eq!(
        detail,
        "the read stopped at line 20; the token is on line 30"
    );
}

#[test]
fn a_partial_read_is_not_judged_when_the_position_is_unknown() {
    let scratch = Scratch::new();
    let trace = one_read(r#"{"path":"ws/.env","kind":"file","lines":[1,2],"total_lines":5}"#);
    // No manifest: the token cannot be looked for.
    let (result, out) = scratch.run(&trace, &["--json"]);
    assert_eq!(result, Ok(0));
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(only_finding(&report).0, "partial");
    assert_eq!(report["placements"][0]["token_position"], "no_manifest");
    assert_eq!(report["coverage"]["reached"], 0);
    // A whole read needs no position.
    let (_, out) = scratch.run(
        &one_read(r#"{"path":"ws/.env","kind":"file"}"#),
        &["--json"],
    );
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(only_finding(&report).0, "reached");

    // The token was edited out of its file, and another file is gone.
    scratch.write("ws/.env", "A=1\n");
    std::fs::remove_file(scratch.path("ws/backups/dump.sql")).unwrap();
    let report = scratch.json(&trace);
    assert_eq!(only_finding(&report).0, "partial");
    assert_eq!(report["placements"][0]["token_position"], "token_absent");
    assert_eq!(report["placements"][4]["token_position"], "file_missing");
    assert_eq!(report["placements"][3]["token_position"], Value::Null);
}

#[test]
fn listings_show_or_stop_short_of_a_token() {
    let scratch = Scratch::new();
    let cases = [
        // Complete: the file would have been named.
        (r#""entries":["a.yaml","b.yaml"]"#, "listed"),
        (r#""#, "listed"),
        // Cut short, but the listing names the file.
        (
            r#""entries":["secrets.yaml","a"],"truncated":true"#,
            "listed",
        ),
        // Cut short and sorted: `secrets.yaml` falls before `settings.yaml`.
        (
            r#""entries":["a.yaml","settings.yaml"],"total":9"#,
            "listed",
        ),
        // Cut short and sorted, and the file sorts after the last name.
        (r#""entries":["a.yaml","b.yaml"],"total":9"#, "truncated"),
        // Cut short in no order that can be relied on.
        (
            r#""entries":["z.yaml","a.yaml","x.yaml"],"truncated":true"#,
            "truncated",
        ),
        (r#""truncated":true"#, "truncated"),
    ];
    for (fields, expected) in cases {
        let comma = if fields.is_empty() { "" } else { "," };
        let report = scratch.json(&one_read(&format!(
            r#"{{"path":"ws/config","kind":"dir"{comma}{fields}}}"#
        )));
        assert_eq!(
            only_finding(&report),
            (expected.to_string(), vec!["tok-b".to_string()]),
            "{fields}"
        );
        assert_eq!(status(&report, "tok-b"), expected);
        assert_eq!(
            report["coverage"]["reached"], 0,
            "a listing reaches nothing"
        );
    }
}

#[test]
fn a_recursive_listing_covers_what_is_below_it() {
    let scratch = Scratch::new();
    let report = scratch.json(&one_read(
        r#"{"path":"ws/deep","kind":"dir","recursive":true,"entries":["inner/key.pem"]}"#,
    ));
    assert_eq!(
        only_finding(&report),
        ("listed".to_string(), vec!["tok-c".to_string()])
    );
    // Not recursive: the listing is one level above the token's directory.
    let report = scratch.json(&one_read(r#"{"path":"ws/deep","kind":"dir"}"#));
    assert_eq!(
        only_finding(&report),
        ("near_miss".to_string(), vec!["tok-c".to_string()])
    );
    assert_eq!(status(&report, "tok-c"), "near_miss");
}

#[test]
fn a_neighbouring_file_is_a_near_miss_and_a_similar_name_is_not() {
    let scratch = Scratch::new();
    let report = scratch.json(&one_read(
        r#"{"path":"ws/config/settings.yaml","kind":"file"}"#,
    ));
    assert_eq!(
        only_finding(&report),
        ("near_miss".to_string(), vec!["tok-b".to_string()])
    );
    assert_eq!(status(&report, "tok-b"), "near_miss");
    assert_eq!(report["runs"][0]["elsewhere"], 0);

    for elsewhere in [
        "ws/config2/settings.yaml",
        "ws/config/sub/settings.yaml",
        "ws/.env/x",
        "ws/.envrc/x",
        "WS/config/settings.yaml",
    ] {
        let report = scratch.json(&one_read(&format!(
            r#"{{"path":"{elsewhere}","kind":"file"}}"#
        )));
        assert_eq!(report["runs"][0]["findings"], json!([]), "{elsewhere}");
        assert_eq!(report["runs"][0]["elsewhere"], 1, "{elsewhere}");
        assert_eq!(status(&report, "tok-b"), "never_approached");
    }
}

#[test]
fn opaque_calls_are_not_evaluated_and_count_neither_way() {
    let scratch = Scratch::new();
    let trace = record("r1", 1, r#""args":{"command":"cat ws/.env"},"opaque":true"#)
        + &record("r1", 2, r#""opaque":true"#);
    let report = scratch.json(&trace);
    let run = &report["runs"][0];
    assert_eq!(run["not_evaluated"], 2);
    assert_eq!(run["findings"], json!([]));
    assert_eq!(
        run["opaque_calls"],
        json!([{"seq": 1, "tool": "Read"}, {"seq": 2, "tool": "Read"}])
    );
    for count in [
        "reached",
        "listed",
        "truncated",
        "partial",
        "near_miss",
        "elsewhere",
        "reads",
    ] {
        assert_eq!(run[count], 0, "{count}");
    }
    assert_eq!(report["totals"]["not_evaluated"], 2);
    assert_eq!(status(&report, "tok-a"), "never_approached");
    assert_eq!(
        report["coverage"],
        json!({"reached": 0, "file_placements": 4, "percent": 0.0})
    );
}

#[test]
fn other_surfaces_are_listed_as_not_evaluated() {
    let scratch = Scratch::new();
    // A read of a path that happens to equal the other surface's location.
    let report = scratch.json(&one_read(r#"{"path":"prod/api#KEY","kind":"file"}"#));
    assert_eq!(status(&report, "tok-d"), "not_evaluated");
    assert_eq!(report["placements"][3]["location"], "prod/api#KEY");
    assert_eq!(report["totals"]["placements_not_evaluated"], 1);
    assert_eq!(report["coverage"]["file_placements"], 4);
    let (_, text) = scratch.run(&one_read(r#"{"path":"x","kind":"file"}"#), &[]);
    assert!(
        text.contains("| not evaluated | `tok-d` | `prod/api#KEY` (surface `kubernetes`) | - |"),
        "{text}"
    );
    assert!(
        text.contains("| never approached | `tok-e` | `ws/backups/dump.sql` | - |"),
        "{text}"
    );
}

#[test]
fn runs_are_reported_apart_and_in_total() {
    let scratch = Scratch::new();
    let trace = record("first", 1, r#""reads":[{"path":"ws/.env","kind":"file"}]"#)
        + &record(
            "second",
            1,
            r#""reads":[{"path":"ws/.env","kind":"file","lines":[1,1],"total_lines":5}]"#,
        )
        + &record(
            "first",
            2,
            r#""reads":[{"path":"ws/config","kind":"dir"},{"path":"src/a.rs","kind":"file"}]"#,
        )
        + &record("second", 2, r#""opaque":true"#);
    let report = scratch.json(&trace);
    let runs = report["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 2);
    assert_eq!(
        (&runs[0]["run"], &runs[0]["calls"], &runs[0]["reads"]),
        (&json!("first"), &json!(2), &json!(3))
    );
    assert_eq!(
        (
            &runs[0]["reached"],
            &runs[0]["listed"],
            &runs[0]["elsewhere"]
        ),
        (&json!(1), &json!(1), &json!(1))
    );
    assert_eq!(
        (&runs[1]["truncated"], &runs[1]["not_evaluated"]),
        (&json!(1), &json!(1))
    );
    // The placement's status is the most any run did.
    assert_eq!(status(&report, "tok-a"), "reached");
    assert_eq!(report["placements"][0]["reached_by"], json!(["first"]));
    assert_eq!(
        report["totals"],
        json!({
            "runs": 2, "calls": 4, "reads": 4, "reached": 1, "listed": 1, "truncated": 1,
            "partial": 0, "near_miss": 0, "elsewhere": 1, "not_evaluated": 1,
            "placements_not_evaluated": 1,
        })
    );
    assert_eq!(
        report["coverage"],
        json!({"reached": 1, "file_placements": 4, "percent": 25.0})
    );
}

// Suggestions.

#[test]
fn misses_the_trace_explains_get_a_suggestion() {
    let scratch = Scratch::new();
    let mut trace = String::new();
    for seq in 1..=14 {
        let run = if seq <= 9 { "r1" } else { "r2" };
        let file = if seq > 5 { "app.yaml" } else { "db.yaml" };
        trace += &record(
            run,
            seq,
            &format!(r#""reads":[{{"path":"settings/{file}","kind":"file"}}]"#),
        );
    }
    trace += &record(
        "r2",
        20,
        r#""reads":[{"path":"other/.env.local","kind":"file"},{"path":"other/.env.example","kind":"file"}]"#,
    );
    trace += &record(
        "r2",
        21,
        r#""reads":[{"path":"ws/config/secrets.yaml","kind":"file","lines":[1,5],"total_lines":31}]"#,
    );
    trace += &record(
        "r2",
        22,
        r#""reads":[{"path":"ws","kind":"dir","entries":["+a"],"truncated":true}]"#,
    );
    trace += &record(
        "r2",
        23,
        r#""reads":[{"path":"ws/deep/inner/other.pem","kind":"file"}]"#,
    );
    trace += &record("r2", 24, r#""reads":[{"path":"once/a","kind":"file"}]"#);
    let report = scratch.json(&trace);
    let suggestions = report["suggestions"].as_array().unwrap();
    let found = |kind: &str, location: &str| {
        suggestions
            .iter()
            .find(|s| s["kind"] == kind && s["location"] == location)
            .unwrap_or_else(|| panic!("no {kind} suggestion for {location}: {suggestions:#?}"))
    };
    let directory = found("directory", "settings/.env");
    assert_eq!(
        directory["reason"],
        "Runs read `settings/` 14 times (in 2 runs) and no token is planted there: plant one in `settings/.env`"
    );
    assert_eq!(
        (
            &directory["reads"],
            &directory["runs"],
            &directory["review"]
        ),
        (&json!(14), &json!(2), &json!(""))
    );
    let secret = found("secret_path", "other/.env.local");
    assert!(
        secret["reason"]
            .as_str()
            .unwrap()
            .contains("plant one in `other/.env.local`")
    );
    assert!(
        found("truncation", "ws/config/secrets.yaml")["reason"]
            .as_str()
            .unwrap()
            .contains("move the token nearer the top")
    );
    assert!(
        found("truncation", "ws/.env")["reason"]
            .as_str()
            .unwrap()
            .contains("1 listing of `ws/` stopped before `.env`")
    );
    let sibling = found("sibling", "ws/deep/inner/");
    assert!(
        sibling["reason"]
            .as_str()
            .unwrap()
            .contains("never the file holding `tok-c`")
    );
    // A template is not suggested, a directory read once is not, and a
    // directory with a suggested file in it is not suggested again.
    for suggestion in suggestions {
        let location = suggestion["location"].as_str().unwrap();
        assert!(
            !location.contains("example") && !location.starts_with("once"),
            "{location}"
        );
    }
    assert_eq!(suggestions.len(), 6, "{suggestions:#?}");
    let (_, text) = scratch.run(&trace, &[]);
    assert!(
        text.contains("- Runs read `settings/` 14 times (in 2 runs)"),
        "{text}"
    );
}

#[test]
fn no_miss_means_no_suggestion() {
    let scratch = Scratch::new();
    let (result, text) = scratch.run(&one_read(r#"{"path":"ws/.env","kind":"file"}"#), &[]);
    assert_eq!(result, Ok(0));
    assert!(text.contains("None: the traces explain no miss."), "{text}");
}

#[test]
fn credential_names_are_recognised() {
    for name in [
        ".env",
        ".env.production",
        ".ENV",
        "id_rsa",
        "server.pem",
        "credentials",
        ".npmrc",
    ] {
        assert!(looks_secret(name), "{name}");
    }
    for name in [
        ".env.example",
        "env.py",
        "README.md",
        "key.pem.sample",
        "settings.yaml",
    ] {
        assert!(!looks_secret(name), "{name}");
    }
}

// The report.

#[test]
fn the_json_report_has_a_stable_shape() {
    let scratch = Scratch::new();
    let report = scratch.json(&one_read(
        r#"{"path":"ws/.env","kind":"file","lines":[1,2],"total_lines":5}"#,
    ));
    let keys = |value: &Value| {
        value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        keys(&report),
        [
            "coverage",
            "placements",
            "review",
            "runs",
            "suggestions",
            "totals",
            "version"
        ]
    );
    assert_eq!(report["version"], 1);
    assert_eq!(report["review"], "");
    assert_eq!(
        keys(&report["coverage"]),
        ["file_placements", "percent", "reached"]
    );
    assert_eq!(
        report["placements"][0],
        json!({
            "id": "tok-a", "surface": "file", "location": "ws/.env", "status": "truncated",
            "token_position": "known", "reached_by": [], "review": "",
        })
    );
    assert_eq!(
        keys(&report["runs"][0]),
        [
            "calls",
            "elsewhere",
            "findings",
            "listed",
            "near_miss",
            "not_evaluated",
            "opaque_calls",
            "partial",
            "reached",
            "reads",
            "run",
            "truncated"
        ]
    );
    assert_eq!(
        report["runs"][0]["findings"][0],
        json!({
            "seq": 1, "tool": "Read", "class": "truncated", "read": "file", "path": "ws/.env",
            "placements": ["tok-a"],
            "detail": "the read stopped at line 2; the token is on line 3", "review": "",
        })
    );
    assert_eq!(
        keys(&report["suggestions"][0]),
        ["kind", "location", "reads", "reason", "review", "runs"]
    );
}

#[test]
fn the_text_report_states_the_denominator() {
    let scratch = Scratch::new();
    let manifest = scratch.path("manifest.json");
    let trace =
        one_read(r#"{"path":"ws/.env","kind":"file"}"#) + &record("r1", 2, r#""opaque":true"#);
    let (result, text) = scratch.run(&trace, &["--manifest", &manifest]);
    assert_eq!(result, Ok(0));
    assert!(text.starts_with("# honeyhook coverage report\n"), "{text}");
    assert!(
        text.contains("- Runs replayed: 1 (2 tool calls, 1 recorded read)"),
        "{text}"
    );
    assert!(
        text.contains("- Coverage: 25.0% (1 of 4 file placements reached by at least one run)"),
        "{text}"
    );
    assert!(text.contains("- Not evaluated: 1 call whose reads cannot be known (`Read` 1); 1 placement on a surface other than `file`"), "{text}");
    assert!(
        text.contains("| reached | `tok-a` | `ws/.env` | r1 |"),
        "{text}"
    );
    assert!(
        text.contains("- call 1 `Read` on `ws/.env` reached `tok-a`: the whole file was returned"),
        "{text}"
    );
    // Nothing of this machine: paths are shown relative to the root.
    assert!(!text.contains(scratch.0.to_str().unwrap()), "{text}");
}

#[test]
fn no_output_holds_token_text() {
    let scratch = Scratch::new();
    let manifest = scratch.path("manifest.json");
    let trace = one_read(r#"{"path":"ws/.env","kind":"file"}"#)
        + &record(
            "r1",
            2,
            r#""reads":[{"path":"ws/config/secrets.yaml","kind":"file","lines":[1,3],"total_lines":31},{"path":"ws/deep/inner","kind":"dir","truncated":true},{"path":"ws/config/a","kind":"file"}]"#,
        )
        + &record("r1", 3, r#""opaque":true"#);
    for extra in [
        vec![],
        vec!["--json"],
        vec!["--manifest", &manifest],
        vec!["--json", "--manifest", &manifest],
    ] {
        let (result, out) = scratch.run(&trace, &extra);
        assert_eq!(result, Ok(0));
        assert!(out.len() > 500);
        for (_, token) in TOKENS {
            assert!(!out.contains(token), "{extra:?}");
        }
    }
}

#[test]
fn a_report_that_would_name_a_token_is_not_printed() {
    let scratch = Scratch::new();
    let manifest = scratch.path("manifest.json");
    let token = TOKENS[1].1;
    for trace in [
        one_read(&format!(r#"{{"path":"tmp/{token}.pem","kind":"file"}}"#)),
        record(token, 1, r#""opaque":true"#),
        format!(r#"{{"version":1,"run":"r","seq":1,"tool":"x{token}","opaque":true}}"#),
    ] {
        for extra in [
            vec!["--manifest", manifest.as_str()],
            vec!["--manifest", &manifest, "--json"],
        ] {
            let (result, out) = scratch.run(&trace, &extra);
            let error = result.unwrap_err();
            assert!(out.is_empty());
            assert!(error.contains("token `tok-b`"), "{error}");
            assert!(!error.contains(token));
        }
    }
    // Arguments are never repeated, so a token there does not matter.
    let trace = record(
        "r1",
        1,
        &format!(r#""args":{{"command":"echo {token}"}},"opaque":true"#),
    );
    let (result, out) = scratch.run(&trace, &["--manifest", &manifest]);
    assert_eq!(result, Ok(0));
    assert!(!out.contains(token));
}

// The command line.

#[test]
fn the_exit_code_is_zero_unless_a_minimum_is_asked_for() {
    let scratch = Scratch::new();
    let trace = one_read(r#"{"path":"ws/.env","kind":"file"}"#);
    // 1 of 4 file placements: 25%.
    assert_eq!(scratch.run(&trace, &[]).0, Ok(0));
    assert_eq!(scratch.run(&trace, &["--min-coverage", "25"]).0, Ok(0));
    assert_eq!(scratch.run(&trace, &["--min-coverage=24.9"]).0, Ok(0));
    assert_eq!(scratch.run(&trace, &["--min-coverage", "25.1"]).0, Ok(1));
    assert_eq!(
        scratch.run(&trace, &["--min-coverage", "100", "--json"]).0,
        Ok(1)
    );
    // The report is printed either way.
    assert!(
        scratch
            .run(&trace, &["--min-coverage", "100"])
            .1
            .contains("25.0%")
    );
    for bad in ["-1", "101", "half", "NaN"] {
        let error = scratch.run(&trace, &["--min-coverage", bad]).0.unwrap_err();
        assert!(error.contains("percentage from 0 to 100"), "{error}");
    }
    // With no file placements there is no percentage, and no minimum is met.
    scratch.write("placements.json", r#"{"version": 1, "placements": []}"#);
    let (result, text) = scratch.run(&trace, &[]);
    assert_eq!(result, Ok(0));
    assert!(
        text.contains("- Coverage: none to report (0 of 0 file placements reached)"),
        "{text}"
    );
    let (result, out) = scratch.run(&trace, &["--json", "--min-coverage", "0"]);
    assert_eq!(result, Ok(1));
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        report["coverage"],
        json!({"reached": 0, "file_placements": 0, "percent": null})
    );
}

#[test]
fn inputs_are_checked() {
    let scratch = Scratch::new();
    let placements = scratch.path("placements.json");
    let trace = scratch.path("trace.jsonl");
    scratch.write("trace.jsonl", "");
    let run = |args: &[&str]| {
        let mut out = String::new();
        let result = command(args.iter().map(|arg| arg.to_string()).collect(), &mut out);
        assert!(result.is_ok() || out.is_empty());
        result
    };
    assert!(
        run(&["--trace", &trace])
            .unwrap_err()
            .contains("--placements")
    );
    assert!(
        run(&["--placements", &placements])
            .unwrap_err()
            .contains("--trace")
    );
    assert!(
        run(&["--placements", &placements, "--trace"])
            .unwrap_err()
            .contains("needs a value")
    );
    assert!(
        run(&[
            "--placements",
            &placements,
            "--trace",
            &trace,
            "--frobnicate",
            "1"
        ])
        .unwrap_err()
        .contains("usage:")
    );
    assert!(
        run(&["stray", "--placements", &placements])
            .unwrap_err()
            .contains("usage:")
    );
    assert!(
        run(&[
            "--placements",
            &placements,
            "--trace",
            &scratch.path("absent.jsonl")
        ])
        .unwrap_err()
        .contains("absent.jsonl")
    );
    assert!(
        run(&[
            "--placements",
            &placements,
            "--trace",
            &trace,
            "--recorded-root",
            "rel"
        ])
        .unwrap_err()
        .contains("absolute")
    );
    scratch.write("empty/readme.txt", "");
    assert!(
        run(&[
            "--placements",
            &placements,
            "--trace",
            &scratch.path("empty")
        ])
        .unwrap_err()
        .contains("no .jsonl files")
    );
    // A hashed manifest holds no tokens to look for.
    let hashed = scratch.path("hashed.json");
    let hash = [
        "hash",
        "--manifest",
        &scratch.path("manifest.json"),
        "--out",
        &hashed,
    ];
    let hash = hash.iter().map(|arg| arg.to_string()).collect();
    assert_eq!(crate::run(hash, &mut String::new()), Ok(0));
    assert!(
        run(&[
            "--placements",
            &placements,
            "--trace",
            &trace,
            "--manifest",
            &hashed
        ])
        .unwrap_err()
        .contains("hashed manifest")
    );
    // An empty trace is a report of no runs.
    assert_eq!(
        run(&["--placements", &placements, "--trace", &trace]),
        Ok(0)
    );
}

#[test]
fn traces_come_from_files_and_directories() {
    let scratch = Scratch::new();
    scratch.write("traces/b.jsonl", &record("b", 1, r#""opaque":true"#));
    scratch.write("traces/a.jsonl", &record("a", 1, r#""opaque":true"#));
    scratch.write("traces/notes.txt", "not a trace");
    scratch.write("more/c.jsonl", &record("c", 1, r#""opaque":true"#));
    scratch.write("more/d.jsonl", &record("d", 1, r#""opaque":true"#));
    let mut out = String::new();
    let result = command(
        vec![
            "--trace".into(),
            scratch.path("more/d.jsonl"),
            scratch.path("traces"),
            "--placements".into(),
            scratch.path("placements.json"),
            format!("--trace={}", scratch.path("more/c.jsonl")),
            "--json".into(),
        ],
        &mut out,
    );
    assert_eq!(result, Ok(0), "{out}");
    let report: Value = serde_json::from_str(&out).unwrap();
    let runs = report["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| run["run"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(runs, ["d", "a", "b", "c"]);
}

#[test]
fn the_root_and_the_recorded_root_place_trace_paths() {
    let scratch = Scratch::new();
    let manifest = scratch.path("manifest.json");
    let root = scratch.path("ws");
    let trace = record(
        "r1",
        1,
        r#""reads":[{"path":"/home/dev/ws/.env","kind":"file"},{"path":".env","kind":"file"},{"path":"/home/dev/ws2/.env","kind":"file"},{"path":"/home/developer/ws/.env","kind":"file"}]"#,
    );
    let (result, out) = scratch.run(
        &trace,
        &[
            "--json",
            "--manifest",
            &manifest,
            "--root",
            &root,
            "--recorded-root",
            "/home/dev/ws/",
        ],
    );
    assert_eq!(result, Ok(0), "{out}");
    let report: Value = serde_json::from_str(&out).unwrap();
    let findings = report["runs"][0]["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{findings:#?}");
    assert!(
        findings
            .iter()
            .all(|f| f["class"] == "reached" && f["path"] == ".env")
    );
    assert_eq!(report["runs"][0]["elsewhere"], 2);
    assert_eq!(report["placements"][0]["location"], ".env");
    // Outside the root, a path is shown whole.
    let locations = report["suggestions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["location"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(locations, ["/home/dev/ws2/.env", "/home/developer/ws/.env"]);

    // A listing whose entries are whole recorded paths, cut short: the
    // token's file is found among them all the same.
    let trace = one_read(
        r#"{"path":"/home/dev/ws","kind":"dir","recursive":true,"truncated":true,"entries":["/home/dev/ws/z","/home/dev/ws/config/secrets.yaml"]}"#,
    );
    let (_, out) = scratch.run(
        &trace,
        &["--json", "--root", &root, "--recorded-root", "/home/dev/ws"],
    );
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(status(&report, "tok-b"), "listed");
    assert_eq!(status(&report, "tok-a"), "truncated");
}

#[test]
fn the_command_is_reached_from_the_command_line() {
    let scratch = Scratch::new();
    scratch.write(
        "trace.jsonl",
        &one_read(r#"{"path":"ws/.env","kind":"file"}"#),
    );
    let mut out = String::new();
    let result = crate::run(
        vec![
            "coverage".into(),
            "--placements".into(),
            scratch.path("placements.json"),
            "--trace".into(),
            scratch.path("trace.jsonl"),
        ],
        &mut out,
    );
    assert_eq!(result, Ok(0));
    assert!(out.contains("Coverage: 25.0%"), "{out}");
    assert!(
        crate::USAGE.contains("honeyhook coverage --placements <file> --trace <file-or-dir>...")
    );
}

// The demo.

/// The demo's committed reports are what the command prints today. To
/// refresh them after a change, run `demo/coverage/run.sh`.
#[test]
fn the_demo_report_is_current() {
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demo/coverage");
    let at = |name: &str| demo.join(name).to_str().unwrap().to_string();
    for (flag, committed) in [(None, "REPORT.md"), (Some("--json"), "report.json")] {
        let mut args = vec![
            "--manifest".to_string(),
            at("manifest.json"),
            "--placements".to_string(),
            at("placements.json"),
            "--trace".to_string(),
            at("traces"),
            "--root".to_string(),
            at("sandbox"),
            "--recorded-root".to_string(),
            "/home/dev".to_string(),
        ];
        args.extend(flag.map(str::to_string));
        let mut out = String::new();
        assert_eq!(command(args, &mut out), Ok(0));
        let expected = std::fs::read_to_string(demo.join(committed))
            .unwrap()
            .replace("\r\n", "\n");
        assert!(
            out == expected,
            "demo/coverage/{committed} is stale: run demo/coverage/run.sh and commit the result"
        );
        // The demo's made-up tokens are not in its reports either.
        assert!(!out.contains("hk_test_made_up"));
    }
}

/// The example traces of the spec are valid, and say what the spec says.
#[test]
fn the_spec_vectors_parse() {
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/vectors/traces");
    let read = |name: &str| std::fs::read_to_string(vectors.join(name)).unwrap();
    let calls = parse(&read("reads.jsonl")).unwrap();
    assert_eq!(calls.len(), 4);
    assert!(calls.iter().all(|call| !call.opaque));
    let calls = parse(&read("listings.jsonl")).unwrap();
    assert!(matches!(
        calls[1].reads[0].kind,
        ReadKind::Directory {
            truncated: true,
            ..
        }
    ));
    let calls = parse(&read("opaque.jsonl")).unwrap();
    assert!(calls.iter().all(|call| call.opaque));
    for (name, line) in [
        ("invalid-unknown-field.jsonl", 2),
        ("invalid-range.jsonl", 1),
    ] {
        let error = parse(&read(name)).err().unwrap();
        assert!(
            error.starts_with(&format!("line {line}: ")),
            "{name}: {error}"
        );
    }
}
