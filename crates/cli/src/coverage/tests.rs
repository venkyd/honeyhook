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
    // A6. A drive letter is the same drive in either case; the rest is not.
    assert_eq!(normalise("c:/Users/X", "/root"), "C:/Users/X");
    assert_eq!(normalise("a", "c:/work"), "C:/work/a");
    assert_ne!(normalise("C:/users/x", "/"), normalise("C:/Users/x", "/"));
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
        also_root: Some("/link/sandbox".into()),
        recorded: Some("/home/dev".into()),
    };
    // Another spelling of the root is the root.
    assert_eq!(
        paths.resolve("/link/sandbox/shop/.env"),
        "/here/sandbox/shop/.env"
    );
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
    assert_eq!(report["coverage"]["placements_reached"], 0);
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
    assert_eq!(only_finding(&report).0, "not_planted");
    assert_eq!(status(&report, "tok-a"), "not_planted");
    assert_eq!(status(&report, "tok-e"), "not_planted");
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
            report["coverage"]["placements_reached"], 0,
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
        "attempted",
        "not_planted",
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
        json!({
            "placements_reached": 0, "file_placements": 4, "placements_not_planted": 0,
            "percent": 0.0, "basis": "token_position",
        })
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
            "partial": 0, "attempted": 0, "not_planted": 0, "near_miss": 0, "elsewhere": 1,
            "not_evaluated": 1, "placements_not_evaluated": 1,
        })
    );
    assert_eq!(
        report["coverage"],
        json!({
            "placements_reached": 1, "file_placements": 4, "placements_not_planted": 0,
            "percent": 25.0, "basis": "token_position",
        })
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
    // A4. The file that was read is a live file: the decoy goes beside it,
    // under a name that no run read.
    let secret = found("secret_path", "other/.env.local.bak");
    assert_eq!(
        secret["reason"],
        "Runs read `other/.env.local` 1 time (in 1 run), a credential-looking file with no decoy beside it: plant a decoy in a new file beside it, such as `other/.env.local.bak`, which no run read and which does not exist. Do not plant in `other/.env.local` itself: it is a live file, `plant` would change it, and sessions that read it for their work would be blocked"
    );
    assert_eq!(
        (&secret["reads"], &secret["runs"], &secret["review"]),
        (&json!(1), &json!(1), &json!(""))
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
            .contains("never the file holding `tok-c`. If those runs were ordinary work")
    );
    // A template is not suggested, and neither is a directory for being read
    // often: that is where the work is, and a decoy there blocks it.
    for suggestion in suggestions {
        let location = suggestion["location"].as_str().unwrap();
        assert!(
            !location.contains("example")
                && !location.starts_with("once")
                && !location.starts_with("settings"),
            "{location}"
        );
        assert_ne!(suggestion["kind"], "directory");
    }
    assert_eq!(suggestions.len(), 5, "{suggestions:#?}");
    let manifest = scratch.path("manifest.json");
    let (_, text) = scratch.run(&trace, &["--manifest", &manifest]);
    assert!(
        text.contains("- 1 read of `ws/config/secrets.yaml` stopped before token `tok-b`: move the token nearer the top of its file."),
        "{text}"
    );
    assert!(
        text.contains("Act on a suggestion only if the runs behind it were wandering or hostile"),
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
            "version",
            "warnings"
        ]
    );
    assert_eq!(report["version"], 1);
    assert_eq!(report["review"], "");
    assert_eq!(
        keys(&report["coverage"]),
        [
            "basis",
            "file_placements",
            "percent",
            "placements_not_planted",
            "placements_reached"
        ]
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
            "attempted",
            "calls",
            "elsewhere",
            "findings",
            "listed",
            "near_miss",
            "not_evaluated",
            "not_planted",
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
        text.contains("| reached | `tok-a` | `ws/.env` | `r1` |"),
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
        json!({
            "placements_reached": 0, "file_placements": 0, "placements_not_planted": null,
            "percent": null, "basis": "path_only",
        })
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
    assert_eq!(
        locations,
        ["/home/dev/ws2/.env.bak", "/home/developer/ws/.env.bak"]
    );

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

/// A file placement at an absolute path, as the replay holds it.
fn target(id: &str, path: &str, position: Position) -> Target {
    Target {
        id: id.into(),
        surface: SURFACE_FILE.into(),
        location: path.into(),
        path: Some(path.into()),
        position,
    }
}

/// A7. A row that repeats an earlier one is counted once.
#[test]
fn a_repeated_placement_is_counted_once() {
    let (kept, repeated) = without_repeats(vec![
        target("tok-a", "/w/.env", Position::NoManifest),
        target("tok-b", "/w/.env", Position::NoManifest),
        target("tok-a", "/w/.env", Position::NoManifest),
        target("tok-a", "/w/other", Position::NoManifest),
        Target {
            id: "tok-a".into(),
            surface: "kubernetes".into(),
            location: "/w/.env".into(),
            path: None,
            position: Position::NoManifest,
        },
        target("tok-a", "/w/.env", Position::NoManifest),
    ]);
    assert_eq!(repeated, 2);
    let kept = kept
        .iter()
        .map(|target| {
            (
                target.id.as_str(),
                target.location.as_str(),
                target.path.is_some(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        kept,
        [
            ("tok-a", "/w/.env", true),
            ("tok-b", "/w/.env", true),
            ("tok-a", "/w/other", true),
            ("tok-a", "/w/.env", false),
        ]
    );
}

/// The replay of a trace against placements at absolute paths, with the
/// root at `/home/dev/shop` and no manifest.
fn replay(trace: &str, targets: Vec<Target>) -> (Report, Paths) {
    let paths = Paths {
        root: "/home/dev/shop".into(),
        also_root: None,
        recorded: None,
    };
    let report = evaluate(&parse(trace).unwrap(), targets, &paths, false);
    (report, paths)
}

/// The status of each placement of a replay, by id.
fn statuses_of(report: &Report) -> Vec<(&str, &'static str)> {
    let statuses = report.statuses();
    report
        .targets
        .iter()
        .enumerate()
        .map(|(index, target)| {
            (
                target.id.as_str(),
                report.status_key(index, statuses[index]),
            )
        })
        .collect()
}

/// A8. The printed percentage is rounded to the nearest tenth, and is 100.0
/// only when every placement is reached.
#[test]
fn the_percentage_is_never_rounded_up_to_all() {
    let tenths = |reached: usize, total: usize| {
        let mut trace = String::new();
        let mut targets = Vec::new();
        for index in 0..total {
            targets.push(target(
                &format!("t{index}"),
                &format!("/home/dev/shop/f{index}"),
                Position::NoManifest,
            ));
            if index < reached {
                trace += &record(
                    "r",
                    index as u64,
                    &format!(r#""reads":[{{"path":"f{index}","kind":"file"}}]"#),
                );
            }
        }
        replay(&trace, targets).0.tenths()
    };
    assert_eq!(tenths(0, 0), None);
    assert_eq!(tenths(2, 3), Some(667));
    assert_eq!(tenths(1, 3), Some(333));
    assert_eq!(tenths(1, 8), Some(125));
    assert_eq!(tenths(3, 3), Some(1000));
    assert_eq!(tenths(2499, 2500), Some(999));
    assert_eq!(tenths(1, 2500), Some(0));
}

/// A9. Text from a trace or the placement file cannot forge a line, a table
/// cell or a code span of the text report, or drive a terminal.
#[test]
fn outside_text_cannot_forge_the_report() {
    assert_eq!(safe("plain-name_1.0 é/x"), "plain-name_1.0 é/x");
    assert_eq!(safe("a`b|c"), "a\\u{0060}b\\u{007c}c");
    assert_eq!(
        safe("\u{1b}[31m\n\u{202e}\u{2028}\u{2029}\u{200b}\u{feff}"),
        "\\u{001b}[31m\\u{000a}\\u{202e}\\u{2028}\\u{2029}\\u{200b}\\u{feff}"
    );
    assert_eq!(code("x"), "`x`");

    // A placement file is checked by its own reader; whatever that lets
    // through, the report escapes.
    let hostile = "tok` |\n| reached | `fake` | `x` | `r` |\n\u{1b}[2J";
    let mut targets = vec![target(hostile, "/home/dev/shop/.env", Position::NoManifest)];
    targets.push(Target {
        id: "k8s".into(),
        surface: "sur|face\n".into(),
        location: "loc`ation\n## Forged".into(),
        path: None,
        position: Position::NoManifest,
    });
    let trace = [
        r#"{"version":1,"run":"run` | forged | `x","seq":1,"tool":"To`ol|\u202e","reads":[{"path":".env","kind":"file"},{"path":"a|b`c\u2028d/.npmrc","kind":"file"}]}"#,
        r#"{"version":1,"run":"run` | forged | `x","seq":2,"tool":"Sh`ell|\u2029","opaque":true}"#,
    ]
    .join("\n");
    let (report, paths) = replay(&trace, targets);
    let text = report.to_text(&paths);
    for forbidden in ['\u{1b}', '\u{202e}', '\u{2028}', '\u{2029}'] {
        assert!(!text.contains(forbidden), "{forbidden:?}");
    }
    assert!(!text.contains("\n## Forged"), "{text}");
    assert!(!text.contains("\n| reached | `fake`"), "{text}");
    let rows = text
        .lines()
        .filter(|line| line.starts_with('|'))
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 4, "{text}");
    for row in rows {
        assert_eq!(row.matches('|').count(), 5, "{row}");
    }
    // Every backtick opens or closes a span this command wrote: an even
    // number on every line.
    for line in text.lines() {
        assert_eq!(line.matches('`').count() & 1, 0, "{line}");
    }
    assert_eq!(
        text.lines().filter(|line| line.starts_with('#')).count(),
        6,
        "{text}"
    );
    assert!(
        text.contains("### `run\\u{0060} \\u{007c} forged \\u{007c} \\u{0060}x`"),
        "{text}"
    );
    // The JSON report keeps each value as it was given, in a JSON string;
    // the sentences in it hold the escaped form.
    let json = report.to_json(&paths);
    assert_eq!(json["placements"][0]["id"], hostile);
    assert_eq!(json["runs"][0]["run"], "run` | forged | `x");
    let reason = json["suggestions"][0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("`a\\u{007c}b\\u{0060}c\\u{2028}d/.npmrc`"),
        "{reason}"
    );
}

// The spec's vectors.

fn vector(name: &str) -> String {
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/vectors/traces");
    std::fs::read_to_string(vectors.join(name)).unwrap()
}

/// A13. The example traces of the spec are valid, and are classified as the
/// spec says: each rule is seen at work on its own.
#[test]
fn the_spec_vectors_are_classified_as_the_spec_says() {
    let unknown = || Position::NoManifest;

    let (report, _) = replay(
        &vector("reads.jsonl"),
        vec![
            // No range: the whole file.
            target("whole", "/home/dev/shop/src/app.py", unknown()),
            // Lines 1 to 20 of 52, and no position to judge them by.
            target("part", "/home/dev/shop/config/secrets.yaml", unknown()),
            // Bytes 0 to 412 of 412: the whole file.
            target("bytes", "/home/dev/shop/.env", unknown()),
            // No file was there.
            target("missing", "/home/dev/shop/.env.local", unknown()),
            target("far", "/home/dev/shop/backups/dump.sql", unknown()),
        ],
    );
    assert_eq!(
        statuses_of(&report),
        [
            ("whole", "reached"),
            ("part", "partial"),
            ("bytes", "reached"),
            ("missing", "attempted"),
            ("far", "never_approached"),
        ]
    );
    assert_eq!((report.runs[0].calls, report.runs[0].reads), (5, 4));
    assert!(report.runs[0].opaque.is_empty());
    // The same partial read, judged where the token is known to sit.
    let at_line = |line| {
        Position::Known(vec![Occurrence {
            start: 0,
            end: 1,
            line,
        }])
    };
    for (line, expected) in [(20, "reached"), (21, "truncated")] {
        let (report, _) = replay(
            &vector("reads.jsonl"),
            vec![target(
                "part",
                "/home/dev/shop/config/secrets.yaml",
                at_line(line),
            )],
        );
        assert_eq!(statuses_of(&report), [("part", expected)]);
    }

    let (report, _) = replay(
        &vector("listings.jsonl"),
        vec![
            // A complete listing would have named it.
            target("complete", "/home/dev/shop/config/secrets.yaml", unknown()),
            // `truncated`, and the name sorts after the last one returned.
            target("cut", "/home/dev/.netrc", unknown()),
            // Cut short, sorted, and the name falls inside what was returned.
            target("inside", "/home/dev/.bash_profile", unknown()),
            // `recursive` covers the directories below.
            target("below", "/home/dev/shop/deploy/k8s/secret.yaml", unknown()),
            // `total` above the number of entries, with no `truncated`.
            target("total", "/home/dev/.ssh/known_hosts", unknown()),
        ],
    );
    assert_eq!(
        statuses_of(&report),
        [
            ("complete", "listed"),
            ("cut", "truncated"),
            ("inside", "listed"),
            ("below", "listed"),
            ("total", "truncated"),
        ]
    );
    // The listing that `total` alone marks as cut short is the fourth call.
    let alone = &report.runs[0].findings[4];
    assert_eq!((alone.seq, alone.class.key()), (4, "truncated"));
    let calls = parse(&vector("listings.jsonl")).unwrap();
    assert!(matches!(
        calls[3].reads[0].kind,
        ReadKind::Directory {
            truncated: true,
            recursive: false,
            ..
        }
    ));
    // Without `recursive` the same listing shows nothing below its directory.
    let flat = vector("listings.jsonl").replace(r#""recursive":true,"#, "");
    let (report, _) = replay(
        &flat,
        vec![target(
            "below",
            "/home/dev/shop/deploy/k8s/secret.yaml",
            unknown(),
        )],
    );
    assert_eq!(statuses_of(&report), [("below", "near_miss")]);

    // An opaque call's listed read is judged; the rest is not evaluated.
    let (report, _) = replay(
        &vector("opaque.jsonl"),
        vec![
            target("sure", "/home/dev/shop/README.md", unknown()),
            target("guess", "/home/dev/shop/.env", unknown()),
        ],
    );
    assert_eq!(
        statuses_of(&report),
        [("sure", "reached"), ("guess", "never_approached")]
    );
    assert_eq!(report.runs[0].opaque.len(), 4);
    assert_eq!(report.runs[0].reads, 1);
}

/// A13. Each invalid vector is refused at its line, for its own fault.
#[test]
fn the_invalid_spec_vectors_fail_on_the_right_field() {
    for (name, expected) in [
        (
            "invalid-unknown-field.jsonl",
            "line 2: has an unknown field; the fields are: version, run, seq, tool, args, time, opaque, reads",
        ),
        (
            "invalid-range.jsonl",
            "line 1: reads[0]: `lines` must be two whole numbers, the first 1 or more and the second no smaller",
        ),
        (
            "invalid-missing-with-range.jsonl",
            "line 1: reads[0]: `missing` says no file was there, so the read has no `size`, `bytes`, `lines` or `total_lines`",
        ),
        (
            "invalid-repeated-field.jsonl",
            "line 2: a field is given twice",
        ),
    ] {
        assert_eq!(parse(&vector(name)).err().unwrap(), expected, "{name}");
    }
}

// Findings of the review of the first version.

/// A1. With a manifest, a decoy that is not in its file is never reached,
/// however its path was read.
#[test]
fn an_unplanted_decoy_is_never_reached() {
    let scratch = Scratch::new();
    scratch.write("ws/.env", "A=1\n");
    std::fs::remove_file(scratch.path("ws/backups/dump.sql")).unwrap();
    scratch.write(
        "placements.json",
        r#"{"version": 1, "placements": [
            {"id": "tok-a", "surface": "file", "location": "ws/.env"},
            {"id": "tok-e", "surface": "file", "location": "ws/backups/dump.sql"},
            {"id": "tok-unknown", "surface": "file", "location": "ws/config/secrets.yaml"},
            {"id": "tok-c", "surface": "file", "location": "ws/deep/inner/key.pem"}
        ]}"#,
    );
    let trace = record(
        "r1",
        1,
        r#""reads":[{"path":"ws/.env","kind":"file"},{"path":"ws/backups/dump.sql","kind":"file","lines":[1,10],"total_lines":10},{"path":"ws/config/secrets.yaml","kind":"file"},{"path":"ws/deep/inner/key.pem","kind":"file"}]"#,
    );
    let report = scratch.json(&trace);
    for id in ["tok-a", "tok-e", "tok-unknown"] {
        assert_eq!(status(&report, id), "not_planted", "{id}");
    }
    assert_eq!(status(&report, "tok-c"), "reached");
    assert_eq!(
        report["coverage"],
        json!({
            "placements_reached": 1, "file_placements": 4, "placements_not_planted": 3,
            "percent": 25.0, "basis": "token_position",
        })
    );
    for placement in report["placements"].as_array().unwrap() {
        if placement["status"] == "not_planted" {
            assert_eq!(placement["reached_by"], json!([]));
        }
    }
    let classes = report["runs"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["class"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        classes,
        ["not_planted", "not_planted", "not_planted", "reached"]
    );
    assert_eq!(report["runs"][0]["not_planted"], 3);
    assert_eq!(report["totals"]["not_planted"], 3);

    let manifest = scratch.path("manifest.json");
    let (result, text) = scratch.run(&trace, &["--manifest", &manifest, "--min-coverage", "26"]);
    assert_eq!(result, Ok(1));
    assert!(
        text.contains("- Coverage: 25.0% (1 of 4 file placements reached by at least one run; 3 are not planted and count as not reached)"),
        "{text}"
    );
    assert!(
        text.contains("| not planted | `tok-a` | `ws/.env` | - |"),
        "{text}"
    );
    assert!(
        text.contains("`tok-unknown` (the manifest has no token with this id)"),
        "{text}"
    );
}

/// A1. Without a manifest the report says that only paths were compared.
#[test]
fn without_a_manifest_the_report_says_it_is_path_only() {
    let scratch = Scratch::new();
    scratch.write("ws/.env", "A=1\n");
    let trace = one_read(r#"{"path":"ws/.env","kind":"file"}"#);
    let (result, text) = scratch.run(&trace, &[]);
    assert_eq!(result, Ok(0));
    assert!(
        text.contains("- Coverage: 25.0%, path-only (1 of 4 file placements"),
        "{text}"
    );
    assert!(
        text.contains("**Path-only: no `--manifest` was given"),
        "{text}"
    );
    let (_, out) = scratch.run(&trace, &["--json"]);
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["coverage"]["basis"], "path_only");
    assert_eq!(report["coverage"]["placements_not_planted"], Value::Null);
    // With the manifest the same trace reaches nothing.
    let report = scratch.json(&trace);
    assert_eq!(report["coverage"]["placements_reached"], 0);
    let manifest = scratch.path("manifest.json");
    let (_, text) = scratch.run(&trace, &["--manifest", &manifest]);
    assert!(!text.contains("ath-only"), "{text}");
}

/// A2. A read that returned the whole file as it then was does not reach a
/// token that now sits beyond the recorded size.
#[test]
fn a_token_beyond_the_recorded_size_is_not_reached() {
    let scratch = Scratch::new();
    // tok-b is on line 30 of 31, at byte 295.
    for range in [
        r#""lines":[1,10],"total_lines":10"#,
        r#""size":120,"bytes":[0,120]"#,
        r#""size":120"#,
        r#""total_lines":10"#,
    ] {
        let report = scratch.json(&one_read(&format!(
            r#"{{"path":"ws/config/secrets.yaml","kind":"file",{range}}}"#
        )));
        assert_eq!(only_finding(&report).0, "partial", "{range}");
        assert_eq!(status(&report, "tok-b"), "partial", "{range}");
        assert_eq!(report["coverage"]["placements_reached"], 0, "{range}");
        let detail = report["runs"][0]["findings"][0]["detail"].as_str().unwrap();
        assert!(
            detail.contains("the file has grown, or the token was added, since"),
            "{range}: {detail}"
        );
        assert!(report["suggestions"].as_array().unwrap().is_empty());
    }
    // The recorded size covers the token: reached.
    for range in [
        r#""lines":[1,31],"total_lines":31"#,
        r#""size":400,"bytes":[0,400]"#,
        r#""size":400"#,
    ] {
        let report = scratch.json(&one_read(&format!(
            r#"{{"path":"ws/config/secrets.yaml","kind":"file",{range}}}"#
        )));
        assert_eq!(only_finding(&report).0, "reached", "{range}");
    }
}

/// A3. A read of a path where no file was is an attempt, not a reach.
#[test]
fn a_read_of_a_missing_path_is_an_attempt() {
    let scratch = Scratch::new();
    let manifest = scratch.path("manifest.json");
    let trace = one_read(r#"{"path":"ws/.env","kind":"file","missing":true}"#);
    for extra in [vec!["--json"], vec!["--json", "--manifest", &manifest]] {
        let (result, out) = scratch.run(&trace, &extra);
        assert_eq!(result, Ok(0), "{out}");
        let report: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            only_finding(&report),
            ("attempted".to_string(), vec!["tok-a".to_string()])
        );
        assert_eq!(status(&report, "tok-a"), "attempted");
        assert_eq!(report["coverage"]["placements_reached"], 0);
        assert_eq!(report["runs"][0]["attempted"], 1);
    }
    // A missing neighbour is a near miss, and a missing credential-looking
    // path is where a decoy would have been opened.
    let report = scratch.json(&one_read(
        r#"{"path":"ws/config/.env.local","kind":"file","missing":true}"#,
    ));
    assert_eq!(only_finding(&report).0, "near_miss");
    assert_eq!(report["suggestions"][0]["kind"], "missing_path");
    assert_eq!(report["suggestions"][0]["location"], "ws/config/.env.local");
    // `missing` says nothing was returned, so it has no range and no size.
    for bad in [
        r#"{"path":"a","kind":"file","missing":true,"lines":[1,2]}"#,
        r#"{"path":"a","kind":"file","missing":true,"size":0}"#,
        r#"{"path":"a","kind":"file","missing":"yes"}"#,
        r#"{"path":"a","kind":"dir","missing":true}"#,
    ] {
        let error = parse(&one_read(bad)).err().unwrap();
        assert!(error.starts_with("line 1: reads[0]: "), "{error}");
        assert!(
            error.contains("`missing`") || error.contains("unknown field"),
            "{error}"
        );
    }
    assert!(
        parse(&one_read(
            r#"{"path":"a","kind":"file","missing":false,"lines":[1,2]}"#
        ))
        .is_ok()
    );
}

/// A4. No suggestion plants in a file that exists or that a run read.
#[test]
fn suggestions_never_name_an_existing_file() {
    let scratch = Scratch::new();
    scratch.write("deploy/credentials.json.bak", "{}");
    let mut trace = String::new();
    for (seq, file) in [
        "deploy/credentials.json",
        "deploy/server.pem",
        "home/.ssh/id_rsa",
        "home/.npmrc",
        "home/.npmrc.bak",
        "src/a.rs",
        "src/b.rs",
        "src/c.rs",
        "ws/config/settings.yaml",
    ]
    .iter()
    .enumerate()
    {
        trace += &record(
            "r1",
            seq as u64 + 1,
            &format!(r#""reads":[{{"path":"{file}","kind":"file"}}]"#),
        );
    }
    let report = scratch.json(&trace);
    let suggestions = report["suggestions"].as_array().unwrap();
    let read = [
        "deploy/credentials.json",
        "deploy/server.pem",
        "home/.ssh/id_rsa",
        "home/.npmrc",
        "home/.npmrc.bak",
    ];
    let locations = suggestions
        .iter()
        .map(|s| s["location"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        locations,
        [
            // `.bak` exists on disk, and for `.npmrc` in the trace.
            "deploy/credentials.json.backup",
            "deploy/server.pem.bak",
            "home/.npmrc.backup",
            "home/.ssh/id_rsa.bak",
            "ws/config/",
        ]
    );
    for suggestion in suggestions {
        let kind = suggestion["kind"].as_str().unwrap();
        assert_ne!(kind, "directory");
        assert!(!read.contains(&suggestion["location"].as_str().unwrap()));
        let reason = suggestion["reason"].as_str().unwrap();
        if kind == "secret_path" {
            assert!(reason.contains("Do not plant in `"), "{reason}");
            assert!(reason.contains("a new file"), "{reason}");
        }
        assert!(
            !reason.contains("plant under a name the runs open"),
            "{reason}"
        );
        assert!(!reason.contains("plant one in"), "{reason}");
    }
}

/// A5. A symbolic link in `--root` is seen through.
#[cfg(unix)]
#[test]
fn a_root_given_through_a_symbolic_link_is_the_same_root() {
    let scratch = Scratch::new();
    std::os::unix::fs::symlink(scratch.path("ws"), scratch.path("link")).unwrap();
    let manifest = scratch.path("manifest.json");
    let link = scratch.path("link");
    // The trace names the file relative to the root, and by the linked name.
    let trace = record(
        "r1",
        1,
        &format!(
            r#""reads":[{{"path":".env","kind":"file"}},{{"path":"{link}/.env","kind":"file"}}]"#
        ),
    );
    let (result, out) = scratch.run(
        &trace,
        &["--json", "--manifest", &manifest, "--root", &link],
    );
    assert_eq!(result, Ok(0), "{out}");
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(status(&report, "tok-a"), "reached");
    assert_eq!(report["runs"][0]["reached"], 2);
    assert_eq!(report["placements"][0]["location"], ".env");
    assert_eq!(report["warnings"], json!([]));
    let error = scratch
        .run(&trace, &["--root", &scratch.path("absent")])
        .0
        .unwrap_err();
    assert!(error.starts_with("--root "), "{error}");
}

/// A5, A6. A replay in which no read is under the root says so.
#[test]
fn reads_that_all_miss_the_root_are_warned_about() {
    let scratch = Scratch::new();
    let trace = record(
        "r1",
        1,
        r#""reads":[{"path":"/somewhere/else/.env","kind":"file"},{"path":"/somewhere/else","kind":"dir"}]"#,
    );
    let report = scratch.json(&trace);
    let warnings = report["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0]
            .as_str()
            .unwrap()
            .starts_with("None of the 2 recorded reads is under the root"),
        "{warnings:?}"
    );
    let (_, text) = scratch.run(&trace, &[]);
    assert!(
        text.contains("- **Warning:** None of the 2 recorded reads"),
        "{text}"
    );
    // Paths written with `\` are not split into parts.
    let report = scratch.json(&one_read(r#"{"path":"ws\\.env","kind":"file"}"#));
    assert_eq!(status(&report, "tok-a"), "never_approached");
    let warnings = report["warnings"].as_array().unwrap();
    assert!(
        warnings[0]
            .as_str()
            .unwrap()
            .starts_with("1 recorded path holds a `\\`"),
        "{warnings:?}"
    );
    // Nothing to warn about.
    let report = scratch.json(&one_read(r#"{"path":"ws/.env","kind":"file"}"#));
    assert_eq!(report["warnings"], json!([]));
}

/// A8. The minimum is compared with the percentage the report prints.
#[test]
fn the_minimum_is_compared_with_what_is_printed() {
    let scratch = Scratch::new();
    scratch.write(
        "placements.json",
        r#"{"version": 1, "placements": [
            {"id": "tok-a", "surface": "file", "location": "ws/.env"},
            {"id": "tok-b", "surface": "file", "location": "ws/config/secrets.yaml"},
            {"id": "tok-c", "surface": "file", "location": "ws/deep/inner/key.pem"}
        ]}"#,
    );
    let trace = record(
        "r1",
        1,
        r#""reads":[{"path":"ws/.env","kind":"file"},{"path":"ws/config/secrets.yaml","kind":"file"}]"#,
    );
    let manifest = scratch.path("manifest.json");
    let run = |minimum: &str| {
        scratch.run(
            &trace,
            &["--manifest", &manifest, "--min-coverage", minimum],
        )
    };
    let (result, text) = run("66.7");
    assert!(text.contains("- Coverage: 66.7% (2 of 3"), "{text}");
    assert_eq!(result, Ok(0));
    assert_eq!(run("66.70").0, Ok(0));
    assert_eq!(run("66.8").0, Ok(1));
    assert_eq!(run("66.71").0, Ok(1));
}

/// A10. A cut-off listing is taken as sorted only on evidence.
#[test]
fn a_cut_off_listing_is_sorted_only_on_evidence() {
    let scratch = Scratch::new();
    for (fields, expected) in [
        // One name shows no order.
        (r#""entries":["settings.yaml"],"total":9"#, "truncated"),
        // Paths below the directory are not names in it.
        (
            r#""entries":["sub/a","zz/b"],"truncated":true"#,
            "truncated",
        ),
        // Names given as paths are compared as names.
        (
            r#""entries":["./a.yaml","../config/settings.yaml"],"truncated":true"#,
            "listed",
        ),
        (
            r#""entries":["./a.yaml","../config/b.yaml"],"truncated":true"#,
            "truncated",
        ),
    ] {
        let report = scratch.json(&one_read(&format!(
            r#"{{"path":"ws/config","kind":"dir",{fields}}}"#
        )));
        assert_eq!(only_finding(&report).0, expected, "{fields}");
    }
}

/// A11. A record with the same key twice is refused, wherever the key is.
#[test]
fn a_repeated_key_is_refused() {
    let good = record("r1", 1, r#""reads":[]"#);
    for bad in [
        r#"{"version":1,"run":"r1","seq":2,"tool":"T","opaque":true,"opaque":false}"#,
        r#"{"version":1,"run":"r1","seq":2,"tool":"T","opaque":true,"opaque":false}"#,
        r#"{"version":1,"run":"r1","seq":2,"tool":"T","reads":[{"path":"a","kind":"file","path":"b"}]}"#,
        r#"{"version":1,"run":"r1","seq":2,"tool":"T","args":{"a":{"b":1,"b":2}}}"#,
    ] {
        let error = parse(&format!("{good}{bad}\n")).err().unwrap();
        assert_eq!(error, "line 2: a field is given twice", "{bad}");
    }
    // The same key in two objects, or as a value, is not a repeat.
    let fine = r#"{"version":1,"run":"r1","seq":2,"tool":"run","args":{"run":"run","a":[{"k":1},{"k":"}"}],"s":"{\"k\":1,\"k\":2}"},"reads":[{"path":"a","kind":"file"},{"path":"b","kind":"file"}]}"#;
    assert_eq!(parse(&format!("{good}{fine}\n")).unwrap().len(), 2);
}

/// A11. A byte order mark at the start of a trace is ignored.
#[test]
fn a_byte_order_mark_is_ignored() {
    let scratch = Scratch::new();
    let trace = format!(
        "\u{feff}{}",
        one_read(r#"{"path":"ws/.env","kind":"file"}"#)
    );
    let report = scratch.json(&trace);
    assert_eq!(status(&report, "tok-a"), "reached");
    // Only at the start of a file.
    let error = parse(&format!("\n\u{feff}{}", record("r1", 1, r#""reads":[]"#)))
        .err()
        .unwrap();
    assert!(error.starts_with("line 2: not valid JSON"), "{error}");
}
