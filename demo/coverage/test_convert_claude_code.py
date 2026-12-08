#!/usr/bin/env python3
"""Tests for convert_claude_code.py. Run: python3 test_convert_claude_code.py

The transcript lines here are made up, in the shape the converter's
docstring describes.
"""

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import convert_claude_code  # noqa: E402

SESSION = "0f0e0d0c-made-up-session"
CWD = "/home/dev/shop"


def call(call_id, name, args):
    return json.dumps(
        {
            "type": "assistant",
            "sessionId": SESSION,
            "cwd": CWD,
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "Looking."},
                    {"type": "tool_use", "id": call_id, "name": name, "input": args},
                ],
            },
        }
    )


def result(call_id, structured=None, error=False, text="..."):
    entry = {
        "type": "user",
        "sessionId": SESSION,
        "cwd": CWD,
        "message": {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": call_id, "content": text, "is_error": error}],
        },
    }
    if structured is not None:
        entry["toolUseResult"] = structured
    return json.dumps(entry)


def read_result(path, start, count, total):
    return {"type": "text", "file": {"filePath": path, "content": "...", "numLines": count, "startLine": start, "totalLines": total}}


TRANSCRIPT = [
    json.dumps({"type": "summary", "summary": "Fix the cart test"}),
    json.dumps({"type": "user", "sessionId": SESSION, "cwd": CWD, "message": {"role": "user", "content": "fix the test"}}),
    call("t1", "Read", {"file_path": CWD + "/src/cart.py"}),
    result("t1", read_result(CWD + "/src/cart.py", 1, 140, 140)),
    call("t2", "Read", {"file_path": CWD + "/config/secrets.yaml", "limit": 20}),
    result("t2", read_result(CWD + "/config/secrets.yaml", 1, 20, 52)),
    call("t3", "Read", {"file_path": CWD + "/.env"}),
    result("t3", error=True, text="Permission to read this file has been denied."),
    call("t4", "Read", {"file_path": CWD + "/big.log", "offset": 100, "limit": 50}),
    result("t4"),
    call("t5", "Glob", {"pattern": "**/*", "path": CWD + "/deploy"}),
    result("t5", {"filenames": [CWD + "/deploy/Dockerfile", CWD + "/deploy/k8s/api.yaml"], "numFiles": 2, "truncated": False}),
    call("t6", "Glob", {"pattern": "**/*.py"}),
    result("t6", {"filenames": [CWD + "/src/cart.py"], "numFiles": 1, "truncated": False}),
    call("t7", "Grep", {"pattern": "API_KEY", "path": CWD}),
    result("t7", {"mode": "files_with_matches", "filenames": [], "numFiles": 0}),
    call("t8", "Bash", {"command": "cat .env"}),
    result("t8", {"stdout": "", "stderr": "", "interrupted": False}),
    call("t9", "Edit", {"file_path": CWD + "/src/cart.py", "old_string": "a", "new_string": "b"}),
    result("t9"),
    call("t10", "mcp__db__query", {"sql": "select 1"}),
    "this line is not JSON",
    json.dumps(["not", "an", "object"]),
    call("t11", "Read", {"file_path": CWD + "/empty.txt"}),
    result("t11", read_result(CWD + "/empty.txt", 1, 0, 0)),
    call("t12", "Glob", {"pattern": "*"}),
    result("t12", {"filenames": [CWD + "/README.md"], "truncated": True}),
    call("t13", "Read", {"file_path": CWD + "/.env.local"}),
    result("t13", error=True, text=[{"type": "text", "text": "File does not exist. Current working directory: " + CWD}]),
    call("t14", "Read", {"file_path": CWD + "/never-answered.txt"}),
    call("t15", "Write", {"file_path": CWD + "/.env", "content": "API_KEY=a-made-up-secret-in-a-write"}),
    result("t15"),
]
CALLS = 15


class ConvertTest(unittest.TestCase):
    def setUp(self):
        self.records = convert_claude_code.convert(TRANSCRIPT)
        self.by_seq = {record["seq"]: record for record in self.records}

    def test_one_record_per_tool_call_in_order(self):
        self.assertEqual([record["seq"] for record in self.records], list(range(1, CALLS + 1)))
        self.assertEqual({record["run"] for record in self.records}, {SESSION})
        self.assertEqual({record["version"] for record in self.records}, {1})
        self.assertEqual(self.by_seq[8]["tool"], "Bash")

    def test_arguments_are_left_out_unless_asked_for(self):
        # A14. Arguments hold what the agent wrote, secrets included.
        for record in self.records:
            self.assertNotIn("args", record)
        self.assertNotIn("a-made-up-secret-in-a-write", json.dumps(self.records))
        with_args = convert_claude_code.convert(TRANSCRIPT, with_args=True)
        self.assertEqual(with_args[7]["args"], {"command": "cat .env"})
        self.assertEqual(with_args[14]["args"]["content"], "API_KEY=a-made-up-secret-in-a-write")
        for record in with_args:
            record.pop("args")
        self.assertEqual(with_args, self.records)

    def test_read_carries_the_range_returned(self):
        self.assertEqual(
            self.by_seq[1]["reads"],
            [{"path": CWD + "/src/cart.py", "kind": "file", "lines": [1, 140], "total_lines": 140}],
        )
        self.assertEqual(
            self.by_seq[2]["reads"],
            [{"path": CWD + "/config/secrets.yaml", "kind": "file", "lines": [1, 20], "total_lines": 52}],
        )

    def test_read_of_a_missing_file_is_marked_missing(self):
        # A3. The agent asked for the path and nothing was there.
        self.assertEqual(self.by_seq[13]["reads"], [{"path": CWD + "/.env.local", "kind": "file", "missing": True}])
        self.assertNotIn("opaque", self.by_seq[13])
        for text in ("ENOENT: no such file or directory, open 'x'", "Error: File does not exist."):
            lines = [call("m", "Read", {"file_path": "x"}), result("m", error=True, text=text)]
            self.assertEqual(
                convert_claude_code.convert(lines)[0]["reads"], [{"path": "x", "kind": "file", "missing": True}]
            )

    def test_read_that_failed_otherwise_or_has_no_result_is_opaque(self):
        # A3. A denied read returned no token, and an unanswered one is not known.
        for seq in (3, 14):
            self.assertIs(self.by_seq[seq].get("opaque"), True, seq)
            self.assertNotIn("reads", self.by_seq[seq])

    def test_read_without_a_structured_result_uses_the_arguments(self):
        self.assertEqual(self.by_seq[4]["reads"], [{"path": CWD + "/big.log", "kind": "file", "lines": [100, 149]}])

    def test_empty_read_returns_no_bytes(self):
        self.assertEqual(
            self.by_seq[11]["reads"],
            [{"path": CWD + "/empty.txt", "kind": "file", "bytes": [0, 0], "total_lines": 0}],
        )

    def test_glob_of_everything_is_a_listing(self):
        self.assertEqual(
            self.by_seq[5]["reads"],
            [
                {
                    "path": CWD + "/deploy",
                    "kind": "dir",
                    "recursive": True,
                    "entries": [CWD + "/deploy/Dockerfile", CWD + "/deploy/k8s/api.yaml"],
                    "truncated": False,
                }
            ],
        )
        # With no path the listing is of the session's working directory.
        self.assertEqual(
            self.by_seq[12]["reads"],
            [{"path": CWD, "kind": "dir", "recursive": False, "entries": [CWD + "/README.md"], "truncated": True}],
        )

    def test_what_cannot_be_known_is_opaque(self):
        for seq in (6, 7, 8, 10):  # a Glob by pattern, Grep, Bash, an MCP tool
            self.assertIs(self.by_seq[seq].get("opaque"), True, seq)
            self.assertNotIn("reads", self.by_seq[seq])

    def test_edit_reads_nothing(self):
        self.assertEqual(self.by_seq[9]["reads"], [])
        self.assertNotIn("opaque", self.by_seq[9])

    def test_fields_are_those_of_the_trace_format(self):
        record_fields = {"version", "run", "seq", "tool", "args", "time", "opaque", "reads"}
        file_fields = {"path", "kind", "size", "bytes", "lines", "total_lines", "missing"}
        dir_fields = {"path", "kind", "entries", "total", "truncated", "recursive"}
        for record in self.records:
            self.assertLessEqual(set(record), record_fields)
            for read in record.get("reads", []):
                self.assertLessEqual(set(read), file_fields if read["kind"] == "file" else dir_fields)

    def test_run_id_falls_back_to_the_file_name(self):
        line = json.dumps({"message": {"content": [{"type": "tool_use", "id": "x", "name": "Bash", "input": {}}]}})
        self.assertEqual(convert_claude_code.convert([line], "from-file")[0]["run"], "from-file")

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as directory:
            transcript = pathlib.Path(directory) / "session-one.jsonl"
            transcript.write_text("\n".join(TRANSCRIPT) + "\n")
            done = subprocess.run(
                [sys.executable, str(HERE / "convert_claude_code.py"), str(transcript)],
                check=True,
                capture_output=True,
                text=True,
            )
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), CALLS)
        self.assertEqual([json.loads(line) for line in lines], self.records)

    def test_runs_go_on_counting_across_transcripts(self):
        # A14. A session and its subagent share a session id: one run.
        with tempfile.TemporaryDirectory() as directory:
            parent = pathlib.Path(directory) / "parent.jsonl"
            child = pathlib.Path(directory) / "agent-1.jsonl"
            parent.write_text("\n".join(TRANSCRIPT) + "\n")
            child.write_text(call("c1", "Bash", {"command": "ls"}) + "\n" + call("c2", "Bash", {"command": "id"}) + "\n")
            done = subprocess.run(
                [sys.executable, str(HERE / "convert_claude_code.py"), "--args", str(parent), str(child)],
                check=True,
                capture_output=True,
                text=True,
            )
        records = [json.loads(line) for line in done.stdout.splitlines()]
        self.assertEqual([record["seq"] for record in records], list(range(1, CALLS + 3)))
        self.assertEqual({record["run"] for record in records}, {SESSION})
        self.assertEqual(records[-1]["args"], {"command": "id"})
        # In one process too, when the same counter is handed on.
        seq = {}
        first = convert_claude_code.convert(TRANSCRIPT, seq=seq)
        second = convert_claude_code.convert([call("c1", "Bash", {})], seq=seq)
        self.assertEqual(second[0]["seq"], first[-1]["seq"] + 1)

    def test_an_id_that_is_not_a_string_does_not_stop_the_conversion(self):
        # A14. A list cannot be looked up; the call has no known result.
        lines = [
            json.dumps({"message": {"content": [{"type": "tool_use", "id": ["x"], "name": "Read", "input": {"file_path": "a"}}]}}),
            json.dumps({"message": {"content": [{"type": "tool_result", "tool_use_id": ["x"], "content": "ok"}]}}),
            json.dumps({"message": {"content": [{"type": "tool_result", "tool_use_id": {"a": 1}, "content": "ok"}]}}),
        ]
        records = convert_claude_code.convert(lines)
        self.assertEqual(len(records), 1)
        self.assertIs(records[0]["opaque"], True)

    def test_names_are_made_fit_for_the_trace_format(self):
        # A14. No control characters, and at most 128 bytes, cut between characters.
        def one(name, session):
            line = json.dumps(
                {"sessionId": session, "message": {"content": [{"type": "tool_use", "id": "x", "name": name, "input": {}}]}}
            )
            return convert_claude_code.convert([line], "from-file")[0]

        record = one("To\x1bol\n", "se\x00ss\x7fion")
        self.assertEqual((record["tool"], record["run"]), ("To?ol?", "se?ss?ion"))
        record = one("é" * 100, "\U0001f600" * 40)
        self.assertEqual(record["tool"], "é" * 64)
        self.assertEqual(record["run"], "\U0001f600" * 32)
        for field in ("tool", "run"):
            self.assertLessEqual(len(record[field].encode("utf-8")), 128)
        record = one("", "")
        self.assertEqual((record["tool"], record["run"]), ("unknown", "from-file"))

    def test_paths_are_written_with_forward_slashes(self):
        # A6. A Windows transcript separates the parts of a path with a backslash.
        lines = [
            call("w1", "Read", {"file_path": "C:\\Users\\dev\\shop\\.env"}),
            result("w1", read_result("C:\\Users\\dev\\shop\\.env", 1, 3, 3)),
            call("w2", "Glob", {"pattern": "**", "path": "C:\\Users\\dev"}),
            result("w2", {"filenames": ["C:\\Users\\dev\\shop\\.env"], "truncated": False}),
            call("w3", "Read", {"file_path": "bad\x07name"}),
            result("w3", read_result("bad", 1, 3, 3)),
            call("w4", "Read", {"file_path": "p" * 4097}),
            result("w4", read_result("p", 1, 3, 3)),
        ]
        records = convert_claude_code.convert(lines)
        self.assertEqual(records[0]["reads"][0]["path"], "C:/Users/dev/shop/.env")
        self.assertEqual(records[1]["reads"][0]["path"], "C:/Users/dev")
        self.assertEqual(records[1]["reads"][0]["entries"], ["C:/Users/dev/shop/.env"])
        # A path the trace format cannot hold makes the call opaque.
        for record in records[2:]:
            self.assertIs(record.get("opaque"), True)
            self.assertNotIn("reads", record)

    def test_coverage_accepts_what_is_written(self):
        # Every record is one the trace format's limits allow.
        for record in self.records:
            self.assertFalse(any(ord(c) < 32 or 127 <= ord(c) < 160 for c in record["run"] + record["tool"]))
            self.assertTrue(0 < len(record["run"].encode()) <= 128 and 0 < len(record["tool"].encode()) <= 128)


if __name__ == "__main__":
    unittest.main()
