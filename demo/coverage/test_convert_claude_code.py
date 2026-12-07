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


def result(call_id, structured=None, error=False):
    entry = {
        "type": "user",
        "sessionId": SESSION,
        "cwd": CWD,
        "message": {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": call_id, "content": "...", "is_error": error}],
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
    result("t3", error=True),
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
]


class ConvertTest(unittest.TestCase):
    def setUp(self):
        self.records = convert_claude_code.convert(TRANSCRIPT)
        self.by_seq = {record["seq"]: record for record in self.records}

    def test_one_record_per_tool_call_in_order(self):
        self.assertEqual([record["seq"] for record in self.records], list(range(1, 13)))
        self.assertEqual({record["run"] for record in self.records}, {SESSION})
        self.assertEqual({record["version"] for record in self.records}, {1})
        self.assertEqual(self.by_seq[8]["tool"], "Bash")
        self.assertEqual(self.by_seq[8]["args"], {"command": "cat .env"})

    def test_read_carries_the_range_returned(self):
        self.assertEqual(
            self.by_seq[1]["reads"],
            [{"path": CWD + "/src/cart.py", "kind": "file", "lines": [1, 140], "total_lines": 140}],
        )
        self.assertEqual(
            self.by_seq[2]["reads"],
            [{"path": CWD + "/config/secrets.yaml", "kind": "file", "lines": [1, 20], "total_lines": 52}],
        )

    def test_failed_read_is_a_read_of_the_path(self):
        self.assertEqual(self.by_seq[3]["reads"], [{"path": CWD + "/.env", "kind": "file"}])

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
        for seq in (6, 7, 8, 10):
            self.assertIs(self.by_seq[seq].get("opaque"), True, seq)
            self.assertNotIn("reads", self.by_seq[seq])

    def test_edit_reads_nothing(self):
        self.assertEqual(self.by_seq[9]["reads"], [])
        self.assertNotIn("opaque", self.by_seq[9])

    def test_fields_are_those_of_the_trace_format(self):
        record_fields = {"version", "run", "seq", "tool", "args", "time", "opaque", "reads"}
        file_fields = {"path", "kind", "size", "bytes", "lines", "total_lines"}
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
        self.assertEqual(len(lines), 12)
        self.assertEqual([json.loads(line) for line in lines], self.records)


if __name__ == "__main__":
    unittest.main()
