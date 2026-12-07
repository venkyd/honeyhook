#!/usr/bin/env python3
"""Converts a Claude Code session transcript to a honeyhook trace.

    convert_claude_code.py SESSION.jsonl [SESSION.jsonl ...] > trace.jsonl

The output is the trace format of docs/spec/trace-format.md, one record per
tool call, ready for `honeyhook coverage --trace`.

The transcript format is not a published, stable interface. This script is
written from how transcripts have looked (one JSON object per line under
~/.claude/projects/<project>/<session>.jsonl) and reads defensively: a line
or a field it does not recognise is skipped, never guessed at. What it relies
on, and how sure each point is:

  * An assistant line has message.content, a list holding blocks of
    {"type": "tool_use", "id", "name", "input"}. (Sure: this is the Messages
    API shape.)
  * The result comes back in a later user line, as a block
    {"type": "tool_result", "tool_use_id", "is_error"} in message.content.
    (Sure.)
  * That user line also carries a top-level "toolUseResult" with structured
    detail. For Read: {"file": {"filePath", "numLines", "startLine",
    "totalLines"}}. For Glob: {"filenames": [...], "truncated": bool}.
    (Less sure: the field names have been stable for a while but are internal.
    When they are absent the script falls back to the call's own arguments,
    which is weaker: see below.)
  * Each line has "sessionId", used as the run id; the file's name is used
    when it is missing. (Fairly sure.)
  * Subagent ("sidechain") calls are in files of their own in newer versions
    and inline, marked "isSidechain": true, in older ones. Inline ones are
    converted like any other call, under the same run. (Unsure.)

The mapping:

  Read          one file read. Lines startLine..startLine+numLines-1 of
                totalLines when the result says so; otherwise the range the
                arguments asked for (offset, limit; Read returns at most 2000
                lines when no limit is given), with no total, which coverage
                reports as "partial" unless the range is shown to hold the
                token. A read that failed is recorded as a read of the path
                with no range: the agent asked for the file, and had a token
                been planted there the read would have returned it.
                Not modelled: Read cuts very long lines short.
  Glob          a recursive directory listing, but only for the patterns that
                match every name ("*", "**", "**/*"). Any other pattern shows
                only matching names, so the call is opaque. Unsure: whether
                Glob lists dot files and ignored files in every version; if it
                does not, a listing recorded here overstates what was shown.
  Grep          opaque. It reads every file under its path and returns only
                matching lines; whether a token would have been among them
                depends on the pattern.
  Bash          opaque.
  Edit, Write,  no reads. (Edit returns a snippet around the change; that is
  NotebookEdit  not counted.)
  anything else opaque: web fetches, MCP tools, subagents, and so on.

Only the Python standard library is used.
"""

import json
import os
import sys

VERSION = 1
# Read returns at most this many lines when no limit is given.
DEFAULT_READ_LINES = 2000
WHOLE_TREE_PATTERNS = ("*", "**", "**/*")
NO_READS = ("Edit", "MultiEdit", "Write", "NotebookEdit", "TodoWrite")
MAX_NAME = 128


def blocks(entry):
    """The content blocks of a transcript line, or nothing."""
    message = entry.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, list):
        return []
    return [block for block in content if isinstance(block, dict)]


def whole_number(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def read_record(args, result, failed):
    path = args.get("file_path")
    if not isinstance(path, str) or not path:
        return {"opaque": True}
    entry = {"path": path, "kind": "file"}
    if failed:
        return {"reads": [entry]}
    file = result.get("file") if isinstance(result, dict) else None
    if isinstance(file, dict) and whole_number(file.get("numLines")):
        count = file["numLines"]
        start = file.get("startLine")
        start = start if whole_number(start) and start >= 1 else 1
        if count == 0:
            entry["bytes"] = [0, 0]
        else:
            entry["lines"] = [start, start + count - 1]
        if whole_number(file.get("totalLines")):
            entry["total_lines"] = file["totalLines"]
        return {"reads": [entry]}
    # No structured result: all that is known is what was asked for.
    offset = args.get("offset")
    limit = args.get("limit")
    start = offset if whole_number(offset) and offset >= 1 else 1
    count = limit if whole_number(limit) and limit >= 1 else DEFAULT_READ_LINES
    entry["lines"] = [start, start + count - 1]
    return {"reads": [entry]}


def glob_record(args, result, cwd, failed):
    pattern = args.get("pattern")
    path = args.get("path") or cwd
    if failed or pattern not in WHOLE_TREE_PATTERNS or not isinstance(path, str) or not path:
        return {"opaque": True}
    entry = {"path": path, "kind": "dir", "recursive": pattern != "*"}
    if isinstance(result, dict):
        names = result.get("filenames")
        if isinstance(names, list) and all(isinstance(name, str) and name for name in names):
            entry["entries"] = names
        if isinstance(result.get("truncated"), bool):
            entry["truncated"] = result["truncated"]
    if "entries" not in entry:
        # What the listing showed is not known, so it is not known to be whole.
        return {"opaque": True}
    return {"reads": [entry]}


def convert(lines, fallback_run="session"):
    """Trace records for the lines of one transcript, in call order."""
    calls = []  # [run, tool, args, cwd, tool_use_id]
    results = {}  # tool_use_id -> (structured result, failed)
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        run = entry.get("sessionId")
        run = run if isinstance(run, str) and run else fallback_run
        for block in blocks(entry):
            if block.get("type") == "tool_use" and isinstance(block.get("name"), str):
                args = block.get("input")
                calls.append(
                    [run, block["name"], args if isinstance(args, dict) else {}, entry.get("cwd"), block.get("id")]
                )
            elif block.get("type") == "tool_result":
                results[block.get("tool_use_id")] = (
                    entry.get("toolUseResult"),
                    block.get("is_error") is True,
                )

    records = []
    seq = {}
    for run, tool, args, cwd, call_id in calls:
        result, failed = results.get(call_id, (None, False))
        if tool == "Read":
            rest = read_record(args, result, failed)
        elif tool == "Glob":
            rest = glob_record(args, result, cwd, failed)
        elif tool in NO_READS:
            rest = {"reads": []}
        else:
            rest = {"opaque": True}
        seq[run] = seq.get(run, 0) + 1
        record = {
            "version": VERSION,
            "run": run[:MAX_NAME],
            "seq": seq[run],
            "tool": tool[:MAX_NAME],
            "args": args,
        }
        record.update(rest)
        records.append(record)
    return records


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        sys.stderr.write(__doc__)
        return 2
    for name in argv[1:]:
        fallback = os.path.splitext(os.path.basename(name))[0]
        with open(name, encoding="utf-8", errors="replace") as transcript:
            for record in convert(transcript, fallback):
                sys.stdout.write(json.dumps(record) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
