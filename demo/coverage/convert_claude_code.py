#!/usr/bin/env python3
"""Converts a Claude Code session transcript to a honeyhook trace.

    convert_claude_code.py [--args] SESSION.jsonl [SESSION.jsonl ...] > trace.jsonl

The output is the trace format of docs/spec/trace-format.md, one record per
tool call, ready for `honeyhook coverage --trace`.

Arguments are left out unless --args is given. A call's arguments hold what
the agent wrote: the whole content of a Write, both strings of an Edit, every
shell command. In a real session that includes real secrets, and coverage does
not need any of it. With --args each record carries its arguments as logged:
keep such a trace as you would keep the transcript.

Several transcripts may be given, a session and its subagents' say. Sequence
numbers go on rising across them for each run, in the order given, so calls
that share a session id make one run that coverage accepts.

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
  * A Read of a file that is not there comes back as an error whose text
    says "does not exist" (or carries the system's "No such file" / ENOENT).
    (Less sure: the wording is not an interface. If it changes, such reads
    become opaque, which understates and never overstates.)
  * Subagent ("sidechain") calls are in files of their own in newer versions
    and inline, marked "isSidechain": true, in older ones. Inline ones are
    converted like any other call, under the same run. (Unsure.)

The mapping:

  Read          one file read. Lines startLine..startLine+numLines-1 of
                totalLines when the result says so; otherwise the range the
                arguments asked for (offset, limit; Read returns at most 2000
                lines when no limit is given), with no total, which coverage
                reports as "partial" unless the range is shown to hold the
                token. A read that failed because no file was there is
                recorded as a read marked "missing": the agent asked for the
                path, and coverage reports an attempt, not a reach. A read
                that failed for any other reason (permission denied, a hook
                blocked it, the file was too large), and a Read with no
                result in the transcript, returned nothing that is known:
                the call is opaque.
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

Paths: a backslash is written as "/", since the trace format separates the
parts of a path with "/" and Windows transcripts do not. (A file name that
really holds a backslash, on a system that allows one, is misread.) A path
the trace format cannot hold (a control character, more than 4096 bytes)
makes the call opaque. A run id or tool name is cut to 128 bytes, and a
control character in one is written as "?".

Only the Python standard library is used.
"""

import json
import os
import sys
import unicodedata

VERSION = 1
# Read returns at most this many lines when no limit is given.
DEFAULT_READ_LINES = 2000
WHOLE_TREE_PATTERNS = ("*", "**", "**/*")
NO_READS = ("Edit", "MultiEdit", "Write", "NotebookEdit", "TodoWrite")
MAX_NAME = 128
MAX_PATH = 4096
# What the error of a Read says when no file was at the path.
NOT_FOUND = ("does not exist", "no such file", "enoent")
OPAQUE = {"opaque": True}


def blocks(entry):
    """The content blocks of a transcript line, or nothing."""
    message = entry.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, list):
        return []
    return [block for block in content if isinstance(block, dict)]


def whole_number(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def name_text(value, fallback):
    """A run id or tool name the trace format can hold: 1 to 128 bytes of
    UTF-8 with no control characters."""
    text = "".join("?" if unicodedata.category(c) == "Cc" else c for c in value)
    # Cut by bytes, not characters, and never in the middle of a character.
    cut = text.encode("utf-8", errors="replace")[:MAX_NAME].decode("utf-8", errors="ignore")
    return cut or fallback


def trace_path(value):
    """A path as the trace format writes it, or None when it cannot."""
    if not isinstance(value, str) or not value:
        return None
    path = value.replace("\\", "/")
    try:
        size = len(path.encode("utf-8"))
    except UnicodeError:
        return None
    if size > MAX_PATH or any(unicodedata.category(c) == "Cc" for c in path):
        return None
    return path


def result_text(block):
    """The text of a tool_result block."""
    content = block.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(
            part["text"] for part in content if isinstance(part, dict) and isinstance(part.get("text"), str)
        )
    return ""


def read_record(args, outcome):
    """`outcome` is None when the transcript holds no result for the call,
    else (structured result, failed, text of the result)."""
    path = trace_path(args.get("file_path"))
    if path is None or outcome is None:
        return OPAQUE
    result, failed, text = outcome
    entry = {"path": path, "kind": "file"}
    if failed:
        if any(marker in text.lower() for marker in NOT_FOUND):
            entry["missing"] = True
            return {"reads": [entry]}
        # Denied, blocked, too large: nothing is known to have been returned.
        return OPAQUE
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
    # The read succeeded with no structured result: all that is known is
    # what was asked for.
    offset = args.get("offset")
    limit = args.get("limit")
    start = offset if whole_number(offset) and offset >= 1 else 1
    count = limit if whole_number(limit) and limit >= 1 else DEFAULT_READ_LINES
    entry["lines"] = [start, start + count - 1]
    return {"reads": [entry]}


def glob_record(args, outcome, cwd):
    pattern = args.get("pattern")
    path = trace_path(args.get("path") or cwd)
    if outcome is None or outcome[1] or pattern not in WHOLE_TREE_PATTERNS or path is None:
        return OPAQUE
    result = outcome[0]
    entry = {"path": path, "kind": "dir", "recursive": pattern != "*"}
    if isinstance(result, dict):
        names = result.get("filenames")
        if isinstance(names, list):
            names = [trace_path(name) for name in names]
            if all(name is not None for name in names):
                entry["entries"] = names
        if isinstance(result.get("truncated"), bool):
            entry["truncated"] = result["truncated"]
    if "entries" not in entry:
        # What the listing showed is not known, so it is not known to be whole.
        return OPAQUE
    return {"reads": [entry]}


def convert(lines, fallback_run="session", seq=None, with_args=False):
    """Trace records for the lines of one transcript, in call order.

    `seq` holds the last sequence number given to each run. Pass the same
    dictionary for every transcript of one trace, so that a run that goes on
    in a second transcript goes on counting.
    """
    seq = {} if seq is None else seq
    calls = []  # [run, tool, args, cwd, tool_use_id]
    outcomes = {}  # tool_use_id -> (structured result, failed, text)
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
        run = name_text(run if isinstance(run, str) else "", name_text(fallback_run, "session"))
        for block in blocks(entry):
            call_id = block.get("id" if block.get("type") == "tool_use" else "tool_use_id")
            # An id that is not a string cannot be matched to anything.
            call_id = call_id if isinstance(call_id, str) else None
            if block.get("type") == "tool_use" and isinstance(block.get("name"), str):
                args = block.get("input")
                calls.append([run, block["name"], args if isinstance(args, dict) else {}, entry.get("cwd"), call_id])
            elif block.get("type") == "tool_result" and call_id is not None:
                outcomes[call_id] = (
                    entry.get("toolUseResult"),
                    block.get("is_error") is True,
                    result_text(block),
                )

    records = []
    for run, tool, args, cwd, call_id in calls:
        outcome = outcomes.get(call_id) if call_id is not None else None
        if tool == "Read":
            rest = read_record(args, outcome)
        elif tool == "Glob":
            rest = glob_record(args, outcome, cwd)
        elif tool in NO_READS:
            rest = {"reads": []}
        else:
            rest = OPAQUE
        seq[run] = seq.get(run, 0) + 1
        record = {
            "version": VERSION,
            "run": run,
            "seq": seq[run],
            "tool": name_text(tool, "unknown"),
        }
        if with_args:
            record["args"] = args
        record.update(rest)
        records.append(record)
    return records


def main(argv):
    names = [name for name in argv[1:] if name != "--args"]
    if not names or names[0] in ("-h", "--help"):
        sys.stderr.write(__doc__)
        return 2
    seq = {}
    for name in names:
        fallback = os.path.splitext(os.path.basename(name))[0]
        with open(name, encoding="utf-8", errors="replace") as transcript:
            for record in convert(transcript, fallback, seq, "--args" in argv[1:]):
                sys.stdout.write(json.dumps(record) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
