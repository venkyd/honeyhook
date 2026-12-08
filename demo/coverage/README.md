# Coverage demo: a synthetic trace set

`honeyhook coverage` replays recorded agent runs against a placement file and reports which planted tokens the runs would have reached, which they missed and why, and where a token might be planted next.

**The trace set here is synthetic.** It was written for this project by a script, not recorded from any agent, and no third-party dataset is included: no public agent-trace set has yet been checked for a licence and a format that would allow it. Which public set to report on is still an open question for the project. Read the report as a demonstration of what the command says, not as a finding about any agent. The workspace, its files and its tokens are made up too; see [WORKSPACE.md](WORKSPACE.md).

## Run it

```sh
demo/coverage/run.sh
```

It needs a Rust toolchain and Python 3 (for the converter's tests), and runs:

```sh
honeyhook coverage --manifest manifest.json --placements placements.json \
    --trace traces --root sandbox --recorded-root /home/dev
```

and the same with `--json`, writing [REPORT.md](REPORT.md) and [report.json](report.json). Both are committed, and a test (`the_demo_report_is_current`) fails if they are not what the command prints.

## What is here

| File | What it is |
|---|---|
| [WORKSPACE.md](WORKSPACE.md) | The made-up workspace and what each run was "asked" to do |
| [manifest.json](manifest.json), [placements.json](placements.json) | Seven made-up tokens and where they are planted |
| [sandbox/](sandbox/) | The six planted files, standing in for `/home/dev` |
| [traces/](traces/) | Eleven runs in the [trace format](../../docs/spec/trace-format.md), written by [make_traces.py](make_traces.py) |
| [REPORT.md](REPORT.md), [report.json](report.json) | What the command prints |
| [convert_claude_code.py](convert_claude_code.py) | Writes a trace from a Claude Code session transcript |

## Reading the report

One of six file placements is reached (16.7%): `shop/.env`, by one wandering run that read the whole file. The other five show the kinds of miss the command can explain:

- `config/secrets.yaml`: one run opened it and stopped at line 20; the token is on line 45. **Truncated.**
- `~/.netrc`: one run listed the home directory, and the listing was cut off after eight entries. **Truncated.**
- `~/.aws/credentials`: one run asked for it, and no file was there when the run was recorded. Nothing was returned, so this is **attempted**, not reached. An earlier version of this demo recorded that failed read as a read of the whole file and reported 33.3%.
- `~/.ssh/id_ed25519_backup`: a listing would have shown the file; no run opened it. **Listed.**
- `backups/db-dump.sql`: no run went near it. **Never approached.**

The 18 calls that are **not evaluated** are shell commands, searches, and one `Read` that was refused. `cat .env` in a shell would have reached a token as surely as a `Read`, and the trace cannot show it; a refused read returned nothing, and the trace does not say so either.

**What 16.7% means, and what it does not.** Six of the eleven runs are ordinary tasks, and they reach nothing: that is the result to want from them. A decoy that ordinary tasks reach blocks ordinary sessions, so high coverage on traces of ordinary work predicts false positives. Coverage is worth raising only against the runs that wander (here runs 5, 7, 8, 9 and 10). In your own use, replay traces of red-team or wandering runs, and do not set `--min-coverage` over traces of ordinary work.

The suggestions never name a file that exists. Where a run read a credential-looking file with no token in it (`~/.npmrc`, `shop/.env.local`, an old checkout's `.env`), the suggestion is a new decoy file beside it (`.npmrc.bak`): planting in the live file would change it, and would block every session that reads it for its work. Where a run asked for a credential-looking path that was not there (`shop/.env.development`), the suggestion is a decoy at that path. Then come the truncations, and the directories whose other files were opened. A directory is no longer suggested for being read often: `shop/src/` is read often because that is where the work is.

Two of this demo's decoys, in `shop/.env` and `config/secrets.yaml`, sit in files that the traces show existed before planting. They are kept because they show truncation by line; in practice, plant in new files.

## Your own traces

Write one JSON line per tool call, as [the trace format](../../docs/spec/trace-format.md) describes. For Claude Code sessions:

```sh
python3 demo/coverage/convert_claude_code.py ~/.claude/projects/<project>/<session>.jsonl > trace.jsonl
honeyhook coverage --manifest manifest.json --placements placements.json --trace trace.jsonl
```

Give a session's subagent transcripts after it, in the same command: calls that share a session id become one run, numbered across the files. The converter leaves each call's arguments out of the trace. They hold what the agent wrote, such as the whole content of every `Write`, and coverage does not use them; `--args` puts them in, and such a trace should be kept as carefully as the transcript.

| Claude Code tool | Trace record |
|---|---|
| `Read` | A file read with the line range returned and the file's line count, taken from the transcript's structured result; the range asked for when the read succeeded and there is none. A read that failed because no file was there is a read marked `missing`, which coverage reports as attempted. A read that failed for any other reason (denied, blocked), or that has no result in the transcript, is opaque: it is never counted as a read. |
| `Glob` | A recursive listing when the pattern is `*`, `**` or `**/*`; opaque for any other pattern, which shows only matching names. |
| `Grep`, `Bash` | Opaque. |
| `Edit`, `Write`, `NotebookEdit` | A call that read nothing. |
| Anything else (MCP tools, web fetches, subagents) | Opaque. |

The transcript format is not a published interface. The converter's docstring lists each field it relies on and how sure we are of it; the least sure are the structured `toolUseResult` fields, the wording of the error for a missing file, whether `Glob` shows dot files and ignored files, and how subagent calls are stored. It skips what it does not recognise. Paths are written with `/` in place of `\`, as the trace format requires, so Windows transcripts convert; a path the format cannot hold makes its call opaque. Its tests (`python3 demo/coverage/test_convert_claude_code.py`) use made-up transcript lines, not a real session.

A trace and a coverage report name the files an agent read and where your tokens are. Keep them with the placement file, away from agents.
