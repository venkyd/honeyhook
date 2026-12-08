#!/bin/sh
# Replays the synthetic trace set against the demo's placement file and
# rewrites REPORT.md and report.json. Needs a Rust toolchain; nothing else.
#
# The command prints paths relative to --root, so the reports are the same
# on every machine. CI runs this and fails if either file changes.
set -eu
cd "$(dirname "$0")"

coverage() {
    cargo run --quiet --locked -p honeyhook-cli -- coverage \
        --manifest manifest.json \
        --placements placements.json \
        --trace traces \
        --root sandbox \
        --recorded-root /home/dev \
        "$@"
}

coverage > REPORT.md
coverage --json > report.json
python3 test_convert_claude_code.py
sed -n '1,6p' REPORT.md
echo
echo "Wrote demo/coverage/REPORT.md and demo/coverage/report.json."
