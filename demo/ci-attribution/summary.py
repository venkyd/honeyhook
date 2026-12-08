# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Prints the demo's alerts as a Markdown table, for a GitHub job summary.

    summary.py <alerts file> >> "$GITHUB_STEP_SUMMARY"

It is the analyst's view without a Splunk: one row for each blocked request,
with the run it came from and a link to that attempt. Every value is from the
alert, and an alert holds no token text.
"""

import json
import sys


def cell(value):
    """A value as a table cell: no pipe or line break can end the cell, and
    backticks keep Markdown in a value from being rendered."""
    text = str(value if value is not None else "").replace("`", "'").replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    return f"`{text}`" if text else ""


def main():
    try:
        with open(sys.argv[1], encoding="utf-8") as alerts:
            rows = [json.loads(line) for line in alerts if line.strip()]
    except (OSError, ValueError, IndexError):
        rows = []
    if not rows:
        print("### honeyhook\n\nNo request was blocked in this job.")
        return
    print("### honeyhook blocked a request that held a decoy\n")
    print("The request did not reach the model. What the alert says about where it came from:\n")
    print("| Repository | Workflow | Job | Run | Attempt | Agent | Decoy | Result | Open the attempt |")
    print("|---|---|---|---|---|---|---|---|---|")
    for alert in rows:
        unmapped = alert.get("unmapped", {})
        labels = unmapped.get("labels", {})
        url = labels.get("run_url", "")
        # The gateway builds the link from checked parts; anything else is shown as text.
        link = f"[attempt {labels.get('run_attempt', '')}]({url})" if url.startswith("https://github.com/") and " " not in url and ")" not in url else cell(url)
        print("| " + " | ".join([
            cell(labels.get("repository")), cell(labels.get("workflow")), cell(labels.get("job")), cell(unmapped.get("run_id")),
            cell(labels.get("run_attempt")), cell(unmapped.get("agent_id")), cell(unmapped.get("token_id")), cell(alert.get("disposition")), link,
        ]) + " |")
    print("\nThese values are what the job said about itself; nothing verified them. The full alert is in the job's `alerts-attempt-N` artifact.")


main()
