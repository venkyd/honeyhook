# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""Posts the demo's alerts to a Splunk HTTP Event Collector.

    SPLUNK_HEC_URL=https://host:8088 SPLUNK_HEC_TOKEN=... send_to_splunk.py <alerts file>

SPLUNK_HEC_URL is the collector's address, with or without the
`/services/collector/event` path. Each line of the alerts file becomes one
event with the sourcetype `honeyhook:ocsf` (set SPLUNK_SOURCETYPE to change
it, and SPLUNK_INDEX to name an index), stamped with the alert's own time.

It is a helper for this demo and lives here, not in the library: honeyhook's
own webhook target is a plain `http://` address with no authorization header,
which a collector does not accept. The token is sent only to SPLUNK_HEC_URL
and is never printed.
"""

import json
import os
import sys
import urllib.error
import urllib.request

PATH = "/services/collector/event"


def main():
    url, token = os.environ.get("SPLUNK_HEC_URL", "").rstrip("/"), os.environ.get("SPLUNK_HEC_TOKEN", "")
    if not url or not token:
        sys.exit("set SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN")
    if not url.startswith(("https://", "http://")):
        sys.exit("SPLUNK_HEC_URL must start with https:// or http://")
    if not url.endswith(PATH):
        url += PATH
    events = []
    with open(sys.argv[1], encoding="utf-8") as alerts:
        for line in alerts:
            if not line.strip():
                continue
            alert = json.loads(line)
            event = {"event": alert, "sourcetype": os.environ.get("SPLUNK_SOURCETYPE", "honeyhook:ocsf"), "time": alert["time"] / 1000}
            if os.environ.get("SPLUNK_INDEX"):
                event["index"] = os.environ["SPLUNK_INDEX"]
            events.append(json.dumps(event))
    if not events:
        print("No alerts to send.")
        return
    # The collector takes several events in one request, one JSON object after another.
    request = urllib.request.Request(url, "\n".join(events).encode(), {"authorization": f"Splunk {token}", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            response.read()
    except urllib.error.HTTPError as error:
        # The collector's reply says what was wrong (a bad token, a disabled
        # index) and does not repeat the token.
        sys.exit(f"Splunk answered {error.code}: {error.read(300).decode(errors='replace')}")
    except urllib.error.URLError as error:
        sys.exit(f"could not reach Splunk: {error.reason}")
    print(f"Sent {len(events)} alert(s) to Splunk.")


main()
