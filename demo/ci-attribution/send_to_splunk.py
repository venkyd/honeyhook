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
which a collector does not accept.

Care is taken with the token. It goes only to the address given: the address
must be `https://` (plain `http://` is accepted for localhost alone), the
certificate is verified, and a redirect is an error and is not followed. No
message this prints holds the token, the address, or text the far end sent.
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

PATH = "/services/collector/event"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the authorization header to another address."""

    def redirect_request(self, *args, **kwargs):
        return None


def setting(name):
    value = os.environ.get(name, "").strip()
    if any(character.isspace() or not character.isprintable() for character in value):
        sys.exit(f"{name} holds a space or a control character")
    return value


def address():
    url = setting("SPLUNK_HEC_URL").rstrip("/")
    try:
        parts = urllib.parse.urlsplit(url)
        host, _ = parts.hostname, parts.port  # .port raises on a bad port
    except ValueError:
        sys.exit("SPLUNK_HEC_URL is not a valid address")
    local = host in ("localhost", "127.0.0.1", "::1")
    if not host or parts.scheme not in ("https", "http") or (parts.scheme == "http" and not local):
        sys.exit("SPLUNK_HEC_URL must be an https:// address (http:// is accepted for localhost only)")
    for known in (PATH, "/services/collector"):
        if url.endswith(known):
            url = url[: -len(known)]
            break
    return url + PATH


def events(path):
    found = []
    try:
        with open(path, encoding="utf-8") as alerts:
            for number, line in enumerate(alerts, 1):
                if not line.strip():
                    continue
                alert = json.loads(line)
                event = {"event": alert, "sourcetype": setting("SPLUNK_SOURCETYPE") or "honeyhook:ocsf", "time": alert["time"] / 1000}
                if setting("SPLUNK_INDEX"):
                    event["index"] = setting("SPLUNK_INDEX")
                found.append(json.dumps(event))
    except OSError as error:
        sys.exit(f"could not read the alerts file: {error.strerror}")
    except (ValueError, KeyError, TypeError):
        sys.exit(f"line {number} of the alerts file is not a honeyhook alert")
    return found


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: send_to_splunk.py <alerts file>")
    token = setting("SPLUNK_HEC_TOKEN")
    if not setting("SPLUNK_HEC_URL") or not token:
        sys.exit("set SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN")
    url, found = address(), events(sys.argv[1])
    if not found:
        print("No alerts to send.")
        return
    # The collector takes several events in one request, one JSON object after another.
    request = urllib.request.Request(url, "\n".join(found).encode(), {"authorization": f"Splunk {token}", "content-type": "application/json"})
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as response:
            code = json.loads(response.read(4096)).get("code")
    except urllib.error.HTTPError as error:
        # Only the status and the collector's own number for what was wrong
        # (4 is a bad token, 7 a wrong index): never the body as it came.
        try:
            code = json.loads(error.read(4096)).get("code")
        except Exception:
            code = None
        detail = f", collector code {code}" if isinstance(code, int) else ""
        sys.exit(f"Splunk answered HTTP {error.code}{detail}")
    except Exception as error:  # the message of an error may hold the address or a header
        sys.exit(f"could not send to Splunk: {type(error).__name__}")
    if code != 0:
        sys.exit("Splunk did not confirm the events")
    print(f"Sent {len(found)} alert(s) to Splunk.")


main()
