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
certificate is verified before anything is sent, and a redirect is an error
and is not followed. No message this prints holds the token, the address, or
text the far end sent.

A collector with a self-signed certificate (a Splunk Cloud trial has one, and
so does a new Splunk Enterprise) fails the usual verification. For that, set
SPLUNK_HEC_CERT_SHA256 to the SHA-256 fingerprint of the collector's
certificate, in hex. The certificate presented must then be exactly that one,
which is a stricter check than the usual one, not a way around it. To read a
collector's fingerprint:

    send_to_splunk.py --fingerprint https://host:8088
"""

import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import urllib.parse

PATH = "/services/collector/event"


def connect(parts):
    """An open connection to the collector whose certificate has been checked.
    Nothing has been sent on it yet."""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if parts.scheme == "http":
        connection = http.client.HTTPConnection(parts.hostname, port, timeout=30)
        connection.connect()
        return connection
    pin = re.sub(r"[:\s]", "", os.environ.get("SPLUNK_HEC_CERT_SHA256", "")).lower()
    if not pin:
        connection = http.client.HTTPSConnection(parts.hostname, port, timeout=30, context=ssl.create_default_context())
        connection.connect()  # verifies the chain and the name
        return connection
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        sys.exit("SPLUNK_HEC_CERT_SHA256 must be 64 hex digits")
    # The fingerprint takes the place of the chain and the name: the
    # certificate must be this exact one.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection(parts.hostname, port, timeout=30, context=context)
    connection.connect()
    if hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest() != pin:
        connection.close()
        sys.exit("the collector's certificate is not the one SPLUNK_HEC_CERT_SHA256 names; nothing was sent")
    return connection


def fingerprint(url):
    """Prints the SHA-256 fingerprint of the certificate at an address. It
    sends nothing but the TLS handshake."""
    try:
        parts = urllib.parse.urlsplit(url)
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=30, context=context)
        connection.connect()
        print(hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest())
        connection.close()
    except Exception as error:
        sys.exit(f"could not read the certificate: {type(error).__name__}")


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
    return parts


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
    if len(sys.argv) == 3 and sys.argv[1] == "--fingerprint":
        return fingerprint(sys.argv[2])
    if len(sys.argv) != 2:
        sys.exit("usage: send_to_splunk.py <alerts file>   or   send_to_splunk.py --fingerprint https://host:port")
    token = setting("SPLUNK_HEC_TOKEN")
    if not setting("SPLUNK_HEC_URL") or not token:
        sys.exit("set SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN")
    parts, found = address(), events(sys.argv[1])
    if not found:
        print("No alerts to send.")
        return
    # The collector takes several events in one request, one JSON object after
    # another. http.client does not follow a redirect, which would carry the
    # authorization header to another address.
    try:
        connection = connect(parts)
        connection.request("POST", PATH, "\n".join(found).encode(), {"authorization": f"Splunk {token}", "content-type": "application/json"})
        response = connection.getresponse()
        status, body = response.status, response.read(4096)
        connection.close()
    except ssl.SSLCertVerificationError:
        sys.exit("the collector's certificate could not be verified; nothing was sent. For a self-signed one, see SPLUNK_HEC_CERT_SHA256")
    except Exception as error:  # the message of an error may hold the address or a header
        sys.exit(f"could not send to Splunk: {type(error).__name__}")
    # Only the status and the collector's own number for what was wrong (4 is
    # a bad token, 7 a wrong index): never the body as it came.
    try:
        code = json.loads(body).get("code")
    except Exception:
        code = None
    if status != 200 or code != 0:
        detail = f", collector code {code}" if isinstance(code, int) else ""
        sys.exit(f"Splunk answered HTTP {status}{detail}")
    print(f"Sent {len(found)} alert(s) to Splunk.")


main()
