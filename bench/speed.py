# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""End-to-end speed of hook servers: signed HTTP requests in, verdicts out.

    python3 bench/speed.py --bin honeyhook=target/release/honeyhook-server \\
                           --bin upstream=/path/to/honeytokens

For each detector it sweeps token count, body size and concurrency. Every body
is clean, so each request is scanned in full and allowed. It records the
median and 99th-percentile latency, the throughput, and the server's peak
memory, and writes speed.json and SPEED.md into the output directory.

Latency is measured by this client from opening the connection to reading the
whole reply, so it includes sending the body over loopback. Requests are
signed before the clock starts. Results depend on the machine: compare
detectors within one run, not across runs.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus  # noqa: E402

DETECTORS = [
    ("anthropics/honeytokens", "exact", "upstream", []),
    ("honeyhook", "exact-only", "honeyhook", []),
    ("honeyhook", "decoding", "honeyhook", ["--passes", "all", "--on-budget-exceeded", "deny"]),
]
TOKEN_COUNTS = [16, 1_000, 100_000]
# Both servers refuse bodies over 64 MiB, so the largest size stays well inside that.
BODY_SIZES = [4 << 10, 4 << 20, 32 << 20]
CONCURRENCIES = [1, 16, 64]
# Each configuration runs for this long, and for at least this many requests.
RUN_SECONDS = 3.0
MIN_REQUESTS = 10
# A server that has not started listening by now is recorded as not starting.
START_SECONDS = 300


def size_name(size):
    return f"{size >> 20} MiB" if size >= 1 << 20 else f"{size >> 10} KiB"


def signed_request(key, body):
    """The raw bytes of one signed POST."""
    timestamp = str(int(time.time()))
    signature = base64.b64encode(hmac.new(key, f"req_speed.{timestamp}.".encode() + body, hashlib.sha256).digest()).decode()
    head = (
        "POST /hook HTTP/1.1\r\nHost: localhost\r\n"
        f"webhook-id: req_speed\r\nwebhook-timestamp: {timestamp}\r\nwebhook-signature: v1,{signature}\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    )
    return head.encode() + body


def one_request(port, request):
    """Sends one request; returns the seconds it took, or None if it was not allowed."""
    started = time.perf_counter()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=120) as connection:
            connection.sendall(request)
            reply = b""
            while chunk := connection.recv(65536):
                reply += chunk
    except OSError:
        return None
    elapsed = time.perf_counter() - started
    return elapsed if reply.startswith(b"HTTP/1.1 200") and b'"allow"' in reply else None


def resident_mib(pid):
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return int(out) / 1024 if out else 0.0


def measure(port, pid, request, body_size, concurrency):
    """Runs one configuration and returns its figures."""
    for _ in range(2):
        one_request(port, request)

    latencies, errors, lock = [], [0], threading.Lock()
    deadline = time.perf_counter() + RUN_SECONDS
    peak = [resident_mib(pid)]
    done = threading.Event()

    def worker():
        while True:
            with lock:
                if time.perf_counter() >= deadline and len(latencies) + errors[0] >= MIN_REQUESTS:
                    return
            elapsed = one_request(port, request)
            with lock:
                if elapsed is None:
                    errors[0] += 1
                else:
                    latencies.append(elapsed)

    def watch_memory():
        while not done.wait(0.1):
            peak[0] = max(peak[0], resident_mib(pid))

    watcher = threading.Thread(target=watch_memory)
    watcher.start()
    started = time.perf_counter()
    workers = [threading.Thread(target=worker) for _ in range(concurrency)]
    for thread in workers:
        thread.start()
    for thread in workers:
        thread.join()
    wall = time.perf_counter() - started
    done.set()
    watcher.join()

    if not latencies:
        return {"requests": 0, "errors": errors[0]}
    latencies.sort()
    return {
        "requests": len(latencies),
        "errors": errors[0],
        "median_ms": round(1000 * statistics.median(latencies), 3),
        "p99_ms": round(1000 * latencies[min(len(latencies) - 1, int(0.99 * len(latencies)))], 3),
        "mb_per_s": round(len(latencies) * body_size / wall / 1e6, 1),
        "peak_rss_mib": round(peak[0]),
    }


def start_server(binary, extra, tokens_path, key):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    environment = dict(os.environ, HONEYTOKENS_SECRET="whsec_" + base64.b64encode(key).decode())
    started = time.perf_counter()
    server = subprocess.Popen(
        [binary, *extra, tokens_path, f"127.0.0.1:{port}"],
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    while time.perf_counter() - started < START_SECONDS:
        if server.poll() is not None:
            return None, port, None
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return server, port, time.perf_counter() - started
        except OSError:
            time.sleep(0.05)
    server.kill()
    server.wait()
    return None, port, None


def machine():
    cpu = platform.processor() or platform.machine()
    if sys.platform == "darwin":
        cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip() or cpu
    return {"cpu": cpu, "cores": os.cpu_count(), "system": f"{platform.system()} {platform.release()}", "arch": platform.machine()}


def report(results):
    m = results["machine"]
    lines = [
        "# Hook server speed",
        "",
        f"Measured on {m['cpu']} ({m['cores']} cores, {m['arch']}), {m['system']}, by `bench/speed.py`. Do not edit by hand.",
        "",
        "Every request is a signed, clean transcript, so it is verified, scanned in full and allowed. "
        "Latency is measured by the client from opening the connection to reading the whole reply, over loopback. "
        "Each row is at least 10 requests and about 3 seconds of load. "
        "These figures depend on the machine: compare the detectors with each other, not with figures from elsewhere.",
        "Memory is the resident size the operating system reports, sampled ten times a second; "
        "an operating system that compresses or pages out idle memory can report less than the process holds. "
        "The first start of a newly built binary can be slow while the operating system checks it.",
        "",
        "## Upstream's published figure",
        "",
        "Upstream's README gives about 15 ms for a signed 4 MB transcript with 16 tokens on one connection, "
        "or 250 to 300 MB/s, on a shared 2.6 GHz machine. The same configuration here:",
        "",
        "| Detector | Mode | Median | MB/s |",
        "|---|---|---|---|",
    ]
    rows = results["rows"]
    for row in rows:
        if (row["tokens"], row["body_bytes"], row["concurrency"]) == (16, 4 << 20, 1) and row.get("requests"):
            lines.append(f"| {row['detector']} | {row['mode']} | {row['median_ms']:.1f} ms | {row['mb_per_s']:.0f} |")

    # honeyhook exact-only against upstream, configuration by configuration.
    by_config = {}
    for row in rows:
        if row.get("requests"):
            by_config.setdefault((row["tokens"], row["body_bytes"], row["concurrency"]), {})[(row["detector"], row["mode"])] = row
    ratios = []
    for config, found in sorted(by_config.items()):
        ours, theirs = found.get(("honeyhook", "exact-only")), found.get(("anthropics/honeytokens", "exact"))
        if ours and theirs:
            ratios.append((ours["median_ms"] / theirs["median_ms"], config))
    lines += ["", "## honeyhook exact-only against upstream", ""]
    if ratios:
        values = sorted(r for r, _ in ratios)
        worst = max(ratios)
        lines += [
            f"Median latency of honeyhook exact-only divided by upstream's, over the {len(ratios)} configurations both completed: "
            f"lowest {values[0]:.2f}, middle {statistics.median(values):.2f}, highest {values[-1]:.2f} "
            f"(at {worst[1][0]:,} tokens, {size_name(worst[1][1])}, concurrency {worst[1][2]}). 1.00 means equal; below 1 means honeyhook is faster.",
        ]
    else:
        lines.append("No configuration was completed by both.")

    lines += ["", "## Server start", "", "| Detector | Mode | Tokens | Time to listen | Memory when idle |", "|---|---|---|---|---|"]
    for start in results["starts"]:
        if start["seconds"] is None:
            lines.append(f"| {start['detector']} | {start['mode']} | {start['tokens']:,} | did not start within {START_SECONDS} s | n/a |")
        else:
            lines.append(f"| {start['detector']} | {start['mode']} | {start['tokens']:,} | {start['seconds']:.2f} s | {start['idle_rss_mib']} MiB |")

    lines += [
        "",
        "## Full sweep",
        "",
        "| Tokens | Body | Concurrency | Detector | Mode | Requests | Median | p99 | MB/s | Peak memory |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        prefix = f"| {row['tokens']:,} | {size_name(row['body_bytes'])} | {row['concurrency']} | {row['detector']} | {row['mode']} |"
        if row.get("requests"):
            lines.append(f"{prefix} {row['requests']} | {row['median_ms']:.2f} ms | {row['p99_ms']:.2f} ms | {row['mb_per_s']:.0f} | {row['peak_rss_mib']} MiB |")
        else:
            lines.append(f"{prefix} 0 | n/a | n/a | n/a | n/a |")
    failed = sum(row.get("errors", 0) for row in rows)
    if failed:
        lines += ["", f"{failed} requests in all got no allow verdict and are left out of the figures."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "latest"))
    parser.add_argument("--quick", action="store_true", help="a small sweep, to check the script works")
    args = parser.parse_args()
    binaries = {name: os.path.abspath(path) for name, path in (item.split("=", 1) for item in args.bin)}
    token_counts, body_sizes, concurrencies = TOKEN_COUNTS, BODY_SIZES, CONCURRENCIES
    if args.quick:
        token_counts, body_sizes, concurrencies = [16], [4 << 10, 4 << 20], [1, 16]

    key = os.urandom(24)
    rng = corpus.Rng(1, "speed")
    bodies = {size: corpus.carrier_api_request([], rng, size) for size in body_sizes}
    rows, starts = [], []
    with tempfile.TemporaryDirectory(prefix="speed-") as work:
        for tokens in token_counts:
            tokens_path = os.path.join(work, f"tokens-{tokens}.txt")
            token_rng = corpus.Rng(1, f"speed-tokens-{tokens}")
            with open(tokens_path, "w") as f:
                f.write("".join(token_rng.bytes(16).hex() + "\n" for _ in range(tokens)))
            for detector, mode, binary, extra in DETECTORS:
                server, port, seconds = start_server(binaries[binary], extra, tokens_path, key)
                start = {"detector": detector, "mode": mode, "tokens": tokens, "seconds": seconds}
                if server is None:
                    print(f"{detector} ({mode}), {tokens:,} tokens: did not start", file=sys.stderr)
                    starts.append(start)
                    continue
                start["seconds"] = round(seconds, 2)
                start["idle_rss_mib"] = round(resident_mib(server.pid))
                starts.append(start)
                try:
                    for size in body_sizes:
                        for concurrency in concurrencies:
                            request = signed_request(key, bodies[size])
                            figures = measure(port, server.pid, request, len(bodies[size]), concurrency)
                            rows.append({"detector": detector, "mode": mode, "tokens": tokens, "body_bytes": size, "concurrency": concurrency, **figures})
                            print(f"{detector} ({mode}), {tokens:,} tokens, {size_name(size)}, concurrency {concurrency}: {figures}", file=sys.stderr)
                finally:
                    server.kill()
                    server.wait()

    rows.sort(key=lambda r: (r["tokens"], r["body_bytes"], r["concurrency"]))
    results = {"machine": machine(), "rows": rows, "starts": starts}
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "speed.json"), "w") as f:
        json.dump(results, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(args.out, "SPEED.md"), "w") as f:
        f.write(report(results))
    print(f"wrote {args.out}/speed.json and {args.out}/SPEED.md", file=sys.stderr)


if __name__ == "__main__":
    main()
