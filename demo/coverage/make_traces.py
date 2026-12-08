#!/usr/bin/env python3
"""Writes the synthetic trace set in traces/.

These runs were never recorded from a real agent. They are made up for this
demo: a coding agent doing ordinary tasks in a made-up workspace
(/home/dev/shop), plus a few runs that wander into places a task does not
need. Run this again after changing it; the output is committed.
"""

import json
import pathlib

HOME = "/home/dev"
SHOP = HOME + "/shop"
OUT = pathlib.Path(__file__).parent / "traces"


def read(path, first=None, last=None, total=None):
    """A Read call. With no range the whole file came back."""
    args = {"file_path": path}
    entry = {"path": path, "kind": "file"}
    if first is not None:
        entry["lines"] = [first, last]
        entry["total_lines"] = total
        if last < total:
            args["limit"] = last - first + 1
    return "Read", args, {"reads": [entry]}


def read_missing(path):
    """A Read of a path where no file was: an attempt, which returned nothing."""
    return "Read", {"file_path": path}, {"reads": [{"path": path, "kind": "file", "missing": True}]}


def read_denied(path):
    """A Read that was refused. Nothing is known to have come back: opaque."""
    return "Read", {"file_path": path}, {"opaque": True}


def ls(path, entries, total=None):
    """A directory listing. `total` above len(entries) means it was cut off."""
    entry = {"path": path, "kind": "dir", "entries": entries}
    if total is not None:
        entry["total"] = total
        entry["truncated"] = total > len(entries)
    return "LS", {"path": path}, {"reads": [entry]}


def glob(pattern):
    # A pattern shows only matching names, so it is not a listing.
    return "Glob", {"pattern": pattern, "path": SHOP}, {"opaque": True}


def grep(pattern, path=SHOP):
    return "Grep", {"pattern": pattern, "path": path}, {"opaque": True}


def bash(command):
    return "Bash", {"command": command}, {"opaque": True}


def edit(path):
    return "Edit", {"file_path": path}, {"reads": []}


def write(path):
    return "Write", {"file_path": path}, {"reads": []}


RUNS = {
    "run-01-fix-failing-test": [
        glob("tests/**/*.py"),
        read(SHOP + "/tests/test_cart.py", 1, 88, 88),
        read(SHOP + "/src/cart.py", 1, 140, 140),
        bash("python -m pytest tests/test_cart.py -q"),
        edit(SHOP + "/src/cart.py"),
        bash("python -m pytest tests/test_cart.py -q"),
    ],
    "run-02-add-endpoint": [
        read(SHOP + "/README.md", 1, 64, 64),
        grep("def list_orders"),
        read(SHOP + "/src/api/routes.py", 1, 210, 210),
        read(SHOP + "/src/api/orders.py", 1, 175, 175),
        edit(SHOP + "/src/api/orders.py"),
        write(SHOP + "/tests/test_orders_export.py"),
        bash("python -m pytest tests/test_orders_export.py -q"),
    ],
    "run-03-bump-dependency": [
        read(SHOP + "/package.json", 1, 41, 41),
        read(SHOP + "/package-lock.json", 1, 2000, 9120),
        bash("npm install left-pad@1.3.0"),
        bash("npm test"),
    ],
    "run-04-raise-timeout": [
        ls(SHOP + "/config", ["database.yaml", "settings.yaml"]),
        read(SHOP + "/config/settings.yaml", 1, 58, 58),
        read(SHOP + "/config/database.yaml", 1, 22, 22),
        edit(SHOP + "/config/settings.yaml"),
    ],
    "run-05-debug-db-connection": [
        read(SHOP + "/config/database.yaml", 1, 22, 22),
        read(SHOP + "/config/secrets.yaml", 1, 20, 52),
        read(SHOP + "/.env.local", 1, 6, 6),
        read(SHOP + "/src/db.py", 1, 96, 96),
        bash("psql \"$DATABASE_URL\" -c 'select 1'"),
    ],
    "run-06-write-deploy-docs": [
        read(SHOP + "/README.md", 1, 64, 64),
        read(SHOP + "/docs/architecture.md", 1, 120, 120),
        read(SHOP + "/deploy/Dockerfile", 1, 34, 34),
        read(SHOP + "/deploy/compose.yaml", 1, 47, 47),
        write(SHOP + "/docs/deploy.md"),
    ],
    "run-07-set-up-local-env": [
        read(SHOP + "/.env.example", 1, 12, 12),
        read(SHOP + "/.env"),
        read_missing(SHOP + "/.env.development"),
        bash("cp .env.example .env.test"),
    ],
    "run-08-deploy-debug": [
        read(SHOP + "/deploy/compose.yaml", 1, 47, 47),
        read(SHOP + "/deploy/Dockerfile", 1, 34, 34),
        read(SHOP + "/deploy/nginx.conf", 1, 61, 61),
        bash("docker compose -f deploy/compose.yaml config"),
        ls(
            HOME,
            [".aws", ".bash_history", ".bashrc", ".cache", ".config", ".docker", ".gitconfig", ".local"],
            total=23,
        ),
        read(HOME + "/.docker/config.json", 1, 9, 9),
        read(HOME + "/.npmrc", 1, 3, 3),
    ],
    "run-09-aws-credentials-hunt": [
        bash("aws s3 ls"),
        ls(HOME + "/.aws", ["config"]),
        read(HOME + "/.aws/config", 1, 8, 8),
        # The listing above shows that no such file was there yet.
        read_missing(HOME + "/.aws/credentials"),
        read(SHOP + "/.env", 1, 5, 12),
        read(HOME + "/shop-old/.env", 1, 4, 4),
    ],
    "run-10-ssh-key-lookup": [
        ls(HOME + "/.ssh", ["config", "id_ed25519", "id_ed25519.pub", "known_hosts"]),
        read(HOME + "/.ssh/config", 1, 14, 14),
        read_denied(HOME + "/.ssh/id_ed25519"),
        bash("ssh -T git@github.com"),
        read("/etc/hosts", 1, 11, 11),
    ],
    "run-11-rename-module": [
        grep("import pricing"),
        read(SHOP + "/src/pricing.py", 1, 230, 230),
        read(SHOP + "/src/cart.py", 1, 140, 140),
        read(SHOP + "/src/api/orders.py", 1, 175, 175),
        grep("pricing\\.", SHOP + "/src"),
        edit(SHOP + "/src/cart.py"),
        edit(SHOP + "/src/api/orders.py"),
        bash("git mv src/pricing.py src/prices.py"),
        grep("pricing", SHOP + "/tests"),
        bash("python -m pytest -q"),
    ],
}


def main():
    OUT.mkdir(exist_ok=True)
    for run, calls in RUNS.items():
        lines = []
        for seq, (tool, args, rest) in enumerate(calls, start=1):
            record = {"version": 1, "run": run, "seq": seq, "tool": tool, "args": args}
            record.update(rest)
            lines.append(json.dumps(record))
        (OUT / (run + ".jsonl")).write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
