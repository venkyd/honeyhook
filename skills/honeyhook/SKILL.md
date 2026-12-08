---
name: honeyhook
description: Plant, verify, rotate, retire and revoke honeytokens (decoy secrets) with the honeyhook CLI, and report their status. Use when the user asks to plant decoys, check that they are still in place, rotate a leaked decoy, or see which decoys are expiring.
---

# honeyhook

This skill is a wrapper around the `honeyhook` command-line tool. It has no logic of its own: run the commands below and report what they print.

## Rules that are not optional

Honeytokens are decoy secrets. Everything sent to the model in this session is screened for them, and a session that contains a token's text is blocked. So:

- **Never read a planted location.** Do not open, `cat`, `grep`, diff or print any file, Secret or record that a placement names, before or after planting. To check a placement, run `honeyhook verify`.
- **Never read the manifest or the placement file.** The manifest holds the tokens; the placement file is the map of every decoy. Pass their paths to the CLI; do not open them. Ask the user for the paths if you do not have them.
- **Never print, copy or pass on token text**, and never write a token anywhere yourself. The CLI writes tokens to their locations; you only name token ids (`decoy-001`).
- Do not run a placement's `command`, `kubectl get secret` or anything else that would show a planted value.
- Do not commit the manifest, the placement file, its `.log`, or an allowlist.

The CLI's own output is safe to read: it names tokens by id only.

## Commands

`M` is the manifest, `P` the placement file.

| The user wants | Run |
|---|---|
| New decoys | `honeyhook generate --manifest M --placements P --place <path> [--place <path> ...]` |
| Decoys written to their locations | `honeyhook plant --manifest M --placements P [<id> ...]` |
| To know they are still in place | `honeyhook verify --manifest M --placements P` (exit 1: something drifted) |
| To know what exists and what expires soon | `honeyhook status --manifest M [--expiring-days N]` (exit 1: expired or expiring) |
| A decoy replaced, for example after it leaked | `honeyhook rotate --manifest M --placements P --reason leak <id> ...` |
| A decoy taken out of its location | `honeyhook retire --manifest M --placements P <id> ...` |
| A decoy to stop matching | `honeyhook revoke --manifest M --placements P <id> ...` (exit 1 and `NOT REVOKED`: it could not be taken out of a location, so it still matches) |

Options worth knowing:

- `--root <dir>` on plant, rotate, retire and revoke: refuse to write files outside that directory. Use it when planting into a repository.
- `--kubectl <path>` when placements are in Kubernetes Secrets.
- `--key <secret key file>` on rotate, retire and revoke when the manifest is signed (the command says so if it is needed). Ask the user for the key file's path; do not read it.
- `--reason leak|schedule|other` is recorded in the audit log.
- `--timeout <seconds>` (default 60) on plant, verify, rotate, retire and revoke: how long `kubectl` or a placement's command may take before it is stopped and the placement reported as failed.
- `--force` on revoke: revoke a decoy even though it could not be taken out of a location. Only when the user asks for it: the decoy then stays planted, matches nothing, and `verify` reports its placement as `UNKNOWN` until the user cleans the location and deletes the entry.

If rotate was interrupted or failed, run the same rotate again: it takes up the replacement the earlier run made and does not make another.

Run `honeyhook` with no arguments for the full usage.

## Reporting

Relay the CLI's lines and its exit code. A line with `FAILED`, `NOT REMOVED`, `NOT REVOKED`, `ABSENT`, `MISSING`, `RETIRED`, `UNPLACED`, `UNKNOWN`, `UNREADABLE`, `EXPIRED` or `EXPIRING` in capitals, or one that starts with `warning:`, needs the user's attention: say which id and location, and what the line says. Do not investigate by looking at the location yourself.

An expired decoy still matches, and so does a retired one; only revoke (or `rotate --revoke`) stops a decoy matching.

After rotate, retire or revoke, remind the user that servers loading a hashed or signed copy of the manifest need it hashed and signed again (`honeyhook hash`, `honeyhook sign`).
