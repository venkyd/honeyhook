# Honeyhook CLI

Use `honeyhook` from your `PATH`, or run `./honeyhook` in the extracted [release](INSTALL.md) directory.

## Generate, plant, and verify

Start in a directory intended for decoys. This example creates a synthetic token and plants it in a file under the current directory.

```sh
honeyhook generate --manifest manifest.json --placements placements.json --place demo-decoy.env
honeyhook plant --manifest manifest.json --placements placements.json --root "$PWD"
honeyhook verify --manifest manifest.json --placements placements.json
```

The manifest holds the token values. The placement file maps each token ID to a location. Restrict access to both files and give the server just the manifest it needs to scan. The CLI reports token IDs and `verify` exits 1 when it finds drift.

## Prepare a server manifest

Use a hashed manifest to avoid placing plaintext token values on the enforcement host. Keep the plaintext manifest for lifecycle commands and use tokens of at least 20 characters for hashing.

```sh
honeyhook hash --manifest manifest.json --out hashed.json
honeyhook keygen --secret-key signing.key --public-key signing.pub
honeyhook sign --manifest hashed.json --secret-key signing.key
```

Keep the secret key with the signer. The server takes the signed manifest, its `.sig` file, and the public key supplied through `--manifest-key`. See the [manifest format](spec/manifest-format.md) for format rules and the [hook guide](CLAUDE.md#hook-options) for the server options.

## Lifecycle

| Command | Result |
|---|---|
| `plant` | Write each token to its configured location and leave existing matching placements in place |
| `verify` | Check that each decoy is where the placement file says it is |
| `status` | List token states and flag expiry within a configurable window |
| `rotate` | Replace the token in its placements and retain the old token as retired by default |
| `retire` | Remove the placement while keeping the token matched in the manifest |
| `revoke` | Remove the placement and the token from the manifest so later requests stop matching it once the server reloads |

```sh
honeyhook status --manifest manifest.json --expiring-days 30
honeyhook rotate --manifest manifest.json --placements placements.json --reason leak decoy-001
honeyhook retire --manifest manifest.json --placements placements.json decoy-002
honeyhook revoke --manifest manifest.json --placements placements.json decoy-003
```

The examples for `retire` and `revoke` assume those token IDs exist in the manifest. Retired and expired tokens continue to match. A partially completed rotation can resume using its existing replacement. `revoke` leaves the token enrolled when it cannot remove a placement, unless you explicitly use `--force`. The registry requires at least one token.

| Placement surface | What to specify |
|---|---|
| File | A path relative to the placement file. Use `--root` to restrict the destination tree and use `raw` for structured file extensions such as `.json` or `.yaml` |
| Kubernetes | A namespace and Secret name. Check the current `kubectl` context before planting |
| Command | An executable and arguments that receive the decoy on standard input. Optional check and remove commands support later verification and withdrawal |

The [placement specification](spec/placement-format.md) documents the format and audit log. Restrict command placement files to trusted operators. The CLI bounds external planter calls with `--timeout`.

Pass `--key` when changing a signed manifest and retain a verified copy of the manifest and signature together. If the active server uses a hashed manifest, regenerate and sign its copy after the lifecycle change. Lifecycle commands record outcomes in a JSON Lines log beside the placement file. Review the command result and the log after a partial failure.

## Coverage

Replay JSON Lines tool-call traces to see which planted decoys a run would have reached.

```sh
honeyhook coverage --manifest manifest.json --placements placements.json --trace traces/
```

| Finding | Meaning |
|---|---|
| Reached | The recorded read covered the token’s position |
| Truncated | The read or listing stopped short of the token |
| Partial | The recorded read covered part of a file and the token’s position could not be established |
| Attempted | The agent asked for a file that was absent |
| Listed | A listing showed the decoy’s filename |
| Near miss | The agent read a neighbouring file or listed a parent directory |
| Not planted | The token was absent from its expected file or manifest |
| Not evaluated | The trace could not establish the call’s reads |

With `--manifest`, the command checks the token position against the recorded read range. The reported percentage is the share of file placements reached by at least one run. Other placement surfaces are reported separately. If you omit the manifest, the result is path-only evidence.

Use `--root` and `--recorded-root` when mapping traces from another workspace. `--json` emits machine-readable results. Use `--min-coverage` with test runs that intentionally wander outside task scope. Ordinary tasks help you find decoys that could block legitimate workflows.

The [coverage demo](../demo/coverage/README.md) includes a synthetic trace set, a sample report, and a converter for Claude Code transcripts. See the [trace format](spec/trace-format.md) for recording requirements. Store coverage reports with the restricted placement data.

### Scanner allowlists

`honeyhook allowlist` exports exclusions for designated decoy files. Place decoys in dedicated files because a path-level exclusion covers the entire file. Generate exclusions from the restricted placement file in trusted CI. The [CLI reference](../crates/cli/src/lifecycle.rs) lists scanner-specific flags and the [changelog](../CHANGELOG.md) records which integrations have been tested.

### Agent skill

The [Honeyhook agent skill](../skills/honeyhook/SKILL.md) describes how to operate the CLI while keeping token values out of an agent's context.
