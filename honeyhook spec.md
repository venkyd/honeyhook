# Honeyhook roadmap

Honeyhook uses planted decoy secrets to detect unexpected agent access and block governed model requests that carry those decoys.

| Document | What it covers |
|---|---|
| [README](README.md) | Try the demo, install a release, or deploy a hook |
| [Design](docs/DESIGN.md) | How the matcher, enforcement points, and alert delivery fit together |
| [Open spec 1.0](docs/spec/README.md) | Versioned formats, verdict behaviour, and conformance tests |
| [Changelog](CHANGELOG.md) | What shipped and the limits of each release |

## Roadmap

The v0.3 release candidate includes token placement and rotation, trace-based placement coverage, and an open conformance suite. The next work centres on validating the deployment path.

| Priority | Evidence to collect |
|---|---|
| Claude Enterprise pilot | Normal requests pass, a planted decoy produces a denial with a matching SOC finding, and latency and outage behaviour are measured |
| Placement coverage | Replay an approved agent trace alongside the [synthetic example](demo/coverage/README.md) and check that the report helps operators choose placements |
| Signed manifest recovery | Exercise an interrupted update and verify that the last valid token set remains usable |

## Future work

- Run CI scope checks against routine agent tasks and flag unexpected reads of planted decoys.
- Generate an evidence report with placement health, synthetic checks, and observed denials.
- Extend the [benchmark](bench/README.md) with independently contributed, reproducible cases.

The [original planning spec](https://github.com/venkyd/honeyhook/blob/9b7e263cbf5c60ef944c1d5335ab001cdedf9d87/honeyhook%20spec.md) records the initial research, design decisions, and implementation plans.
