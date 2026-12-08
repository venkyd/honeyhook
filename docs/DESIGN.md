# Design

How honeyhook 0.2 is put together, as built. The plan, the reasoning behind each decision and the roadmap are in [honeyhook spec.md](../honeyhook%20spec.md); the wire formats are in the open spec, [spec/](spec/README.md), with a conformance suite any implementation can run.

## The idea

A honeytoken is a decoy secret planted outside an agent's intended scope. When that token appears in a governed request or a tool result, honeyhook can block the content at the point where it is screened. The hook may receive the result after the tool has already read the decoy.

## Parts

```mermaid
flowchart TB
    subgraph Tokens["Token management"]
        CLI["Honeyhook CLI"] --> Manifest["Plain or hashed manifest"]
        CLI --> Placement["Private placement map"]
    end

    Traffic["Governed request or tool result"] --> Adapter["Claude hook · gateway · MCP proxy · Python host"]
    Adapter --> Matcher["Shared Rust matcher"]
    Manifest -. "Token registry" .-> Matcher
    Matcher --> Decision{"Verdict"}

    Decision -->|Allow| Continue["Continue"]
    Decision -->|Deny| Block["Withhold content"]
    Decision -->|Incomplete| Policy["Apply screening policy"]

    Block -. "Finding" .-> Alert["OCSF event"]
    Policy -. "Finding" .-> Alert
    Alert --> Queues["Independent delivery queues"]
    Queues --> SOC["Collector or SIEM"]
    Queues -. "Delivery counters" .-> Metrics["Hook server logs"]

    classDef setup fill:#EDF7F1,stroke:#6B9983,color:#163E30,stroke-width:1.5px;
    classDef traffic fill:#EDF3FC,stroke:#7192BF,color:#1B3356,stroke-width:1.5px;
    classDef core fill:#234E68,stroke:#234E68,color:#FFFFFF,stroke-width:2px;
    classDef allow fill:#E3F4EA,stroke:#5A9875,color:#163E30,stroke-width:1.5px;
    classDef deny fill:#FCEBEA,stroke:#BC7271,color:#6D282C,stroke-width:1.5px;
    classDef policy fill:#FFF3D9,stroke:#BC9143,color:#61441C,stroke-width:1.5px;
    classDef evidence fill:#F1EBFA,stroke:#9B85BB,color:#463361,stroke-width:1.5px;
    class CLI,Manifest,Placement setup;
    class Traffic,Adapter traffic;
    class Matcher,Decision core;
    class Continue allow;
    class Block deny;
    class Policy policy;
    class Alert,Queues,SOC,Metrics evidence;
    style Tokens fill:#F7FBF8,stroke:#A9C2B6,color:#163E30;
```

The host applies the verdict. In dry-run mode it allows the content and records what it found. The Python package returns the verdict to the host for enforcement and alerting. The gateway can use Tower or Envoy.

| Crate | Role |
|---|---|
| `crates/core` | Everything that decides. Pure library: no network, no files except what callers pass in, no async runtime, `unsafe` forbidden. |
| `crates/alert` | Delivers OCSF events through a bounded queue and writer per target. Delivery counters record successes, drops, and failures. |
| `crates/enforce` | What the three binaries share: option parsing, loading and verifying the tokens file, reload, and the deny reply. |
| `crates/server` | The hook server, derived from `anthropics/honeytokens` and passing its tests unchanged. |
| `crates/gateway` | A Tower layer. |
| `crates/envoy-filter` | An Envoy external-processing server. |
| `crates/mcp-proxy` | A stdio proxy for MCP servers. |
| `crates/cli` | The `honeyhook` command. |
| `python/` | The core as a Python extension module. Its own Cargo workspace. |
| `bench/` | The evasion benchmark, speed sweep and equivalence check. |

Each enforcement point is thin: it gets bytes to the core, turns the verdict into its transport's answer, and raises an alert. Detection behaviour lives only in the core, which is why the benchmark can show the Python package and the Rust server answering every request alike.

## The core

**Registry.** Loads a token list (upstream's format) or a JSON manifest. Unknown fields are refused. Errors name an entry by position or id, never by token text.

**Matcher.** Compiled once from a registry, then shared read-only.

- *Exact pass*: one Aho-Corasick automaton over all tokens; a DFA up to 4 MiB of token text, a compact NFA above. Always on.
- *Decoding passes* (optional): JSON unescaping, percent-decoding, base64 and hex. Each produces decoded text that is searched again, to a bounded depth.
- *Budget*: the byte allowance and time budget can give a `BudgetExceeded` verdict, which the host handles under its configured policy. The maximum depth defines how far the decoding passes look. The hook can also pass a server-side deadline that includes request reading and signature verification.

**Stream scanner.** For bodies that arrive in pieces. It keeps a window of the previous bytes (longest token minus one for the exact pass; wider when decoding) and scans the seam plus the new piece with the same matcher. A deny latches.

**Hashed search.** With a hashed manifest the matcher has no token text. It keeps one rolling hash per token length, compares the top 20 bits against the manifest's tags, and confirms a candidate window with HMAC-SHA256. See [spec/manifest-format.md](spec/manifest-format.md) for the construction and what it gives away.

**Verdict.** `Allow`, `Deny(hit)` or `BudgetExceeded`. A hit carries the token id, tenant, pass, and offset where known.

**Alert.** Builds one OCSF Detection Finding from a verdict. It takes ids only, so it cannot leak a token.

## Enforcement points

| | Sees | On a hit | Can it prevent? |
|---|---|---|---|
| Hook server | The signed frame Anthropic sends for inspection | Answers deny for that frame | Yes, while verdict enforcement is on |
| Tower middleware | The request body, streaming | 403, inner service not called | Yes |
| Envoy filter | The request body as Envoy sends it | 403 through Envoy | Yes in buffered modes; in streamed mode earlier chunks have already gone upstream |
| MCP proxy | Everything an MCP server writes | Replaces the message with an error and quarantines the session | Yes for that message; quarantine holds only if the agent cannot reach the state directory |
| Python package | Whatever the host passes it | Returns a verdict; the host acts | Depends on the host |

The MCP proxy sees a tool result at the tool boundary. A model gateway or inference hook can see the same result in a subsequent request before it reaches the model. The hook can emit an opaque verdict reference that joins the Claude Activity Feed denial to the OCSF event. The token ID remains available in the event.

## Token lifecycle

1. `honeyhook generate` makes tokens and records them in a manifest, and where they are to be planted in a placement file.
2. A person (or their tooling) plants each token. honeyhook does not write into other systems.
3. `honeyhook verify` checks each token is still where it was planted.
4. Optionally `honeyhook hash` makes the copy that servers get, and `honeyhook sign` signs it.
5. Servers load the manifest at start, and again when it changes if reload is on. A manifest that fails to load or verify leaves the old tokens in force.

## Rules the code is held to

- **Token text goes nowhere but the deny reason**, and there only when echoing is on. Logs, alerts, errors, `Debug` output and CLI output use ids. Tests check this in every crate.
- **Not screened is never reported as clean.** A decode limit, an oversized body, or a body the host cut short all surface as their own outcome with an explicit policy.
- **Default behaviour is upstream's.** With no options the hook server answers exactly as `anthropics/honeytokens` does.
- **Misses are published.** The benchmark scoreboard is committed, and CI fails if it is not what the commit produces.

## Trust boundaries

- The plaintext manifest and the signing key belong with whoever manages tokens, not on servers. Servers can run on a hashed manifest and a public key.
- An enforcement point trusts its host for what it is shown: Envoy for the body, a front end for the tenant header, the MCP client for starting the proxy at all.
- An agent that can change the enforcement point's configuration or state can switch it off. honeyhook detects reading; it does not sandbox the agent.

## What it does not do

It does not find a token an agent has transformed in a way no pass decodes (ROT13, base32, reversal, split across requests), does not scan model responses, and does not tell you which real secret was at risk. The README lists the limits and the scoreboard measures them.
