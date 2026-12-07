# Security policy

honeyhook is a security control, so a flaw in it can let an agent read what it should not. Reports are welcome.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: on the repository page, open **Security**, then **Report a vulnerability**. Do not open a public issue for something you believe is exploitable.

Please include:

- The version or commit, and how the server or library was configured (passes, limits, flags).
- The smallest input that shows the problem. If it involves a token, use a made-up one.
- What you expected and what happened.

You should get an acknowledgement within 5 working days. If the report is accepted, we will agree a disclosure date with you, fix it, and credit you in the release notes unless you would rather not be named.

## What counts

- A token present byte for byte in a request that is not denied.
- A token under an encoding that an enabled pass is documented to decode, in a request that is not denied, where the decode budget was not exceeded.
- A request that gets a verdict without a valid signature.
- Token text appearing in a log line, an error message, debug output or CLI output. The only place a token may appear is the deny reason, and only when echoing is on.
- A request that makes the server use far more time or memory than the configured limits allow, or that crashes it.
- A manifest or placement file that is accepted when it should be refused, in a way that drops or changes tokens silently.

## What does not

These are documented limits, not vulnerabilities. The README and the benchmark scoreboard list them.

- A token under a transform no pass decodes: ROT13, base32, reversal, hex dump layouts with offset and ASCII columns, inserted separators, changed case, paraphrase.
- A token split across separate requests, or cut short.
- An agent that never reads a planted token at all.
- An exceeded decode budget being answered the way `--on-budget-exceeded` says.

If you have found a transform that real tools produce and honeyhook misses, that is valuable: please open an ordinary issue, or a pull request adding it to the benchmark corpus.

## Supported versions

Only the latest release gets fixes. The project is pre-1.0 and has one maintainer.
