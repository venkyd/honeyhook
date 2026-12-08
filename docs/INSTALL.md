# Install Honeyhook

Download the archive for your system and `SHA256SUMS` from [GitHub Releases](https://github.com/venkyd/honeyhook/releases).

| System | Archive suffix |
|---|---|
| Linux x64 | `x86_64-unknown-linux-gnu.tar.gz` |
| Apple Silicon macOS | `aarch64-apple-darwin.tar.gz` |

## With Cargo or pip

If you have a Rust toolchain (1.85 or later), install from crates.io:

```sh
cargo install honeyhook-cli          # the `honeyhook` command
cargo install honeyhook-server       # the hook server
cargo install honeyhook-mcp-proxy honeyhook-envoy-filter
```

The Python package is on PyPI: `pip install honeyhook`. See the [Python README](../python/README.md).

The rest of this page covers the prebuilt archives.

## Verify and unpack

Set `archive` to the filename in your download directory. Run the checksum command for your system.

```sh
archive='your-honeyhook-archive.tar.gz'
# Linux
awk -v file="$archive" '$2 == file' SHA256SUMS | sha256sum --check -
# macOS
awk -v file="$archive" '$2 == file' SHA256SUMS | shasum -a 256 --check -
```

Check that the command reports `OK` for your archive. To verify build provenance with the GitHub CLI, run `gh attestation verify "$archive" --repo venkyd/honeyhook`. See the [GitHub CLI reference](https://cli.github.com/manual/gh_attestation_verify) for setup and options.

```sh
tar -xzf "$archive"
cd "${archive%.tar.gz}"
```

## Try the CLI

Generate a synthetic decoy in the extracted directory and verify its placement.

```sh
./honeyhook generate --manifest manifest.json --placements placements.json --place demo-decoy.env
./honeyhook plant --manifest manifest.json --placements placements.json --root "$PWD"
./honeyhook verify --manifest manifest.json --placements placements.json
```

The archive also contains `honeyhook-server`, `honeyhook-envoy-filter`, and `honeyhook-mcp-proxy`. Open the repository at your release tag for the options supported by that build.

[Claude Enterprise deployment](CLAUDE.md) · [CLI guide](CLI.md) · [Docker demo](../demo/README.md)
