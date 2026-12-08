# Contributing

Thanks for looking. honeyhook is pre-1.0 and has one maintainer, so small, focused changes are the easiest to review.

## Where to start

- **A transform real tools produce that honeyhook misses.** Add it to the benchmark corpus (`bench/corpus.py`) so the miss shows on the scoreboard. That is useful even without a fix.
- **A false positive.** A clean request that was denied, with the smallest input that shows it.
- **Anything unclear in the open spec** (`docs/spec`), especially if you tried to implement it.
- Bugs and documentation fixes.

For a larger change (a new enforcement point, a new pass, a format change), open an issue first so we can agree the shape before you write it.

**Security problems do not go in public issues.** See [SECURITY.md](SECURITY.md).

## Build and check

You need Rust 1.85 or later.

```sh
cargo fmt --all --check
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings
RUSTFLAGS="-D warnings" cargo test --workspace
python3 -m unittest discover -s bench -p 'test_*.py'
```

CI runs these, plus the minimum Rust version, `cargo deny`, `cargo audit`, the fuzz targets, the benchmark and the demos. The Python package has its own checks; see [python/README.md](python/README.md).

If your change alters what is detected, regenerate the scoreboard and commit it with the change; CI fails if the committed scoreboard is not what the commit produces:

```sh
cargo build --release -p honeyhook-server
python3 bench/run.py --bin honeyhook=target/release/honeyhook-server --bin upstream="$(bench/build_upstream.sh /tmp/upstream)"
```

## Rules the code is held to

These are checked in review, and most have tests.

- **Never print token text.** Logs, alerts, errors, `Debug` output and CLI output name a token by its id. The only place a token may appear is the deny reason, with echoing on. A new code path that handles tokens needs a test that shows this.
- **Not screened is never reported as clean.** If part of a body was not checked, that is its own outcome with an explicit policy.
- **No `unsafe`.** It is forbidden in every crate.
- **The default hook server behaves as `anthropics/honeytokens` does.** Its tests run unchanged in `crates/server/src/upstream_tests.rs`; do not edit that file.
- **Say what was not tested.** READMEs here list limits and untested cases. Keep doing that.
- Use made-up tokens in tests and examples, never a real credential.

## Dependencies

New dependencies must build on Rust 1.85 and carry a licence in `deny.toml`'s allow list (Apache-2.0, MIT, BSD-3-Clause, ISC, Unicode-3.0). Prefer none: the core has few on purpose.

## Releasing

For maintainers. A published version is permanent: it can be yanked, never replaced.

1. Set the version in `Cargo.toml` (`[workspace.package]` and the four `honeyhook-*` lines under `[workspace.dependencies]`) and in `python/Cargo.toml`, update the three lock files, and move the changelog's unreleased notes under the new version.
2. Merge to `main` with CI green.
3. Run the **Publish** workflow from `main` as a dry run (the default). It packages every crate, builds each from its package, builds the wheels and the source package, and uploads nothing.
4. Run it again with "Dry run" unticked. The `crates-io` and `pypi` environments ask for approval before anything is uploaded.
5. Push the tag `vX.Y.Z`. The **Release** workflow builds the binaries and creates the GitHub release.

## Licence of contributions

honeyhook is licensed under Apache-2.0. By submitting a contribution you agree it is licensed under the same terms (section 5 of the licence). There is no separate contributor agreement.
