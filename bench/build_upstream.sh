#!/bin/sh
# Builds anthropics/honeytokens at the commit the scoreboard is pinned to and
# prints the path of the binary.
#
#     bench/build_upstream.sh <directory to clone into>
set -eu
COMMIT=0d5f487b015e1bda2c2cf1b226384908334f43a0
DIR=${1:?usage: build_upstream.sh <directory to clone into>}
if [ ! -d "$DIR/.git" ]; then
    git init -q "$DIR"
    git -C "$DIR" remote add origin https://github.com/anthropics/honeytokens.git
fi
git -C "$DIR" fetch -q --depth 1 origin "$COMMIT"
git -C "$DIR" checkout -q --detach FETCH_HEAD
cargo build --quiet --release --locked --manifest-path "$DIR/Cargo.toml"
echo "$DIR/target/release/honeytokens"
