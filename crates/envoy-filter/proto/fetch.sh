#!/bin/sh
# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
#
# Downloads the .proto files that define Envoy's external-processing service,
# and every file they import, into this directory, unmodified, at the commits
# pinned below. Run it from anywhere; it needs curl. Then regenerate the Rust
# code with:
#
#   cargo run --manifest-path crates/envoy-filter/proto-gen/Cargo.toml
#
# The google/protobuf files are not fetched: the generator has its own copies
# and the generated code uses the prost-types crate for them.
set -eu

# Envoy v1.40.2.
ENVOY=b2d89e0ae53916f28770771fbdd49c5c99c5c5a2
# The cncf/xds commit Envoy v1.40.2 builds against (api/MODULE.bazel: 0.0.0-20251210-ee656c7).
XDS=ee656c7534f5d7dc23d44dd611689568f72017a6
# protoc-gen-validate v1.3.3 (api/MODULE.bazel: 1.3.3.envoy).
PGV=92b9a7df69ca9f71bfc492f7a90adf4d36eab569

cd "$(dirname "$0")"
raw=https://raw.githubusercontent.com

url_for() {
    case "$1" in
        envoy/*) echo "$raw/envoyproxy/envoy/$ENVOY/api/$1" ;;
        xds/* | udpa/*) echo "$raw/cncf/xds/$XDS/$1" ;;
        validate/*) echo "$raw/bufbuild/protoc-gen-validate/$PGV/$1" ;;
        *) echo "do not know where $1 comes from" >&2; exit 1 ;;
    esac
}

rm -rf envoy xds udpa validate
todo=envoy/service/ext_proc/v3/external_processor.proto
while [ -n "$todo" ]; do
    next=
    for file in $todo; do
        [ -e "$file" ] && continue
        mkdir -p "$(dirname "$file")"
        curl -fsSL -o "$file" "$(url_for "$file")"
        echo "fetched $file"
        imports=$(sed -n 's/^import \(public \)\{0,1\}"\([^"]*\)";.*/\2/p' "$file" | grep -v '^google/protobuf/' || true)
        next="$next $imports"
    done
    todo=$next
done

curl -fsSL -o LICENSE.envoy "$raw/envoyproxy/envoy/$ENVOY/LICENSE"
curl -fsSL -o NOTICE.envoy "$raw/envoyproxy/envoy/$ENVOY/NOTICE"
curl -fsSL -o LICENSE.xds "$raw/cncf/xds/$XDS/LICENSE"
curl -fsSL -o LICENSE.protoc-gen-validate "$raw/bufbuild/protoc-gen-validate/$PGV/LICENSE"
# protoc-gen-validate has no NOTICE file at this commit.
