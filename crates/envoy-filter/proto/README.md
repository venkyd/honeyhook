# Vendored protobuf definitions

The `.proto` files here define Envoy's external-processing service and
everything it imports. They are copies of upstream files, byte for byte, kept
so that the Rust code in `../src/generated` can be regenerated without the
network. They are not read when honeyhook is built.

| Files | From | Commit | Licence |
|---|---|---|---|
| `envoy/**` | https://github.com/envoyproxy/envoy, directory `api/` | `b2d89e0ae53916f28770771fbdd49c5c99c5c5a2` (v1.40.2) | Apache-2.0, `LICENSE.envoy`, `NOTICE.envoy` |
| `xds/**`, `udpa/**` | https://github.com/cncf/xds | `ee656c7534f5d7dc23d44dd611689568f72017a6` (the commit Envoy v1.40.2 builds against) | Apache-2.0, `LICENSE.xds` |
| `validate/validate.proto` | https://github.com/bufbuild/protoc-gen-validate | `92b9a7df69ca9f71bfc492f7a90adf4d36eab569` (v1.3.3) | Apache-2.0, `LICENSE.protoc-gen-validate` |

The upstream files carry no licence header of their own; each project's
`LICENSE` file is copied here next to them, and Envoy's `NOTICE`.

`google/protobuf/*.proto` (imported by several of these) is not vendored. The
generator has its own copy, and the generated code uses the `prost-types`
crate for those messages.

## Regenerating

```
sh crates/envoy-filter/proto/fetch.sh        # only to move to other commits: edit the three at its top first
cargo run --manifest-path crates/envoy-filter/proto-gen/Cargo.toml
```

`fetch.sh` downloads `envoy/service/ext_proc/v3/external_processor.proto` and,
following `import` lines, every file it depends on. It needs `curl`.

`proto-gen` compiles the files with `protox`, a protobuf compiler written in
Rust, and writes the Rust code with `tonic-prost-build`. Neither needs
`protoc`. It is a workspace of its own with its own `Cargo.lock`, so none of
this is built or audited as part of honeyhook; keep its `tonic-prost-build`
at the version of `tonic` in `../Cargo.toml`.

What it writes to `../src/generated`:

- one file per protobuf package that holds messages the service uses:
  `envoy.service.ext_proc.v3`, `envoy.config.core.v3`,
  `envoy.extensions.filters.http.ext_proc.v3`, `envoy.type.v3`, `xds.core.v3`;
- nothing for the packages that only annotate other protos (`validate`,
  `udpa.annotations`, `xds.annotations.v3`, `envoy.annotations`).

The generated files are derived from the Apache-2.0 files above and are not
edited by hand.
