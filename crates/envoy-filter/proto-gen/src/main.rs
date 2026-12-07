// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Writes `crates/envoy-filter/src/generated` from the `.proto` files in
//! `crates/envoy-filter/proto`. See `proto/README.md`.

use std::path::Path;

/// The service the filter implements. Everything else is reached from it.
const ROOT: &str = "envoy/service/ext_proc/v3/external_processor.proto";

/// Packages that only define options on other protos (validation rules,
/// versioning notes). Nothing generated from the others refers to them.
const ANNOTATIONS: [&str; 4] = [
    "envoy.annotations.rs",
    "udpa.annotations.rs",
    "validate.rs",
    "xds.annotations.v3.rs",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let protos = here.join("../proto");
    let out = here.join("../src/generated");
    let descriptors = protox::compile([ROOT], [&protos])?;
    std::fs::create_dir_all(&out)?;
    for entry in std::fs::read_dir(&out)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "rs") {
            std::fs::remove_file(path)?;
        }
    }
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .build_transport(false)
        .out_dir(&out)
        .compile_fds(descriptors)?;
    for name in ANNOTATIONS {
        // A package with nothing but options in it gets no file at all.
        match std::fs::remove_file(out.join(name)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    // `type` is a Rust keyword, so the generator names this file `envoy.r#type.v3.rs`.
    std::fs::rename(out.join("envoy.r#type.v3.rs"), out.join("envoy.type.v3.rs"))?;
    let mut names = std::fs::read_dir(&out)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    for name in names {
        println!("wrote src/generated/{name}");
    }
    Ok(())
}
