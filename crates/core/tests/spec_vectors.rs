// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Checks the test vectors of the draft open spec (docs/spec) against this
//! implementation, so that the documents and the code cannot drift apart.
//!
//! To write the vectors again after a deliberate format change:
//!
//!     HONEYHOOK_WRITE_VECTORS=1 cargo test -p honeyhook-core --test spec_vectors

use std::path::PathBuf;

use honeyhook_core::hashed::Salt;
use honeyhook_core::signature::{PublicKey, SecretKey};
use honeyhook_core::{Matcher, Registry};

fn vector(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/spec/vectors")
        .join(name)
}

/// The salt of the hashed vector: the bytes 0, 1, ... 31.
fn salt() -> Salt {
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = index as u8;
    }
    Salt::new(bytes)
}

/// The signing key of the vectors: the seed is 32 bytes of 0x01.
fn key() -> SecretKey {
    SecretKey::from_seed([1; 32])
}

#[test]
fn the_vectors_are_what_this_implementation_produces() {
    let manifest = std::fs::read(vector("manifest.json")).unwrap();
    let registry = Registry::from_manifest(&manifest).unwrap();
    let hashed = registry.to_hashed_manifest(&salt()).unwrap();
    let expected = [
        ("hashed-manifest.json", hashed.clone()),
        ("manifest.json.sig", key().sign(&manifest)),
        ("hashed-manifest.json.sig", key().sign(hashed.as_bytes())),
        ("public-key.txt", format!("{}\n", key().public().to_text())),
    ];
    for (name, contents) in expected {
        if std::env::var_os("HONEYHOOK_WRITE_VECTORS").is_some() {
            std::fs::write(vector(name), &contents).unwrap();
        }
        let on_disk = std::fs::read_to_string(vector(name)).unwrap();
        assert_eq!(on_disk, contents, "{name} is out of date");
    }
}

#[test]
fn the_vectors_verify_and_match() {
    let key =
        PublicKey::parse(&std::fs::read_to_string(vector("public-key.txt")).unwrap()).unwrap();
    for name in ["manifest.json", "hashed-manifest.json"] {
        let manifest = std::fs::read(vector(name)).unwrap();
        let signature = std::fs::read(vector(&format!("{name}.sig"))).unwrap();
        let registry = Registry::from_signed_manifest(&manifest, &signature, &key).unwrap();
        let matcher = Matcher::for_registry(&registry).unwrap();
        let verdict = matcher.scan(b"KEY=sk_live_spec_vector_token_0002;");
        assert_eq!(verdict.hit().unwrap().token_id(), "vector-2", "{name}");
        // One byte changed, and the signature no longer fits.
        let mut changed = manifest.clone();
        changed[0] = b' ';
        assert!(Registry::from_signed_manifest(&changed, &signature, &key).is_err());
    }
}
