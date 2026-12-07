//! Core of honeyhook: token generator, registry, encoding-aware matcher and verdict.
//!
//! This crate has no network code, no async runtime and no file watching, so it
//! can be embedded in a server, a proxy filter, a Python process or a WASM sandbox.
//!
//! Nothing is implemented yet. The token type and registry arrive in milestone 2
//! and the matcher in milestones 3 and 4 of the v0.1 plan.
