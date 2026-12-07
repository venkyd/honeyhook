//! Core of honeyhook: token generator, registry, encoding-aware matcher and verdict.
//!
//! This crate has no network code, no async runtime and no file watching, so it
//! can be embedded in a server, a proxy filter, a Python process or a WASM sandbox.
//! It works on bytes the host hands it.
//!
//! So far it holds the [`Token`] type and the [`Registry`]. The matcher arrives in
//! milestones 3 and 4 of the v0.1 plan.

pub mod registry;
pub mod token;

pub use registry::{Date, Entry, ManifestError, Registry, State, Warning};
pub use token::{Token, TokenError};
