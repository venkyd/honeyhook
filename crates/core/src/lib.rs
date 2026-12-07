//! Core of honeyhook: token generator, registry, encoding-aware matcher and verdict.
//!
//! This crate has no network code, no async runtime and no file watching, so it
//! can be embedded in a server, a proxy filter, a Python process or a WASM sandbox.
//! It works on bytes the host hands it.
//!
//! So far it holds the [`Token`] type, the [`Registry`], and a [`Matcher`] with
//! the exact pass. The decoding passes arrive in milestone 4 of the v0.1 plan.
//!
//! ```
//! use honeyhook_core::{Matcher, Registry, Verdict};
//!
//! let registry = Registry::from_token_list("hh9f2c61d07ab34e5c8a1f6b3d")?;
//! let matcher = Matcher::for_registry(&registry)?;
//!
//! match matcher.scan(b"export KEY=hh9f2c61d07ab34e5c8a1f6b3d") {
//!     Verdict::Deny(hit) => assert_eq!(hit.token_id(), "canary-1"),
//!     _ => unreachable!("the token is in the body"),
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod matcher;
pub mod registry;
pub mod token;
pub mod verdict;

pub use matcher::{Matcher, MatcherError};
pub use registry::{Date, Entry, ManifestError, Registry, State, Warning};
pub use token::{Token, TokenError};
pub use verdict::{Hit, Pass, Verdict};
