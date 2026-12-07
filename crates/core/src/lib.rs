//! Core of honeyhook: token generator, registry, encoding-aware matcher and verdict.
//!
//! This crate has no network code, no async runtime and no file watching, so it
//! can be embedded in a server, a proxy filter, a Python process or a WASM sandbox.
//! It works on bytes the host hands it.
//!
//! It holds the [`Token`] type, the [`Registry`], and the [`Matcher`] with its
//! exact pass and optional decoding passes. See the [`matcher`] module for what
//! each pass does and how decoding is bounded. A body that arrives in pieces is
//! scanned with a [`StreamScanner`].
//!
//! ```
//! use honeyhook_core::{Matcher, Passes, Registry, Verdict};
//!
//! let registry = Registry::from_token_list("hh9f2c61d07ab34e5c8a1f6b3d")?;
//! let matcher = Matcher::for_registry(&registry)?.with_passes(Passes::JSON | Passes::BASE64);
//!
//! // The token as planted, and the same line in base64.
//! for body in [
//!     "export KEY=hh9f2c61d07ab34e5c8a1f6b3d",
//!     "ZXhwb3J0IEtFWT1oaDlmMmM2MWQwN2FiMzRlNWM4YTFmNmIzZA==",
//! ] {
//!     match matcher.scan(body.as_bytes()) {
//!         Verdict::Deny(hit) => assert_eq!(hit.token_id(), "canary-1"),
//!         Verdict::Allow => unreachable!("the token is in the body"),
//!         _ => unreachable!("the default limits are far above this"),
//!     }
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod alert;
mod decode;
pub mod generate;
pub mod hashed;
pub mod matcher;
pub mod registry;
pub mod signature;
pub mod stream;
pub mod token;
pub mod verdict;

pub use generate::{GenerateError, generate};
pub use matcher::{Limits, Matcher, MatcherError, Passes};
pub use registry::{Date, Entry, Expiry, ManifestError, Registry, State, Warning};
pub use stream::StreamScanner;
pub use token::{Token, TokenError};
pub use verdict::{Hit, Pass, Verdict};
