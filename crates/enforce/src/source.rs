// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The tokens file: where it is, what form it has, and how it is read.

use std::fmt;

use honeyhook_core::ManifestError;
use honeyhook_core::Matcher;
use honeyhook_core::Registry;
use honeyhook_core::signature::PublicKey;
use sha2::Digest as _;
use sha2::Sha256;

/// A digest of a tokens file and, when the file is signed, of its signature.
/// It says whether the files have changed and nothing about what is in them:
/// a program keeps this, not a second copy of the tokens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest([u8; 32]);

impl Digest {
    /// The digest of the tokens file's contents and, if there is one, of the
    /// signature file's.
    pub fn of(tokens: &[u8], signature: Option<&[u8]>) -> Digest {
        let mut hasher = Sha256::new();
        // The length keeps the boundary between the two files in the digest.
        hasher.update((tokens.len() as u64).to_le_bytes());
        hasher.update(tokens);
        hasher.update(signature.unwrap_or_default());
        Digest(hasher.finalize().into())
    }

    /// The digest that stands for files that cannot be read. An unreadable
    /// file is a state of its own, told apart by its error.
    pub(crate) fn unreadable(error: &LoadError) -> Digest {
        Digest(Sha256::digest(format!("unreadable: {error}")).into())
    }
}

/// Shows nothing: a digest is derived from the tokens.
impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Digest(..)")
    }
}

/// Why a tokens file was not loaded. Shown, it is the reason alone, without
/// the path of the file; it never holds token text.
#[derive(Debug)]
pub enum LoadError {
    /// The tokens file could not be read.
    Tokens(std::io::Error),
    /// The signature file could not be read.
    Signature(std::io::Error),
    /// The tokens file is a token list and is not UTF-8 text.
    NotUtf8,
    /// The contents were read and refused: the signature does not fit, the
    /// manifest is malformed, a token is not allowed, or there is no token.
    Rejected(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Tokens(error) | LoadError::Signature(error) => error.fmt(f),
            LoadError::NotUtf8 => f.write_str("the tokens file is not UTF-8 text"),
            LoadError::Rejected(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for LoadError {}

/// Where the signature of the manifest at `path` is kept.
pub fn signature_path(path: &str) -> String {
    format!("{path}.sig")
}

/// A tokens file and how to read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSource {
    path: String,
    manifest: bool,
    /// The key the manifest must be signed with, if signatures are required.
    /// The signature is then read from [`signature_path`] at every load.
    key: Option<PublicKey>,
}

/// What was read from a [`TokenSource`]. Holds token text: it is not kept,
/// shown or handed out.
pub(crate) struct Contents {
    tokens: Vec<u8>,
    signature: Option<Vec<u8>>,
}

impl Contents {
    pub(crate) fn digest(&self) -> Digest {
        Digest::of(&self.tokens, self.signature.as_deref())
    }
}

impl TokenSource {
    /// The file at `path`: one token per line or, with `manifest`, a
    /// honeyhook JSON manifest.
    pub fn new(path: &str, manifest: bool) -> TokenSource {
        TokenSource {
            path: path.to_string(),
            manifest,
            key: None,
        }
    }

    /// The manifest at `path`, which must be signed with `key`. Its signature
    /// is read from [`signature_path`] of `path`.
    pub fn signed(path: &str, key: PublicKey) -> TokenSource {
        TokenSource {
            path: path.to_string(),
            manifest: true,
            key: Some(key),
        }
    }

    /// The path of the tokens file.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether the file must carry a good signature to be loaded.
    pub fn is_signed(&self) -> bool {
        self.key.is_some()
    }

    /// Reads the file, and its signature if one is required, and returns the
    /// tokens with the digest of what was read. A signature is checked before
    /// the manifest is parsed.
    pub fn load(&self) -> Result<(Registry, Digest), LoadError> {
        let contents = self.read()?;
        let digest = contents.digest();
        Ok((self.parse(&contents)?, digest))
    }

    pub(crate) fn read(&self) -> Result<Contents, LoadError> {
        let tokens = std::fs::read(&self.path).map_err(LoadError::Tokens)?;
        let signature = match &self.key {
            Some(_) => {
                Some(std::fs::read(signature_path(&self.path)).map_err(LoadError::Signature)?)
            }
            None => None,
        };
        Ok(Contents { tokens, signature })
    }

    pub(crate) fn parse(&self, contents: &Contents) -> Result<Registry, LoadError> {
        let signed = contents.signature.as_deref().zip(self.key.as_ref());
        registry(&contents.tokens, self.manifest, signed)
    }
}

/// Reads the contents of a tokens file: one token per line or, with
/// `manifest`, a JSON manifest. With `signed`, a signature file's contents
/// and a key, the manifest is loaded only if the signature fits. Errors never
/// hold token text.
pub fn registry_from(
    tokens: &[u8],
    manifest: bool,
    signed: Option<(&[u8], &PublicKey)>,
) -> Result<Registry, String> {
    registry(tokens, manifest, signed).map_err(|error| error.to_string())
}

fn registry(
    tokens: &[u8],
    manifest: bool,
    signed: Option<(&[u8], &PublicKey)>,
) -> Result<Registry, LoadError> {
    let rejected = |error: ManifestError| LoadError::Rejected(format!("manifest: {error}"));
    if let Some((signature, key)) = signed {
        return Registry::from_signed_manifest(tokens, signature, key).map_err(rejected);
    }
    if manifest {
        return Registry::from_manifest(tokens).map_err(rejected);
    }
    let lines = std::str::from_utf8(tokens).map_err(|_| LoadError::NotUtf8)?;
    Registry::from_token_list(lines).map_err(|error| {
        LoadError::Rejected(match error {
            ManifestError::Empty => "the tokens file has no tokens: put one token per line (blank lines and lines starting with # are skipped)".to_string(),
            other => format!("tokens file {other}"),
        })
    })
}

/// Compiles the search for a registry, with the exact pass and the default
/// limits. Each of the registry's warnings is handed to `warn` as a line for
/// the log; they name problems and never token text.
pub fn compile(registry: &Registry, mut warn: impl FnMut(&str)) -> Result<Matcher, String> {
    for warning in registry.warnings() {
        warn(&format!("warning: {warning}"));
    }
    Matcher::for_registry(registry).map_err(|e| e.to_string())
}
