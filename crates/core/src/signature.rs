//! Signed manifests.
//!
//! A manifest decides what an enforcement point looks for. Someone who can
//! change it can remove a tripwire, or add a string that blocks legitimate
//! work. A signature lets the enforcement point refuse a manifest that did not
//! come from the holder of the signing key.
//!
//! # Scheme
//!
//! - Ed25519. The enforcement point holds only the public key, so a
//!   compromised server cannot sign a manifest that other servers accept.
//! - The signature is detached: it lives in a second file, by convention the
//!   manifest's name with `.sig` added. The manifest stays plain JSON, and no
//!   canonical form is needed, because the signature covers the manifest's
//!   exact bytes.
//! - What is signed is [`CONTEXT`] followed by the manifest bytes, so a
//!   signature made for some other purpose with the same key is not accepted.
//!
//! # File formats
//!
//! - Public key: `hhpk_` followed by the 32-byte key in base64.
//! - Secret key: `hhsk_` followed by the 32-byte seed in base64.
//! - Signature file:
//!   `{"version":1,"algorithm":"ed25519","signature":"<base64, 64 bytes>"}`
//!
//! # What a signature does not do
//!
//! It does not stop an old, validly signed manifest being put back. A
//! manifest carries no sequence number in this version.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value;

/// Prefixed to the manifest bytes before signing.
pub const CONTEXT: &[u8] = b"honeyhook manifest signature v1\n";

const PUBLIC_PREFIX: &str = "hhpk_";
const SECRET_PREFIX: &str = "hhsk_";

/// Why a key or a signature was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    /// The key is not `hhpk_` or `hhsk_` followed by 32 bytes in base64.
    BadKey,
    /// The signature file is not in the format this build reads.
    BadSignatureFile,
    /// The signature was not made over these manifest bytes with this key.
    Mismatch,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadKey => write!(
                f,
                "the key must be {PUBLIC_PREFIX} (public) or {SECRET_PREFIX} (secret) followed by 32 bytes in base64"
            ),
            Self::BadSignatureFile => write!(
                f,
                "the signature file must be {{\"version\":1,\"algorithm\":\"ed25519\",\"signature\":\"<base64>\"}}"
            ),
            Self::Mismatch => write!(
                f,
                "the manifest does not match its signature: it was changed after signing, or signed with another key"
            ),
        }
    }
}

impl std::error::Error for SignatureError {}

fn decode_key(text: &str, prefix: &str) -> Result<[u8; 32], SignatureError> {
    text.trim()
        .strip_prefix(prefix)
        .and_then(|encoded| B64.decode(encoded).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(SignatureError::BadKey)
}

fn signed_message(manifest: &[u8]) -> Vec<u8> {
    [CONTEXT, manifest].concat()
}

/// The key an enforcement point checks manifest signatures with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Reads a key as written by [`PublicKey::to_text`]. Surrounding
    /// whitespace is ignored, so the contents of a key file can be passed as
    /// they are.
    pub fn parse(text: &str) -> Result<Self, SignatureError> {
        let bytes = decode_key(text, PUBLIC_PREFIX)?;
        VerifyingKey::from_bytes(&bytes)
            .map(Self)
            .map_err(|_| SignatureError::BadKey)
    }

    /// The key as text: `hhpk_` and base64.
    pub fn to_text(&self) -> String {
        format!("{PUBLIC_PREFIX}{}", B64.encode(self.0.as_bytes()))
    }

    /// Checks that `signature_file` (the bytes of a `.sig` file) holds a
    /// signature over exactly `manifest` by this key's secret half.
    pub fn verify(&self, manifest: &[u8], signature_file: &[u8]) -> Result<(), SignatureError> {
        let bad = SignatureError::BadSignatureFile;
        let value: Value = serde_json::from_slice(signature_file).map_err(|_| bad)?;
        let object = value.as_object().ok_or(bad)?;
        let known = object
            .keys()
            .all(|key| ["version", "algorithm", "signature"].contains(&key.as_str()));
        if !known
            || object.get("version").and_then(Value::as_u64) != Some(1)
            || object.get("algorithm").and_then(Value::as_str) != Some("ed25519")
        {
            return Err(bad);
        }
        let signature = object
            .get("signature")
            .and_then(Value::as_str)
            .and_then(|text| B64.decode(text).ok())
            .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
            .map(|bytes| Signature::from_bytes(&bytes))
            .ok_or(bad)?;
        // The strict check also refuses the malleable and small-order forms
        // that plain Ed25519 verification lets through.
        self.0
            .verify_strict(&signed_message(manifest), &signature)
            .map_err(|_| SignatureError::Mismatch)
    }
}

/// The key manifests are signed with. Keep it off every enforcement point.
#[derive(Clone)]
pub struct SecretKey(SigningKey);

impl SecretKey {
    /// Makes a key from 32 bytes, which must come from a secure random source.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    /// Reads a key as written by [`SecretKey::to_text`].
    pub fn parse(text: &str) -> Result<Self, SignatureError> {
        decode_key(text, SECRET_PREFIX).map(Self::from_seed)
    }

    /// The key as text: `hhsk_` and base64. Write it only to a file readable
    /// by its owner.
    pub fn to_text(&self) -> String {
        format!("{SECRET_PREFIX}{}", B64.encode(self.0.to_bytes()))
    }

    /// The public half, to give to enforcement points.
    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// Signs a manifest and returns the contents of its `.sig` file.
    pub fn sign(&self, manifest: &[u8]) -> String {
        let signature = self.0.sign(&signed_message(manifest));
        let file = serde_json::json!({
            "version": 1,
            "algorithm": "ed25519",
            "signature": B64.encode(signature.to_bytes()),
        });
        format!("{file}\n")
    }
}

/// Never shows the key.
impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &[u8] =
        br#"{"version":1,"tokens":[{"id":"t1","token":"hh9f2c61d07ab34e5c8a1f6b3d"}]}"#;

    fn key(seed: u8) -> SecretKey {
        SecretKey::from_seed([seed; 32])
    }

    #[test]
    fn a_signed_manifest_verifies() {
        let secret = key(1);
        let signature = secret.sign(MANIFEST);
        assert_eq!(
            secret.public().verify(MANIFEST, signature.as_bytes()),
            Ok(())
        );
    }

    #[test]
    fn any_change_to_the_manifest_is_refused() {
        let secret = key(1);
        let signature = secret.sign(MANIFEST);
        let public = secret.public();
        for index in [0, MANIFEST.len() / 2, MANIFEST.len() - 1] {
            let mut changed = MANIFEST.to_vec();
            changed[index] ^= 1;
            assert_eq!(
                public.verify(&changed, signature.as_bytes()),
                Err(SignatureError::Mismatch)
            );
        }
        let mut longer = MANIFEST.to_vec();
        longer.push(b'\n');
        assert_eq!(
            public.verify(&longer, signature.as_bytes()),
            Err(SignatureError::Mismatch)
        );
        assert_eq!(
            public.verify(b"", signature.as_bytes()),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn another_key_is_refused() {
        let signature = key(1).sign(MANIFEST);
        assert_eq!(
            key(2).public().verify(MANIFEST, signature.as_bytes()),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn a_signature_over_the_bare_manifest_is_refused() {
        // Without the context prefix: what a general-purpose signing tool
        // would produce with the same key.
        let secret = key(1);
        let bare = secret.0.sign(MANIFEST);
        let file = format!(
            r#"{{"version":1,"algorithm":"ed25519","signature":"{}"}}"#,
            B64.encode(bare.to_bytes())
        );
        assert_eq!(
            secret.public().verify(MANIFEST, file.as_bytes()),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn malformed_signature_files_are_refused() {
        let public = key(1).public();
        let good = key(1).sign(MANIFEST);
        let signature: Value = serde_json::from_str(&good).unwrap();
        let signature = signature["signature"].as_str().unwrap();
        for file in [
            String::new(),
            "not json".to_string(),
            "[]".to_string(),
            format!(r#"{{"version":2,"algorithm":"ed25519","signature":"{signature}"}}"#),
            format!(r#"{{"version":1,"algorithm":"rsa","signature":"{signature}"}}"#),
            format!(r#"{{"version":1,"algorithm":"ed25519","signature":"{signature}","extra":1}}"#),
            r#"{"version":1,"algorithm":"ed25519"}"#.to_string(),
            r#"{"version":1,"algorithm":"ed25519","signature":"AAAA"}"#.to_string(),
            r#"{"version":1,"algorithm":"ed25519","signature":"not base64!"}"#.to_string(),
        ] {
            assert_eq!(
                public.verify(MANIFEST, file.as_bytes()),
                Err(SignatureError::BadSignatureFile),
                "{file}"
            );
        }
    }

    #[test]
    fn keys_round_trip_through_text() {
        let secret = key(7);
        let text = secret.to_text();
        assert!(text.starts_with("hhsk_"));
        let again = SecretKey::parse(&format!("  {text}\n")).unwrap();
        assert_eq!(again.public(), secret.public());

        let public_text = secret.public().to_text();
        assert!(public_text.starts_with("hhpk_"));
        assert_eq!(PublicKey::parse(&public_text).unwrap(), secret.public());
    }

    #[test]
    fn malformed_keys_are_refused() {
        let secret = key(7);
        for text in [
            "",
            "hhpk_",
            "hhpk_AAAA",
            "hhpk_not base64",
            // A secret key where a public key is wanted, and the reverse.
            &secret.to_text(),
        ] {
            assert_eq!(
                PublicKey::parse(text),
                Err(SignatureError::BadKey),
                "{text:?}"
            );
        }
        assert!(SecretKey::parse(&secret.public().to_text()).is_err());
        assert!(SecretKey::parse("hhsk_AAAA").is_err());
    }

    #[test]
    fn debug_output_never_shows_the_secret_key() {
        let secret = key(7);
        let shown = format!("{secret:?}");
        assert_eq!(shown, "SecretKey(..)");
        assert!(!secret.to_text().contains(&shown));
    }
}
