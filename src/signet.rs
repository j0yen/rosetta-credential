//! Signing and verification using inoculate-signet's shared keyfile.
//!
//! Key storage: `~/.config/inoculate/signing.key` (64 hex chars = 32-byte seed)
//! and `~/.config/inoculate/signing.pub` (64 hex chars = 32-byte compressed point).
//!
//! This module intentionally replicates inoculate's load path so that the same
//! physical keypair is used, satisfying AC5.

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use blake3;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::path::PathBuf;

/// Path to the shared inoculate signing key (secret, 0600).
pub fn signing_key_path() -> PathBuf {
    let mut p = dirs_next().unwrap_or_else(|| PathBuf::from("/tmp"));
    p.push(".config/inoculate/signing.key");
    p
}

/// Path to the shared inoculate verifying (public) key.
pub fn signing_pub_path() -> PathBuf {
    let mut p = dirs_next().unwrap_or_else(|| PathBuf::from("/tmp"));
    p.push(".config/inoculate/signing.pub");
    p
}

fn dirs_next() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Load the signing key from `~/.config/inoculate/signing.key`.
///
/// # Errors
///
/// Returns an error if the file cannot be read or the hex is malformed.
pub fn load_signing_key() -> Result<SigningKey> {
    let path = signing_key_path();
    let hex_str = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read signing key from {}", path.display()))?;
    let bytes = hex::decode(hex_str.trim()).context("invalid hex in signing.key")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing.key must be exactly 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Load the verifying key from `~/.config/inoculate/signing.pub`.
///
/// # Errors
///
/// Returns an error if the file cannot be read or the hex is malformed.
pub fn load_verifying_key() -> Result<VerifyingKey> {
    let path = signing_pub_path();
    let hex_str = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read public key from {}", path.display()))?;
    let bytes = hex::decode(hex_str.trim()).context("invalid hex in signing.pub")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be exactly 32 bytes (64 hex chars)"))?;
    VerifyingKey::from_bytes(&arr).context("invalid ed25519 public key bytes")
}

/// Compute the blake3 fingerprint of the verifying key (hex-encoded, 64 chars).
///
/// This produces the same fingerprint as inoculate's `pubkey_fingerprint()`.
#[must_use]
pub fn pubkey_fingerprint(vk: &VerifyingKey) -> String {
    let hash = blake3::hash(vk.as_bytes());
    hex::encode(hash.as_bytes())
}

/// Derive the `urn:wintermute:signet:<key-id>` issuer URI from the public key.
#[must_use]
pub fn key_id_uri(vk: &VerifyingKey) -> String {
    format!("urn:wintermute:signet:{}", pubkey_fingerprint(vk))
}

/// Sign `payload` bytes with the signing key; return base64-encoded signature.
///
/// # Errors
///
/// Propagates key-loading errors.
pub fn sign(payload: &[u8]) -> Result<(String, String)> {
    let sk = load_signing_key()?;
    let vk = sk.verifying_key();
    let sig: Signature = sk.sign(payload);
    let sig_b64 = B64.encode(sig.to_bytes());
    let key_id = key_id_uri(&vk);
    Ok((sig_b64, key_id))
}

/// Verify a base64-encoded Ed25519 signature over `payload`.
///
/// The verifying key is loaded from the shared inoculate pub key file.
///
/// # Errors
///
/// Returns an error if the key file is unreadable, the base64 is malformed,
/// or the signature is invalid.
pub fn verify(key_id: &str, sig_b64: &str, payload: &[u8]) -> Result<()> {
    let vk = load_verifying_key()?;

    // Confirm key_id matches what we loaded.
    let expected_key_id = key_id_uri(&vk);
    if key_id != expected_key_id {
        anyhow::bail!(
            "key id mismatch: credential issuer is {key_id}, local key is {expected_key_id}"
        );
    }

    let sig_bytes = B64.decode(sig_b64).context("invalid base64 in proofValue")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);

    vk.verify(payload, &sig)
        .map_err(|_| anyhow::anyhow!("signature mismatch: credential has been tampered with"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey as DalikSigningKey;

    fn ephemeral_key() -> DalikSigningKey {
        use rand::rngs::OsRng;
        DalikSigningKey::generate(&mut OsRng)
    }

    #[test]
    fn fingerprint_is_64_hex() {
        let sk = ephemeral_key();
        let vk = sk.verifying_key();
        let fp = pubkey_fingerprint(&vk);
        assert_eq!(fp.len(), 64);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn key_id_uri_format() {
        let sk = ephemeral_key();
        let vk = sk.verifying_key();
        let uri = key_id_uri(&vk);
        assert!(uri.starts_with("urn:wintermute:signet:"));
        assert_eq!(uri.len(), "urn:wintermute:signet:".len() + 64);
    }
}
