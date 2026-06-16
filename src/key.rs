//! Key loading for rosetta-credential.

use anyhow::{Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::path::{Path, PathBuf};

/// Returns the key directory: $ROSETTA_KEY_PATH or ~/.config/inoculate/
pub fn key_dir() -> PathBuf {
    if let Ok(p) = std::env::var("ROSETTA_KEY_PATH") {
        return PathBuf::from(p);
    }
    let mut p = dirs_next::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
    p.push(".config/inoculate");
    p
}

/// Load signing key from key_dir()/signing.key
pub fn load_signing_key() -> Result<SigningKey> {
    let path = key_dir().join("signing.key");
    load_signing_key_from(&path)
}

/// Load signing key from a specific path
pub fn load_signing_key_from(path: &Path) -> Result<SigningKey> {
    if !path.exists() {
        let display = path.display();
        anyhow::bail!(
            "no signing key found at {}; run `inoculate keygen` to create one",
            display
        );
    }
    let hex_str = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read signing key from {}", path.display()))?;
    let bytes = hex::decode(hex_str.trim())
        .with_context(|| "invalid hex in signing.key")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing.key must be exactly 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Load verifying key from key_dir()/signing.pub
pub fn load_verifying_key() -> Result<VerifyingKey> {
    let path = key_dir().join("signing.pub");
    load_verifying_key_from(&path)
}

/// Load verifying key from a specific path
pub fn load_verifying_key_from(path: &Path) -> Result<VerifyingKey> {
    let hex_str = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read public key from {}", path.display()))?;
    let bytes = hex::decode(hex_str.trim())
        .with_context(|| "invalid hex in signing.pub")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing.pub must be exactly 32 bytes (64 hex chars)"))?;
    VerifyingKey::from_bytes(&arr).with_context(|| "invalid ed25519 public key bytes")
}

/// Compute blake3 fingerprint of verifying key bytes → hex string (64 chars)
pub fn pubkey_fingerprint(vk: &VerifyingKey) -> String {
    let hash = blake3::hash(vk.as_bytes());
    hex::encode(hash.as_bytes())
}

/// Derive key_id URN from verifying key
pub fn key_id_from_vk(vk: &VerifyingKey) -> String {
    format!("urn:wintermute:signet:{}", pubkey_fingerprint(vk))
}

/// Load signing key and derive key_id
pub fn load_key_and_id() -> Result<(SigningKey, String)> {
    let sk = load_signing_key()?;
    let vk = sk.verifying_key();
    let kid = key_id_from_vk(&vk);
    Ok((sk, kid))
}
