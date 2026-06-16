//! Shared test helpers for rosetta-credential acceptance tests.

#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use ed25519_dalek::SigningKey;
use tempfile::TempDir;

/// Deterministic test signing key (seed = [42u8; 32])
pub fn test_signing_key() -> SigningKey {
    let seed = [42u8; 32];
    SigningKey::from_bytes(&seed)
}

/// Set up a temp dir with signing.key and signing.pub, set ROSETTA_KEY_PATH
pub fn setup_test_key_dir() -> TempDir {
    let dir = TempDir::new().expect("create tempdir");
    let sk = test_signing_key();
    let vk = sk.verifying_key();

    let key_hex = hex::encode(sk.to_bytes());
    let pub_hex = hex::encode(vk.to_bytes());

    std::fs::write(dir.path().join("signing.key"), &key_hex).expect("write signing.key");
    std::fs::write(dir.path().join("signing.pub"), &pub_hex).expect("write signing.pub");

    unsafe { std::env::set_var("ROSETTA_KEY_PATH", dir.path()) };
    dir
}

/// Create a simple verdict JSON fixture
pub fn simple_verdict_json(verdict: &str) -> serde_json::Value {
    serde_json::json!({
        "verdict": verdict,
        "action": "urn:test:action:foo",
        "rulesFired": ["rule-a", "rule-b"]
    })
}

/// Get key_id for the test signing key
pub fn test_key_id() -> String {
    let sk = test_signing_key();
    let vk = sk.verifying_key();
    rosetta_credential::key::key_id_from_vk(&vk)
}
