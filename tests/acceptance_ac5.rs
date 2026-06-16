//! AC5: signing key is the SAME key inoculate-signet uses — proven by shared
//! keyfile path and matching key id in issued credentials.

use std::io::Write;
use tempfile::NamedTempFile;

/// Read the blake3 fingerprint of the inoculate public key directly from the
/// `~/.config/inoculate/signing.pub` file (same logic as inoculate's
/// `pubkey_fingerprint()`).
fn inoculate_key_id() -> Option<String> {
    let home = std::env::var("HOME").ok()?;
    let pub_path = format!("{home}/.config/inoculate/signing.pub");
    let hex_str = std::fs::read_to_string(&pub_path).ok()?;
    let bytes = hex::decode(hex_str.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&arr).ok()?;
    let hash = blake3::hash(vk.as_bytes());
    Some(format!("urn:wintermute:signet:{}", hex::encode(hash.as_bytes())))
}

#[test]
fn shared_inoculate_keyfile_produces_matching_key_id() {
    let Some(expected_key_id) = inoculate_key_id() else {
        eprintln!("skip: inoculate signing pub key not present");
        return;
    };

    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(
        br#"{"action":"urn:wo:action:ac5-test","verdict":"allow","rulesFired":["test"]}"#,
    )
    .expect("write fixture");

    let bin = env!("CARGO_BIN_EXE_rosetta-credential");
    let issue_out = std::process::Command::new(bin)
        .args(["issue", "--verdict", f.path().to_str().expect("utf8")])
        .output()
        .expect("issue");

    assert!(issue_out.status.success(), "issue must exit 0");

    let stdout = String::from_utf8(issue_out.stdout).expect("utf8");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");

    let issuer = v.get("issuer").and_then(|i| i.as_str()).expect("must have issuer");
    assert_eq!(
        issuer, expected_key_id,
        "rosetta-credential issuer must match inoculate key id"
    );

    let proof_vm = v
        .get("proof")
        .and_then(|p| p.get("verificationMethod"))
        .and_then(|m| m.as_str())
        .expect("proof.verificationMethod");
    assert_eq!(
        proof_vm, expected_key_id,
        "proof.verificationMethod must match inoculate key id"
    );
}
