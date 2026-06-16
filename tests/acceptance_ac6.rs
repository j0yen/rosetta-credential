//! AC6: inspect prints subject and proof metadata without verifying; exits 0 even for invalid sig.

use std::io::Write;
use tempfile::NamedTempFile;

/// A credential with a bogus (invalid) signature.
fn invalid_sig_credential() -> String {
    serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "urn:wintermute:rosetta:v1"],
        "type": ["VerifiableCredential", "EthicalClearanceCredential"],
        "issuer": "urn:wintermute:signet:deadbeef",
        "validFrom": "2026-06-15T00:00:00Z",
        "credentialSubject": {
            "action": "urn:wo:action:ac6-test",
            "verdict": "deny",
            "rulesFired": ["dignity-floor"],
            "provenance": { "@type": "prov:Activity" }
        },
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-rdna-2022",
            "canonicalizationAlgorithm": "json-ld-sorted-keys-v1",
            "verificationMethod": "urn:wintermute:signet:deadbeef",
            "proofValue": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        }
    }).to_string()
}

#[test]
fn inspect_exits_0_even_for_invalid_sig() {
    let bad_vc = invalid_sig_credential();
    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(bad_vc.as_bytes()).expect("write");

    let bin = env!("CARGO_BIN_EXE_rosetta-credential");
    let out = std::process::Command::new(bin)
        .args(["inspect", "--credential", f.path().to_str().expect("utf8")])
        .output()
        .expect("inspect");

    assert!(
        out.status.success(),
        "inspect must exit 0 for invalid-sig credential; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).expect("utf8");
    // Must print subject info.
    assert!(stdout.contains("credentialSubject"), "must print credentialSubject header");
    assert!(stdout.contains("deny") || stdout.contains("verdict"), "must show verdict");
}

#[test]
fn inspect_exits_0_without_proof() {
    let no_proof = serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "urn:wintermute:signet:abc",
        "validFrom": "2026-06-15T00:00:00Z",
        "credentialSubject": {
            "action": "urn:wo:action:noproof",
            "verdict": "allow",
            "rulesFired": [],
            "provenance": {}
        }
    }).to_string();

    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(no_proof.as_bytes()).expect("write");

    let bin = env!("CARGO_BIN_EXE_rosetta-credential");
    let out = std::process::Command::new(bin)
        .args(["inspect", "--credential", f.path().to_str().expect("utf8")])
        .output()
        .expect("inspect");

    assert!(
        out.status.success(),
        "inspect must exit 0 for credential with no proof"
    );
}
