//! AC8: credential missing a proof fails verify with exit 1 and "unsigned credential" message.

use std::io::Write;
use tempfile::NamedTempFile;

#[test]
fn missing_proof_fails_verify_cleanly() {
    let no_proof_vc = serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "urn:wintermute:rosetta:v1"],
        "type": ["VerifiableCredential", "EthicalClearanceCredential"],
        "issuer": "urn:wintermute:signet:abc123",
        "validFrom": "2026-06-15T00:00:00Z",
        "credentialSubject": {
            "action": "urn:wo:action:ac8-test",
            "verdict": "allow",
            "rulesFired": [],
            "provenance": { "@type": "prov:Activity" }
        }
    }).to_string();

    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(no_proof_vc.as_bytes()).expect("write");

    let bin = env!("CARGO_BIN_EXE_rosetta-credential");
    let out = std::process::Command::new(bin)
        .args(["verify", "--credential", f.path().to_str().expect("utf8")])
        .output()
        .expect("verify");

    // Must exit non-zero.
    assert!(
        !out.status.success(),
        "verify must exit 1 for unsigned credential"
    );

    // Stderr must say "unsigned credential" (not panic).
    let stderr = String::from_utf8(out.stderr).expect("utf8");
    assert!(
        stderr.contains("unsigned credential") || stderr.contains("no proof"),
        "stderr must say 'unsigned credential'; got: {stderr}"
    );

    // Must not have panicked.
    assert!(
        !stderr.contains("thread 'main' panicked") && !stderr.contains("SIGSEGV"),
        "must not panic; got: {stderr}"
    );
}
