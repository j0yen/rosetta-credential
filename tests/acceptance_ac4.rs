//! AC4: tampering with credentialSubject causes verify to exit 1 with sig-mismatch diagnostic.

use std::io::Write;
use tempfile::NamedTempFile;

fn verdict_fixture() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(
        br#"{"action":"urn:wo:action:ac4-test","verdict":"deny","rulesFired":["dignity-floor"]}"#,
    )
    .expect("write fixture");
    f
}

#[test]
fn tampered_credential_fails_verify() {
    if !std::path::Path::new(&format!(
        "{}/.config/inoculate/signing.key",
        std::env::var("HOME").unwrap_or_default()
    ))
    .exists()
    {
        eprintln!("skip: inoculate signing key not present");
        return;
    }

    let f = verdict_fixture();
    let bin = env!("CARGO_BIN_EXE_rosetta-credential");

    // Issue
    let issue_out = std::process::Command::new(bin)
        .args(["issue", "--verdict", f.path().to_str().expect("utf8")])
        .output()
        .expect("issue");
    assert!(issue_out.status.success(), "issue must exit 0");

    let original = String::from_utf8(issue_out.stdout).expect("utf8");

    // Tamper: flip "deny" → "allow" in credentialSubject.
    let tampered = original.replace(r#""verdict":"deny""#, r#""verdict":"allow""#);
    assert_ne!(original, tampered, "tamper must change the JSON");

    // Write tampered VC.
    let mut vc_file = NamedTempFile::new().expect("tempfile");
    vc_file.write_all(tampered.as_bytes()).expect("write tampered vc");

    // Verify must fail.
    let verify_out = std::process::Command::new(bin)
        .args(["verify", "--credential", vc_file.path().to_str().expect("utf8")])
        .output()
        .expect("verify");

    assert!(
        !verify_out.status.success(),
        "verify must exit non-zero for tampered credential"
    );

    // Stderr must contain a mismatch diagnostic.
    let stderr = String::from_utf8(verify_out.stderr).expect("utf8");
    assert!(
        stderr.contains("mismatch") || stderr.contains("tamper") || stderr.contains("invalid") || stderr.contains("Verification failed"),
        "stderr must contain mismatch/tamper/invalid diagnostic; got: {stderr}"
    );
}
