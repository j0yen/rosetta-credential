//! AC3: verify on a freshly issued credential exits 0 and prints the issuer key id.

use std::io::Write;
use tempfile::NamedTempFile;

fn verdict_fixture() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(
        br#"{"action":"urn:wo:action:ac3-test","verdict":"allow","rulesFired":["no-harm"]}"#,
    )
    .expect("write fixture");
    f
}

#[test]
fn verify_fresh_credential_exits_0() {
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

    // Write VC to temp file.
    let mut vc_file = NamedTempFile::new().expect("tempfile");
    vc_file.write_all(&issue_out.stdout).expect("write vc");

    // Verify
    let verify_out = std::process::Command::new(bin)
        .args(["verify", "--credential", vc_file.path().to_str().expect("utf8")])
        .output()
        .expect("verify");

    assert!(
        verify_out.status.success(),
        "verify must exit 0; stderr: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    let stdout = String::from_utf8(verify_out.stdout).expect("utf8");
    // Must print a confirmation containing "urn:wintermute:signet:".
    assert!(
        stdout.contains("urn:wintermute:signet:"),
        "verify output must contain issuer key id; got: {stdout}"
    );
}
