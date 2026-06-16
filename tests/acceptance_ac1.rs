//! AC1: issue emits valid JSON-LD with required fields.

use std::io::Write;
use tempfile::NamedTempFile;

fn verdict_fixture() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(
        br#"{"action":"urn:wo:action:ac1-test","verdict":"allow","rulesFired":["test-rule"]}"#,
    )
    .expect("write fixture");
    f
}

#[test]
fn issue_emits_valid_jsonld() {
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
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rosetta-credential"))
        .args(["issue", "--verdict", f.path().to_str().expect("utf8 path")])
        .output()
        .expect("run rosetta-credential issue");

    assert!(
        output.status.success(),
        "issue must exit 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("output must be valid JSON");

    // Must have @context.
    let ctx = v.get("@context").expect("must have @context");
    assert!(ctx.is_array(), "@context must be array");

    // Must have type including "VerifiableCredential".
    let vc_type = v.get("type").expect("must have type");
    let types: Vec<&str> = vc_type
        .as_array()
        .expect("type is array")
        .iter()
        .filter_map(|t| t.as_str())
        .collect();
    assert!(
        types.contains(&"VerifiableCredential"),
        "type must include VerifiableCredential; got {types:?}"
    );

    // Must have issuer.
    let issuer = v.get("issuer").and_then(|i| i.as_str()).expect("must have issuer string");
    assert!(
        issuer.starts_with("urn:wintermute:signet:"),
        "issuer must be urn:wintermute:signet:<key-id>; got {issuer}"
    );

    // Must have credentialSubject.
    assert!(v.get("credentialSubject").is_some(), "must have credentialSubject");

    // Must have proof.
    assert!(v.get("proof").is_some(), "must have proof");
}
