//! AC2: credentialSubject carries verdict, rulesFired, and non-empty provenance.

use std::io::Write;
use tempfile::NamedTempFile;

fn verdict_fixture() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(
        br#"{"action":"urn:wo:action:ac2-test","verdict":"deny","rulesFired":["dignity-floor","autonomy-check"]}"#,
    )
    .expect("write fixture");
    f
}

#[test]
fn credential_subject_has_required_fields() {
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

    assert!(output.status.success(), "issue must exit 0");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");

    let subject = v.get("credentialSubject").expect("must have credentialSubject");

    // Must have verdict.
    let verdict = subject.get("verdict").and_then(|x| x.as_str()).expect("must have verdict");
    assert_eq!(verdict, "deny");

    // Must have rulesFired (non-empty array).
    let rules = subject.get("rulesFired").and_then(|x| x.as_array()).expect("must have rulesFired array");
    assert!(!rules.is_empty(), "rulesFired must be non-empty");
    assert!(rules.iter().any(|r| r.as_str() == Some("dignity-floor")));

    // Must have provenance (non-empty object).
    let prov = subject.get("provenance").expect("must have provenance");
    assert!(
        prov.as_object().map(|o| !o.is_empty()).unwrap_or(false),
        "provenance must be a non-empty object"
    );
}
