//! AC7: proof records the v1 canonicalization method explicitly.

use std::io::Write;
use tempfile::NamedTempFile;

#[test]
fn proof_records_canonicalization_method() {
    if !std::path::Path::new(&format!(
        "{}/.config/inoculate/signing.key",
        std::env::var("HOME").unwrap_or_default()
    ))
    .exists()
    {
        eprintln!("skip: inoculate signing key not present");
        return;
    }

    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(
        br#"{"action":"urn:wo:action:ac7-test","verdict":"allow","rulesFired":["test"]}"#,
    )
    .expect("write fixture");

    let bin = env!("CARGO_BIN_EXE_rosetta-credential");
    let out = std::process::Command::new(bin)
        .args(["issue", "--verdict", f.path().to_str().expect("utf8")])
        .output()
        .expect("issue");

    assert!(out.status.success(), "issue must exit 0");

    let stdout = String::from_utf8(out.stdout).expect("utf8");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");

    let proof = v.get("proof").expect("must have proof");
    let canon = proof
        .get("canonicalizationAlgorithm")
        .and_then(|c| c.as_str())
        .expect("proof must have canonicalizationAlgorithm");

    assert_eq!(
        canon, "json-ld-sorted-keys-v1",
        "canonicalizationAlgorithm must be json-ld-sorted-keys-v1; got {canon}"
    );
}
