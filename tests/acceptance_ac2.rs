//! AC2: issuer URN = urn:wintermute:signet:<blake3-fingerprint>
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod test_helpers;
use test_helpers::*;

#[test]
fn ac2_issuer_urn_matches_key_fingerprint() {
    let _dir = setup_test_key_dir();
    let sk = test_signing_key();
    let vk = sk.verifying_key();
    let key_id = test_key_id();

    let verdict_input: rosetta_credential::vc::VerdictInput = serde_json::from_value(
        simple_verdict_json("deny")
    ).unwrap();

    let vc = rosetta_credential::vc::issue_credential(&verdict_input, &sk, &key_id, None).unwrap();

    // Compute expected fingerprint
    let fp = hex::encode(blake3::hash(vk.as_bytes()).as_bytes());
    let expected_issuer = format!("urn:wintermute:signet:{}", fp);

    assert_eq!(vc.issuer, expected_issuer);
    assert_eq!(vc.issuer.len(), "urn:wintermute:signet:".len() + 64);
}
