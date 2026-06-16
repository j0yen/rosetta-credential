//! AC4: verify returns false when the credentialSubject is tampered with
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod test_helpers;
use test_helpers::*;

#[test]
fn ac4_verify_returns_false_for_tampered_credential() {
    let _dir = setup_test_key_dir();
    let sk = test_signing_key();
    let key_id = test_key_id();

    let verdict_input: rosetta_credential::vc::VerdictInput = serde_json::from_value(
        simple_verdict_json("allow")
    ).unwrap();

    let mut vc = rosetta_credential::vc::issue_credential(&verdict_input, &sk, &key_id, None).unwrap();

    // Tamper: change verdict after signing
    vc.credential_subject.verdict = "deny".to_string();

    let vk = sk.verifying_key();
    let result = rosetta_credential::vc::verify_credential_with_key(&vc, &vk).unwrap();
    assert!(!result, "tampered credential should NOT verify");
}
