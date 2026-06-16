//! AC1: issue emits JSON-LD with @context, type, issuer, credentialSubject, proof
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod test_helpers;
use test_helpers::*;

#[test]
fn ac1_issue_emits_valid_jsonld() {
    let _dir = setup_test_key_dir();
    let sk = test_signing_key();
    let key_id = test_key_id();

    let verdict_input: rosetta_credential::vc::VerdictInput = serde_json::from_value(
        simple_verdict_json("allow")
    ).unwrap();

    let vc = rosetta_credential::vc::issue_credential(&verdict_input, &sk, &key_id, None).unwrap();

    // @context
    assert!(vc.context.contains(&"https://www.w3.org/ns/credentials/v2".to_string()));
    // type includes VerifiableCredential
    assert!(vc.types.contains(&"VerifiableCredential".to_string()));
    // issuer
    assert!(vc.issuer.starts_with("urn:wintermute:signet:"));
    // credentialSubject exists
    assert_eq!(vc.credential_subject.verdict, "allow");
    // proof exists
    assert!(vc.proof.is_some());
}
