use super::*;
use chio_core::crypto::{Ed25519Backend, Keypair};

fn body(session_id: &str, receipt_count: u64) -> SessionComplianceCertificateBody {
    SessionComplianceCertificateBody {
        session_id: session_id.to_string(),
        policy_hash: "policy-hash".to_string(),
        receipt_count,
        all_signatures_valid: true,
        issued_at: 1_792_234_800,
    }
}

#[test]
fn verification_refuses_unwrapped_and_foreign_id_signatures() {
    let key = Keypair::from_seed(&[7; 32]);
    let mut cert = issue_session_compliance_certificate(
        body("sess-wrapper-refusal", 3),
        &Ed25519Backend::new(key.clone()),
    )
    .unwrap();
    verify_session_compliance_certificate(&cert, &key.public_key()).unwrap();
    for (label, signature) in crate::wrapper_refusals::refused_signatures(&key, &cert.body) {
        cert.signature = signature;
        assert!(
            matches!(
                verify_session_compliance_certificate(&cert, &key.public_key()),
                Err(ComplianceCertificateError::SignatureVerificationFailed)
            ),
            "{label}"
        );
    }
}

#[test]
fn verification_refuses_a_certificate_from_an_unexpected_signer() {
    let key = Keypair::from_seed(&[7; 32]);
    let cert = issue_session_compliance_certificate(
        body("sess-unexpected-signer", 1),
        &Ed25519Backend::new(key),
    )
    .unwrap();
    assert!(matches!(
        verify_session_compliance_certificate(&cert, &Keypair::from_seed(&[8; 32]).public_key()),
        Err(ComplianceCertificateError::UntrustedSigner)
    ));
}

#[test]
fn certificate_body_with_an_extra_member_changes_signed_bytes_and_fails() {
    let key = Keypair::from_seed(&[7; 32]);
    let cert = issue_session_compliance_certificate(
        body("sess-extra-member", 2),
        &Ed25519Backend::new(key.clone()),
    )
    .unwrap();
    verify_session_compliance_certificate(&cert, &key.public_key()).unwrap();

    let mut extended_body = serde_json::to_value(&cert.body).unwrap();
    extended_body
        .as_object_mut()
        .unwrap()
        .insert("signing_policy".to_string(), serde_json::json!("classical"));
    assert_ne!(
        chio_core::canonical_json_bytes(&extended_body).unwrap(),
        chio_core::canonical_json_bytes(&cert.body).unwrap(),
        "an extra member must change the signed bytes"
    );
    assert!(
        verify_wrapped(
            &key.public_key(),
            SESSION_COMPLIANCE_CERTIFICATE_SCHEMA,
            &extended_body,
            &cert.signature,
        )
        .is_err(),
        "the signature must not cover a body with an extra member"
    );

    let mut extended_cert = serde_json::to_value(&cert).unwrap();
    extended_cert["body"] = extended_body;
    assert!(
        serde_json::from_value::<SessionComplianceCertificate>(extended_cert).is_err(),
        "a certificate body with an extra member must not load"
    );
}
