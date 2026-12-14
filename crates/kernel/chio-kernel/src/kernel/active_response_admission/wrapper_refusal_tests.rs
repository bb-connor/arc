use super::*;
use chio_core::crypto::Keypair;
use chio_security_types::ports::{ActionId, TenantId};

#[test]
fn submission_proof_refuses_unwrapped_and_foreign_id_signatures() {
    let submitter = Keypair::from_seed(&[51; 32]);
    let body = ActiveResponseSubmissionProofBody::new(
        ActionId::new("action-wrapper-refusal").unwrap(),
        TenantId::new("tenant-wrapper-refusal").unwrap(),
        "a".repeat(64),
        "b".repeat(64),
        submitter.public_key(),
        1_792_234_800_000,
        1_792_234_845_000,
    )
    .unwrap();
    let proof = ActiveResponseSubmissionProof::sign(body, &submitter).unwrap();
    assert!(proof.verify_integrity_embedded_key().unwrap());
    for (label, signature) in crate::wrapper_refusals::refused_signatures(&submitter, &proof.body) {
        let refused = ActiveResponseSubmissionProof {
            signature,
            ..proof.clone()
        };
        assert_eq!(
            refused.verify_integrity_embedded_key(),
            Ok(false),
            "{label}"
        );
    }
}

#[test]
fn executor_subject_of_another_key_is_refused() -> Result<(), KernelError> {
    let executor = Keypair::from_seed(&[52; 32]).public_key();
    let other = Keypair::from_seed(&[53; 32]).public_key();
    let encoded = executor.id().to_hex();
    validate_executor_subject(&encoded, &executor, executor.id())?;
    for (subject, governed) in [
        (other.id().to_hex(), &executor),
        (encoded.clone(), &other),
        (encoded.to_ascii_uppercase(), &executor),
        (executor.to_text(), &executor),
    ] {
        assert!(matches!(
            validate_executor_subject(&subject, governed, executor.id()),
            Err(KernelError::GovernedTransactionDenied(_))
        ));
    }
    Ok(())
}
