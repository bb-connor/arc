use super::*;
use chio_core::crypto::Keypair;
use chio_security_types::ports::{ActionId, TenantId};

fn submission_body(submitter: &Keypair) -> ActiveResponseSubmissionProofBody {
    ActiveResponseSubmissionProofBody::new(
        ActionId::new("action-wrapper-refusal").unwrap(),
        TenantId::new("tenant-wrapper-refusal").unwrap(),
        "a".repeat(64),
        "b".repeat(64),
        submitter.public_key(),
        1_792_234_800_000,
        1_792_234_845_000,
    )
    .unwrap()
}

#[test]
fn submission_proof_refuses_unwrapped_and_foreign_id_signatures() {
    let submitter = Keypair::from_seed(&[51; 32]);
    let plan_submitter = submitter.public_key().id();
    let proof =
        ActiveResponseSubmissionProof::sign(submission_body(&submitter), &submitter).unwrap();
    assert_eq!(proof.verify_for_plan_submitter(&plan_submitter), Ok(()));
    for (label, signature) in crate::wrapper_refusals::refused_signatures(&submitter, &proof.body) {
        let refused = ActiveResponseSubmissionProof {
            signature,
            ..proof.clone()
        };
        assert_eq!(
            refused.verify_for_plan_submitter(&plan_submitter),
            Err(ActiveResponseSubmissionProofError::SignatureRejected),
            "{label}"
        );
    }
}

#[test]
fn a_self_signed_proof_from_a_key_the_plan_does_not_name_is_unresolved() {
    let plan_key = Keypair::from_seed(&[51; 32]);
    let other = Keypair::from_seed(&[54; 32]);
    // Internally consistent: the body names `other` and `other` signs it.
    let proof = ActiveResponseSubmissionProof::sign(submission_body(&other), &other).unwrap();
    assert_eq!(
        proof.verify_for_plan_submitter(&plan_key.public_key().id()),
        Err(ActiveResponseSubmissionProofError::UnresolvedSigner {
            role: chio_core::crypto::AuthorityRole::ActiveResponse,
        })
    );
}

#[test]
fn the_submitter_key_pinned_under_another_role_is_unresolved() {
    use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
    let submitter = Keypair::from_seed(&[51; 32]);
    let proof =
        ActiveResponseSubmissionProof::sign(submission_body(&submitter), &submitter).unwrap();
    let pinned =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, submitter.public_key())]).unwrap();
    assert_eq!(
        proof.verify(&pinned),
        Err(ActiveResponseSubmissionProofError::UnresolvedSigner {
            role: AuthorityRole::ActiveResponse,
        })
    );
    let pinned =
        DisjointRoleKeys::from_pins([(AuthorityRole::ActiveResponse, submitter.public_key())])
            .unwrap();
    assert_eq!(proof.verify(&pinned), Ok(()));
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
