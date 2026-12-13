use super::*;
use crate::kernel::authorities::{AuthorityProfile, KernelAuthoritiesSpec};
use chio_core_types::crypto::{Keypair, RoleSigner};
use chio_core_types::session::{RequestId, SessionAnchorReference};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn installed(receipt: u8) -> TestResult<KernelAuthoritySnapshot> {
    let signer = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt, receipt),
            dispatch: signer(AuthorityRole::Dispatch, 74),
            capability: signer(AuthorityRole::Capability, 75),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    Ok(KernelAuthoritySnapshot::new(
        Arc::new(slots),
        &Default::default(),
        &Default::default(),
    )?)
}

fn attempt(selected: &KernelAuthoritySnapshot) -> FindingLineageAttempt<'_> {
    FindingLineageAttempt {
        selected,
        endpoints: ReceiptLineageEndpoints::new(
            "delivery",
            "write",
            RequestId::new("parent-request"),
            RequestId::new("child-request"),
            SessionAnchorReference::new(
                "receipt:delivery",
                chio_core_types::sha256_hex(b"delivery"),
            ),
            SessionAnchorReference::new("receipt:write", chio_core_types::sha256_hex(b"write")),
        ),
        issued_at: 42,
    }
}

#[test]
fn lineage_uses_the_original_receipt_slot_and_checks_the_full_statement() -> TestResult {
    let selected = installed(72)?;
    let pinned = Keypair::from_seed(&[72; 32]).public_key();
    let expected = attempt(&selected).into_body(selected.authorities(), &pinned)?;
    let mut statement = selected
        .authorities()
        .sign_or_verify_finding_lineage(attempt(&selected), None)?;
    assert_eq!(statement.id, "finding-memory-lineage:write");
    assert_eq!(
        statement.relation_kind,
        ReceiptLineageRelationKind::FindingMemoryWriteToDelivery
    );
    assert_eq!(statement.body(), expected);
    assert_eq!(statement.kernel_key.as_bytes(), pinned.as_bytes());
    assert!(statement.verify_signature(&pinned)?);
    assert!(!matches!(
        statement.verify_signature(selected.dispatch_key()),
        Ok(true)
    ));
    statement.child_session_anchor.session_anchor_hash = chio_core_types::sha256_hex(b"other");
    assert!(!matches!(statement.verify_signature(&pinned), Ok(true)));
    Ok(())
}

#[test]
fn another_installation_cannot_sign_even_with_identical_keys() -> TestResult {
    let selected = installed(72)?;
    for other in [installed(72)?, installed(73)?] {
        assert!(other
            .authorities()
            .sign_or_verify_finding_lineage(attempt(&selected), None)
            .is_err());
    }
    let wrong = Keypair::from_seed(&[73; 32]).public_key();
    assert!(attempt(&selected)
        .into_body(selected.authorities(), &wrong)
        .is_err());
    assert!(attempt(&selected)
        .into_body(selected.authorities(), selected.dispatch_key())
        .is_err());
    Ok(())
}

#[test]
fn lineage_cannot_link_a_receipt_or_request_to_itself() -> TestResult {
    let selected = installed(72)?;
    let mut receipt = attempt(&selected);
    receipt
        .endpoints
        .parent_receipt_id
        .clone_from(&receipt.endpoints.child_receipt_id);
    assert!(selected
        .authorities()
        .sign_or_verify_finding_lineage(receipt, None)
        .is_err());
    let mut request = attempt(&selected);
    request
        .endpoints
        .parent_request_id
        .clone_from(&request.endpoints.child_request_id);
    assert!(selected
        .authorities()
        .sign_or_verify_finding_lineage(request, None)
        .is_err());
    Ok(())
}

#[test]
fn exact_retry_reuses_the_signed_statement_and_rejects_conflicts() -> TestResult {
    let selected = installed(72)?;
    let resolve = |retained| {
        selected
            .authorities()
            .sign_or_verify_finding_lineage(attempt(&selected), retained)
    };
    let first = resolve(None)?;
    let second = resolve(Some(first.clone()))?;
    assert_eq!(first, second);
    let mut changed = attempt(&selected);
    changed.issued_at += 1;
    let other = selected
        .authorities()
        .sign_or_verify_finding_lineage(changed, None)?;
    assert!(resolve(Some(other.clone())).is_err());
    let mut corrupted = first;
    corrupted.signature = other.signature;
    assert!(resolve(Some(corrupted)).is_err());
    Ok(())
}
