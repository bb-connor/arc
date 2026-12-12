//! Parent signatures require an independently enrolled Receipt key.
use super::{historical_receipt, slots, KernelAuthoritySnapshot, TestResult};
use crate::kernel::LocalReceiptArtifact;
use crate::KernelError;
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, RoleKeyResolver, RoleSigner};
use chio_core_types::receipt::lineage::{ChildRequestReceipt, ChildRequestReceiptBody};
use chio_core_types::session::{OperationKind, OperationTerminalState, RequestId, SessionId};
use chio_core_types::sha256_hex;
use std::collections::BTreeMap;
use std::sync::Arc;

fn key(seed: u8) -> Arc<Keypair> {
    Arc::new(Keypair::from_seed(&[seed; 32]))
}

fn signed_parents(signer: &Arc<Keypair>) -> chio_core_types::Result<[LocalReceiptArtifact; 2]> {
    let pin = signer.public_key();
    let tool = historical_receipt(signer)?;
    let child = ChildRequestReceipt::sign(
        ChildRequestReceiptBody {
            id: "parent-child-receipt".into(),
            timestamp: 100,
            session_id: SessionId::new("session"),
            parent_request_id: RequestId::new("parent"),
            request_id: RequestId::new("child"),
            operation_kind: OperationKind::CreateMessage,
            terminal_state: OperationTerminalState::Completed,
            outcome_hash: sha256_hex(br#"{"message":"sampled"}"#),
            policy_hash: sha256_hex(b"policy"),
            metadata: None,
            kernel_key: pin.clone(),
        },
        &RoleSigner::new(AuthorityRole::Receipt, signer.clone()),
    )?;
    // Check both signatures before presenting them to the policy under test.
    assert!(tool.verify_signature(&pin)?);
    assert!(child.verify_signature(&pin)?);
    Ok([
        LocalReceiptArtifact::Tool(Box::new(tool)),
        LocalReceiptArtifact::Child(Box::new(child)),
    ])
}

fn assert_untrusted(parent: &LocalReceiptArtifact, snapshot: &KernelAuthoritySnapshot) {
    assert!(matches!(
        parent.verify_signature(snapshot),
        Err(KernelError::GovernedTransactionDenied(reason))
            if reason == "governed call_chain parent receipt signer is not trusted"
    ));
}

#[test]
fn parent_receipt_signed_by_capability_issuer_is_refused() -> TestResult {
    let local = key(9); // Capability slot installed by slots().
    let external = key(21);
    let issuers = KeySet::from_untrusted_keys([external.public_key()])?;
    let snapshot =
        KernelAuthoritySnapshot::new(slots(&key(22), &key(23))?, &BTreeMap::new(), &issuers)?;
    for issuer in [local, external] {
        let pin = issuer.public_key();
        assert_eq!(
            snapshot.current_capability_issuer(&pin.id()).as_ref(),
            Some(&pin)
        );
        assert_eq!(snapshot.resolve(AuthorityRole::Receipt, &pin.id()), None);
        // A valid receipt produced independently under this key cannot
        // turn its Capability enrollment here into Receipt authority.
        for parent in signed_parents(&issuer)? {
            assert_untrusted(&parent, &snapshot);
        }
    }
    Ok(())
}

#[test]
fn both_parent_kinds_follow_explicit_receipt_history() -> TestResult {
    let old = key(24);
    let current = key(25);
    let dispatch = key(26);
    let empty = BTreeMap::new();
    let issuers = KeySet::default();
    let initial = KernelAuthoritySnapshot::new(slots(&old, &dispatch)?, &empty, &issuers)?;
    let parents = signed_parents(&old)?;
    let installed = slots(&current, &dispatch)?;
    let retained = initial.next(
        installed.clone(),
        &BTreeMap::from([(
            AuthorityRole::Receipt,
            KeySet::from_untrusted_keys([old.public_key()])?,
        )]),
        &issuers,
    )?;
    let removed = retained.next(installed, &empty, &issuers)?;
    for parent in &parents {
        assert!(parent.verify_signature(&initial)?);
        assert!(parent.verify_signature(&retained)?);
        assert_untrusted(parent, &removed);
    }
    for parent in signed_parents(&current)? {
        assert_untrusted(&parent, &initial);
        assert!(parent.verify_signature(&retained)?);
        assert!(parent.verify_signature(&removed)?);
    }
    Ok(())
}

#[test]
fn parent_receipt_verification_rejects_swapped_signatures_under_trusted_keys() -> TestResult {
    let current = key(27);
    let historical = key(28);
    let history = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([historical.public_key()])?,
    )]);
    let snapshot =
        KernelAuthoritySnapshot::new(slots(&current, &key(29))?, &history, &KeySet::default())?;
    let mut active = signed_parents(&current)?;
    let mut retired = signed_parents(&historical)?;
    for (left, right) in active.iter_mut().zip(retired.iter_mut()) {
        assert!(left.verify_signature(&snapshot)?);
        assert!(right.verify_signature(&snapshot)?);
        // Keep both signed bodies, derived receipt IDs and signer pins intact.
        match (&mut *left, &mut *right) {
            (LocalReceiptArtifact::Tool(a), LocalReceiptArtifact::Tool(b)) => {
                std::mem::swap(&mut a.signature, &mut b.signature);
            }
            (LocalReceiptArtifact::Child(a), LocalReceiptArtifact::Child(b)) => {
                std::mem::swap(&mut a.signature, &mut b.signature);
            }
            _ => return Err(std::io::Error::other("mismatched parent fixture kinds").into()),
        }
        assert!(!left.verify_signature(&snapshot)?);
        assert!(!right.verify_signature(&snapshot)?);
    }
    Ok(())
}
