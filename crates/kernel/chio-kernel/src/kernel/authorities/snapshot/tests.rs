//! Immutable snapshot transitions only. Live publication and retained work
//! require separate kernel integration tests.
mod issuers;
mod parents;
mod publication;

use super::KernelAuthoritySnapshot;
use crate::execution_nonce::{
    mint_execution_nonce, validate_execution_nonce, ExecutionNonceConfig, ExecutionNonceError,
    NonceBinding,
};
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
};
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, RoleKeyResolver, RoleSigner};
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::decision::{Decision, ToolCallAction};
use chio_core_types::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::sha256_hex;
use std::collections::BTreeMap;
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn slots(
    receipt: &Arc<Keypair>,
    dispatch: &Arc<Keypair>,
) -> Result<Arc<KernelAuthorities>, KernelAuthoritiesError> {
    let spec = KernelAuthoritiesSpec {
        receipt: RoleSigner::new(AuthorityRole::Receipt, receipt.clone()),
        dispatch: RoleSigner::new(AuthorityRole::Dispatch, dispatch.clone()),
        capability: RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(Keypair::from_seed(&[9; 32])),
        ),
        checkpoint: None,
        finding_pool: None,
        exempt_dsse: None,
    };
    KernelAuthorities::new(spec, AuthorityProfile::Local).map(Arc::new)
}

// Provision historical evidence with the same configured Receipt authority
// before rotation. The receipt itself contributes no trust material.
fn historical_receipt(key: &Arc<Keypair>) -> chio_core_types::Result<ChioReceipt> {
    let body = ChioReceiptBody {
        id: "snapshot-receipt".into(),
        timestamp: 100,
        capability_id: "cap-1".into(),
        tool_server: "docs".into(),
        tool_name: "read".into(),
        action: ToolCallAction::from_parameters(serde_json::json!({}))?,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: sha256_hex(b"content"),
        policy_hash: sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: key.public_key().id(),
        subject: None,
    };
    ChioReceipt::sign(body, &RoleSigner::new(AuthorityRole::Receipt, key.clone()))
}

fn verify_receipt(
    snapshot: &KernelAuthoritySnapshot,
    receipt: &ChioReceipt,
) -> chio_core_types::Result<bool> {
    let Some(pin) = snapshot
        .resolver()
        .resolve(AuthorityRole::Receipt, &receipt.signer)
    else {
        return Ok(false);
    };
    receipt.verify_signature(&pin)
}

#[test]
fn snapshot_verifies_old_receipt_only_while_explicitly_retained() -> TestResult {
    let original = Arc::new(Keypair::from_seed(&[1; 32]));
    let replacement = Arc::new(Keypair::from_seed(&[2; 32]));
    let dispatch = Arc::new(Keypair::from_seed(&[3; 32]));
    let empty = BTreeMap::new();
    let issuers = KeySet::default();
    let first = KernelAuthoritySnapshot::new(slots(&original, &dispatch)?, &empty, &issuers)?;
    assert!(first
        .authorities()
        .receipt()?
        .public_key()
        .is_ok_and(|key| key == original.public_key()));
    let old = historical_receipt(&original)?;
    assert!(verify_receipt(&first, &old)?);
    let next = slots(&replacement, &dispatch)?;
    let history = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([original.public_key()])?,
    )]);
    let retained = first.next(next.clone(), &history, &issuers)?;
    assert!(retained
        .authorities()
        .receipt()?
        .public_key()
        .is_ok_and(|key| key == replacement.public_key()));
    let current = historical_receipt(&replacement)?;
    assert_eq!(retained.generation(), 1);
    assert_eq!(
        retained.authorities().key_id(AuthorityRole::Receipt),
        Some(replacement.public_key().id())
    );
    assert_eq!(retained.dispatch_key(), &dispatch.public_key());
    assert!(verify_receipt(&retained, &old)?);
    assert!(verify_receipt(&retained, &current)?);
    assert!(!verify_receipt(&first, &current)?);
    let mut altered = old.clone();
    altered.timestamp += 1;
    assert!(!verify_receipt(&retained, &altered)?);

    let removed = retained.next(next, &empty, &issuers)?;
    assert_eq!(removed.generation(), 2);
    assert_eq!(
        removed
            .resolver()
            .resolve(AuthorityRole::Receipt, &old.signer),
        None
    );
    assert!(!verify_receipt(&removed, &old)?);
    assert!(verify_receipt(&removed, &current)?);
    assert!(verify_receipt(&retained, &old)?);
    assert!(verify_receipt(&first, &old)?);
    Ok(())
}

#[test]
fn failed_snapshot_candidate_preserves_generation_and_both_original_authorities() -> TestResult {
    let receipt = Arc::new(Keypair::from_seed(&[1; 32]));
    let dispatch = Arc::new(Keypair::from_seed(&[2; 32]));
    let fresh_receipt = Arc::new(Keypair::from_seed(&[3; 32]));
    let fresh_dispatch = Arc::new(Keypair::from_seed(&[4; 32]));
    let empty = BTreeMap::new();
    let issuers = KeySet::default();
    let first = KernelAuthoritySnapshot::new(slots(&receipt, &dispatch)?, &empty, &issuers)?;
    let old = historical_receipt(&receipt)?;
    let binding = NonceBinding {
        subject_id: "subject".into(),
        request_id: "request".into(),
        capability_id: "cap-1".into(),
        tool_server: "docs".into(),
        tool_name: "read".into(),
        parameter_hash: sha256_hex(b"{}"),
    };
    let config = ExecutionNonceConfig::default();
    let issued = mint_execution_nonce(&first, binding.clone(), &config, 100)?;
    let candidate = slots(&fresh_receipt, &fresh_dispatch)?;
    // Both new slots are individually valid. Only resolver construction sees
    // that a verification-only Receipt pin aliases the new Dispatch key.
    let conflicting = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([fresh_dispatch.public_key()])?,
    )]);
    assert!(matches!(
        first.next(candidate.clone(), &conflicting, &issuers),
        Err(KernelAuthoritiesError::KeyInTwoRoles {
            first: AuthorityRole::Dispatch,
            second: AuthorityRole::Receipt
        })
    ));
    assert_eq!(first.generation(), 0);
    assert_eq!(first.dispatch_id(), dispatch.public_key().id());
    assert_eq!(first.dispatch_key(), &dispatch.public_key());
    assert_eq!(
        first.authorities().key_id(AuthorityRole::Receipt),
        Some(receipt.public_key().id())
    );
    assert_eq!(
        first
            .resolver()
            .resolve(AuthorityRole::Receipt, &fresh_dispatch.public_key().id()),
        None
    );
    assert!(verify_receipt(&first, &old)?);
    validate_execution_nonce(&issued, &first, &binding, 101)?;

    let second = first.next(candidate, &empty, &issuers)?;
    assert_eq!(second.generation(), 1);
    assert_eq!(second.dispatch_key(), &fresh_dispatch.public_key());
    assert_eq!(
        second.authorities().key_id(AuthorityRole::Receipt),
        Some(fresh_receipt.public_key().id())
    );
    assert!(!verify_receipt(&second, &old)?);
    // Holding the prior snapshot still gives its original Dispatch signer.
    let prior = mint_execution_nonce(&first, binding.clone(), &config, 101)?;
    validate_execution_nonce(&prior, &first, &binding, 102)?;
    assert!(matches!(
        validate_execution_nonce(&prior, &second, &binding, 102),
        Err(ExecutionNonceError::InvalidSignature)
    ));
    let fresh = mint_execution_nonce(&second, binding.clone(), &config, 101)?;
    validate_execution_nonce(&fresh, &second, &binding, 102)?;
    assert!(matches!(
        validate_execution_nonce(&fresh, &first, &binding, 102),
        Err(ExecutionNonceError::InvalidSignature)
    ));
    Ok(())
}
