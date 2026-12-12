//! Local signer checks, without durable admission or policy provisioning.
use super::{
    active_proposal_key, check_retained_signer, sign_local_proposal, KernelAuthoritySnapshot,
    KernelError, ThresholdApprovalProposalBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
};
use chio_core_types::crypto::{
    AuthorityRole, KeySet, Keypair, PublicKey, RoleKeyResolver, RoleSigner, Signer, SigningMessage,
    SigningOutcome,
};
use chio_core_types::sha256_hex;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct CountedSigner {
    key: Keypair,
    signatures: AtomicUsize,
}

impl CountedSigner {
    fn seeded(seed: u8) -> Arc<Self> {
        Arc::new(Self {
            key: Keypair::from_seed(&[seed; 32]),
            signatures: AtomicUsize::new(0),
        })
    }
}

impl Signer for CountedSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        Signer::sign(&self.key, message)
    }
}

fn slots(
    receipt: &Arc<CountedSigner>,
    capability: &Arc<CountedSigner>,
) -> Result<Arc<KernelAuthorities>, KernelAuthoritiesError> {
    KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, receipt.clone()),
            dispatch: RoleSigner::new(
                AuthorityRole::Dispatch,
                Arc::new(Keypair::from_seed(&[3; 32])),
            ),
            capability: RoleSigner::new(AuthorityRole::Capability, capability.clone()),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )
    .map(Arc::new)
}

fn body(policy_authority: PublicKey) -> ThresholdApprovalProposalBody {
    ThresholdApprovalProposalBody {
        schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_owned(),
        proposal_id: "op-1".into(),
        request_id: "request-1".into(),
        governed_intent_hash: sha256_hex(b"intent"),
        subject: Keypair::from_seed(&[4; 32]).public_key(),
        authorizing_capability_digest: sha256_hex(b"capability"),
        policy_hash: sha256_hex(b"policy"),
        threshold: 1,
        eligible_set_digest: sha256_hex(b"eligible"),
        proposal_created_at: 10,
        proposal_deadline: 20,
        policy_authority,
    }
}

#[test]
fn local_proposal_requires_the_selected_capability_before_signing() -> TestResult {
    let receipt = CountedSigner::seeded(1);
    let capability = CountedSigner::seeded(2);
    let external = Keypair::from_seed(&[5; 32]).public_key();
    let snapshot = KernelAuthoritySnapshot::new(
        slots(&receipt, &capability)?,
        &BTreeMap::new(),
        &KeySet::from_untrusted_keys([external.clone()])?,
    )?;
    let active = capability.key.public_key();
    assert_eq!(active_proposal_key(&snapshot)?, active);
    assert_eq!(
        snapshot.current_capability_issuer(&external.id()).as_ref(),
        Some(&external)
    );
    for other in [receipt.key.public_key(), external] {
        let swapped = body(other);
        swapped.validate()?;
        assert!(matches!(
            sign_local_proposal(&snapshot, swapped),
            Err(KernelError::GovernedTransactionDenied(_))
        ));
    }
    let mut invalid = body(active.clone());
    invalid.threshold = 0;
    assert!(matches!(
        sign_local_proposal(&snapshot, invalid),
        Err(KernelError::GovernedTransactionDenied(_))
    ));
    assert_eq!(capability.signatures.load(Ordering::SeqCst), 0);
    let mut proposal = sign_local_proposal(&snapshot, body(active.clone()))?;
    assert!(proposal.verify_signature(&active)?);
    check_retained_signer(&snapshot, &proposal, "op-1")?;
    proposal.body.policy_hash = sha256_hex(b"substituted");
    proposal.body.validate()?;
    assert!(matches!(
        check_retained_signer(&snapshot, &proposal, "op-1"),
        Err(KernelError::GovernedTransactionDenied(_))
    ));
    assert_eq!(capability.signatures.load(Ordering::SeqCst), 1);
    assert_eq!(receipt.signatures.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn rotated_capability_refuses_retained_proposal_even_with_historical_key() -> TestResult {
    let receipt = CountedSigner::seeded(1);
    let previous = CountedSigner::seeded(2);
    let next = CountedSigner::seeded(6);
    let old = KernelAuthoritySnapshot::new(
        slots(&receipt, &previous)?,
        &BTreeMap::new(),
        &KeySet::default(),
    )?;
    let key = previous.key.public_key();
    let proposal = sign_local_proposal(&old, body(key.clone()))?;
    let history = BTreeMap::from([(
        AuthorityRole::Capability,
        KeySet::from_untrusted_keys([key.clone()])?,
    )]);
    let rotated = old.next(slots(&receipt, &next)?, &history, &KeySet::default())?;
    assert_eq!(
        rotated
            .resolve(AuthorityRole::Capability, &key.id())
            .as_ref(),
        Some(&key)
    );
    assert!(proposal.verify_signature(&key)?);
    assert!(matches!(
        check_retained_signer(&rotated, &proposal, "op-1"),
        Err(KernelError::OperationConflict { operation_id }) if operation_id == "op-1"
    ));
    assert!(matches!(
        sign_local_proposal(&rotated, proposal.body.clone()),
        Err(KernelError::GovernedTransactionDenied(_))
    ));
    check_retained_signer(&old, &proposal, "op-1")?;
    assert_eq!(previous.signatures.load(Ordering::SeqCst), 1);
    assert_eq!(next.signatures.load(Ordering::SeqCst), 0);
    assert_eq!(receipt.signatures.load(Ordering::SeqCst), 0);
    Ok(())
}
