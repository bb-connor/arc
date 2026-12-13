//! Local signer checks, without durable admission or policy provisioning.
use super::{
    active_proposal_key, check_retained_signer, retained_requirement, sign_local_proposal,
    KernelAuthoritySnapshot, KernelError, ThresholdApprovalProposalBody,
};
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
};
use chio_core::capability::governance::{
    GovernedTransactionIntent, GovernedTransactionIntentBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRequirement, ThresholdApproverIdentity,
};
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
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

fn requirement() -> Result<ThresholdApprovalRequirement, String> {
    ThresholdApprovalRequirement::new(
        sha256_hex(br#"{"server":"reports","threshold":1,"tool":"export"}"#),
        1,
        vec![ThresholdApproverIdentity {
            identifier: "reviewer".into(),
            public_key: Keypair::from_seed(&[7; 32]).public_key(),
        }],
        "directory-1".into(),
        10,
    )
}

// The capability issuer may be current without being the selected proposal signer.
fn body(
    snapshot: &KernelAuthoritySnapshot,
    issuer: Arc<Keypair>,
) -> Result<ThresholdApprovalProposalBody, Box<dyn std::error::Error>> {
    let active = active_proposal_key(snapshot)?;
    let issuer_pin = snapshot
        .current_capability_issuer(&issuer.public_key().id())
        .ok_or("missing enrolled issuer")?;
    assert_ne!(issuer_pin, active);
    let subject = Keypair::from_seed(&[4; 32]).public_key().id();
    let intent = GovernedTransactionIntent {
        id: "intent-1".into(),
        server_id: "reports".into(),
        tool_name: "export".into(),
        purpose: "export approved report".into(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: None,
        body: GovernedTransactionIntentBody::ToolInvocation,
    };
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "capability-1".into(),
            issuer: issuer_pin.id(),
            subject,
            scope: ChioScope {
                grants: vec![ToolGrant {
                    server_id: intent.server_id.clone(),
                    tool_name: intent.tool_name.clone(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                resource_grants: vec![],
                prompt_grants: vec![],
            },
            issued_at: 1,
            expires_at: 30,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, issuer),
    )?;
    let proposal_created_at = 10;
    assert!(capability.verify_signature_at(&issuer_pin, proposal_created_at)?);
    let requirement = requirement()?;
    Ok(ThresholdApprovalProposalBody {
        schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_owned(),
        proposal_id: "op-1".into(),
        request_id: "request-1".into(),
        governed_intent_hash: intent.binding_hash()?,
        subject,
        authorizing_capability_digest: crate::threshold_approval::authorization_capability_hash(
            &capability,
        )?,
        policy_hash: requirement.policy_hash,
        threshold: requirement.threshold,
        eligible_set_digest: requirement.eligible_set_digest,
        proposal_created_at,
        proposal_deadline: ThresholdApprovalProposalBody::proposal_deadline(
            proposal_created_at,
            requirement.timeout_seconds,
            capability.expires_at,
            intent.governed_operation_expires_at(),
        )?,
        policy_authority: active.id(),
    })
}

#[test]
fn local_proposal_requires_the_selected_capability_before_signing() -> TestResult {
    let receipt = CountedSigner::seeded(1);
    let capability = CountedSigner::seeded(2);
    let issuer = Arc::new(Keypair::from_seed(&[5; 32]));
    let external = issuer.public_key();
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
    let valid = body(&snapshot, issuer)?;
    assert_eq!(valid.policy_authority, active.id());
    for other in [
        receipt.key.public_key(),
        snapshot.dispatch_key().clone(),
        external,
    ] {
        let mut swapped = valid.clone();
        swapped.policy_authority = other.id();
        swapped.validate()?;
        assert!(matches!(
            sign_local_proposal(&snapshot, swapped),
            Err(KernelError::GovernedTransactionDenied(_))
        ));
    }
    let mut invalid = valid.clone();
    invalid.threshold = 0;
    assert!(matches!(
        sign_local_proposal(&snapshot, invalid),
        Err(KernelError::GovernedTransactionDenied(_))
    ));
    assert_eq!(capability.signatures.load(Ordering::SeqCst), 0);
    let mut proposal = sign_local_proposal(&snapshot, valid)?;
    assert!(proposal.verify_signature(&active.id(), &snapshot)?);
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
    let issuer = Arc::new(Keypair::from_seed(&[5; 32]));
    let old = KernelAuthoritySnapshot::new(
        slots(&receipt, &previous)?,
        &BTreeMap::new(),
        &KeySet::from_untrusted_keys([issuer.public_key()])?,
    )?;
    let key = previous.key.public_key();
    let proposal = sign_local_proposal(&old, body(&old, issuer)?)?;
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
    assert!(proposal.verify_signature(&key.id(), &old)?);
    assert!(proposal.verify_signature(&key.id(), &rotated)?);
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

#[test]
fn hedged_local_proposals_retain_one_verified_body_identity() -> TestResult {
    let receipt = CountedSigner::seeded(1);
    let capability = CountedSigner::seeded(2);
    let issuer = Arc::new(Keypair::from_seed(&[5; 32]));
    let snapshot = KernelAuthoritySnapshot::new(
        slots(&receipt, &capability)?,
        &BTreeMap::new(),
        &KeySet::from_untrusted_keys([issuer.public_key()])?,
    )?;
    let original = body(&snapshot, issuer)?;
    let first = sign_local_proposal(&snapshot, original.clone())?;
    let second = sign_local_proposal(&snapshot, original)?;
    check_retained_signer(&snapshot, &first, "op-1")?;
    check_retained_signer(&snapshot, &second, "op-1")?;
    assert_eq!(first.policy_authority(), &capability.key.public_key().id());
    assert_eq!(first.body(), second.body());
    assert_ne!(first.signature, second.signature);
    assert_eq!(first.proposal_hash()?, second.artifact_digest()?);
    assert_eq!(capability.signatures.load(Ordering::SeqCst), 2);
    assert_eq!(receipt.signatures.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn retained_requirement_cannot_be_replaced_by_live_policy() -> TestResult {
    let original = requirement()?;
    let current = original.clone();
    let matched = retained_requirement(Some(&original), || Ok(current))?;
    assert!(std::ptr::eq(matched, &original));

    let mut directory = original.clone();
    directory.directory_version = "directory-2".into();
    let mut timeout = original.clone();
    timeout.timeout_seconds += 1;
    for changed in [directory, timeout] {
        changed.validate()?;
        assert_eq!(changed.eligible_set_digest, original.eligible_set_digest);
        assert!(matches!(
            retained_requirement(Some(&original), || Ok(changed)),
            Err(KernelError::GovernedTransactionDenied(_))
        ));
    }
    assert!(matches!(
        retained_requirement(Some(&original), || Err(KernelError::GovernedTransactionDenied("offline".into()))),
        Err(KernelError::GovernedTransactionDenied(message)) if message == "offline"
    ));

    let mut corrupt = original.clone();
    corrupt.eligible_set_digest.clear();
    let mut reads = 0;
    for retained in [None, Some(&corrupt)] {
        assert!(matches!(
            retained_requirement(retained, || {
                reads += 1;
                Ok(original.clone())
            }),
            Err(KernelError::DurableAdmission(_))
        ));
    }
    assert_eq!(reads, 0);
    Ok(())
}
