//! The reserved threshold witness binds its exact original operation, nonce
//! and serving fence, and once qualified answers only signed-time checks.
use super::*;
use chio_core::canonical::canonical_json_bytes;
use chio_core::capability::governance::{
    verify_approvals, GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    ThresholdApprovalProposal, ThresholdApprovalProposalBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRefusal, ThresholdApprovalRequirement, ThresholdApproverIdentity,
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, Keypair, RoleSigner};
use chio_kernel::admission_operation::{
    AdmissionAttachment, AdmissionAuthorityUse, AdmissionOperationBindingInputV1,
    AdmissionOperationBindingV1, AdmissionOperationCommand, AdmissionOperationKind,
    AdmissionOperationState, AdmissionOperationStore, AdmissionParticipantRequirements,
    AdmissionRequestBindingV1, AuthenticatedRequestNamespace, OriginalAdmissionAuthorities,
    OriginalAdmissionAuthority, OriginalThresholdAuthority, ProviderAttemptBindingV1,
    QualifiedAdmissionOperationStoreExt, SideEffectClass,
};
use chio_kernel::ThresholdApprovalReplayReservationV1;
use std::path::{Path, PathBuf};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const REQUEST_ID: &str = "witness-threshold-request";
const WINDOW_INVARIANT: &str = "threshold reservation requires currently valid proposal and tokens";
const RESERVED_INVARIANT: &str = "threshold replay lost its exact durable proposal reservation";
const APPROVERS: [(&str, u8); 2] = [("witness-approver-a", 81), ("witness-approver-b", 82)];
const POLICY_SEED: u8 = 83;

fn digest(field: &'static str, byte: char) -> TestResult<AdmissionDigest> {
    Ok(AdmissionDigest::try_new(
        field,
        byte.to_string().repeat(64),
    )?)
}

fn now_ms() -> TestResult<u64> {
    Ok(chio_test_support::clock::clock().unix_millis()?.get())
}

fn open(
    database: &Path,
    locks: &Path,
    originals: Arc<dyn OriginalAdmissionAuthorities>,
) -> TestResult<crate::SqliteAuthorityStore> {
    Ok(
        crate::SqliteAuthorityStore::open_serving_with_original_authorities(
            database,
            locks,
            chio_test_support::clock::clock(),
            originals,
        )?,
    )
}

fn provision() -> TestResult<(tempfile::TempDir, PathBuf, PathBuf)> {
    let temp = tempfile::tempdir()?;
    crate::test_authority::secure_directory(temp.path());
    let database = temp.path().join("authority.db");
    let locks = temp.path().join("locks");
    std::fs::create_dir(&locks)?;
    crate::test_authority::secure_directory(&locks);
    crate::SqliteAuthorityStore::provision(&database, &locks)?;
    Ok((temp, database, locks))
}

/// The host enrolls the complete original before opening the database. A
/// retained row cannot select its own issuer, roster or signed proposal.
#[derive(Clone)]
struct WitnessOriginals {
    route: OriginalThresholdRoute,
    binding: AdmissionOperationBindingV1,
    proposal: ThresholdApprovalProposal,
    requirement: ThresholdApprovalRequirement,
    policy_authority: KeyId,
    keys: Arc<DisjointRoleKeys>,
    fresh: bool,
}

impl OriginalAdmissionAuthorities for WitnessOriginals {
    fn resolve(
        &self,
        _binding: &AdmissionOperationBindingV1,
        _usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        // This fixture grants no receipt or dispatch authority.
        Err(AdmissionOperationStoreError::Fenced)
    }

    fn resolve_threshold(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalThresholdAuthority, AdmissionOperationStoreError> {
        if binding != &self.binding || (usage == AdmissionAuthorityUse::Fresh && !self.fresh) {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        OriginalThresholdAuthority::new(
            &self.binding,
            usage,
            self.route,
            &self.proposal,
            &self.requirement,
            &self.policy_authority,
            self.keys.clone(),
        )
    }
}

fn signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
}

impl WitnessOriginals {
    fn enroll(kind: AdmissionOperationKind, created_at: u64) -> TestResult<Self> {
        Self::enroll_for(kind, created_at, OriginalThresholdRoute::Direct)
    }

    fn enroll_for(
        kind: AdmissionOperationKind,
        created_at: u64,
        route: OriginalThresholdRoute,
    ) -> TestResult<Self> {
        let namespace = AuthenticatedRequestNamespace::for_local_system(
            AdmissionIdentifier::try_new("coordinator_authority_id", "local-test-authority")?,
        )?;
        let tool = kind == AdmissionOperationKind::ToolDispatch;
        let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
            kind,
            namespace,
            request_id: AdmissionIdentifier::try_new("request_id", REQUEST_ID)?,
            capability_id: AdmissionIdentifier::try_new("capability_id", "witness-capability")?,
            authorization_capability_hash: digest("authorization_capability_hash", 'a')?,
            request_binding: AdmissionRequestBindingV1::new(
                digest("immutable_request_hash", 'b')?,
                AdmissionParticipantRequirements {
                    approval: true,
                    broker_attempt: tool,
                    budget_capture: tool,
                    ..AdmissionParticipantRequirements::NONE
                },
            )?,
            policy_hash: digest("policy_hash", 'c')?,
            effect_class: SideEffectClass::SideEffecting,
        })?;
        let authority = Keypair::from_seed(&[POLICY_SEED; 32]).public_key();
        let policy_authority = authority.id();
        let subject = Keypair::from_seed(&[84; 32]).public_key().id();
        let roster = APPROVERS.map(|(id, seed)| ThresholdApproverIdentity {
            identifier: id.to_owned(),
            public_key: Keypair::from_seed(&[seed; 32]).public_key(),
        });
        let keys = Arc::new(DisjointRoleKeys::from_pins(
            std::iter::once((AuthorityRole::Capability, authority)).chain(
                roster
                    .iter()
                    .map(|entry| (AuthorityRole::Subject, entry.public_key.clone())),
            ),
        )?);
        let requirement = ThresholdApprovalRequirement::new(
            binding.policy_hash().as_str().to_owned(),
            2,
            roster.into(),
            "witness-directory-v1".into(),
            300,
        )?;
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_owned(),
                proposal_id: match route {
                    OriginalThresholdRoute::Direct => "witness-threshold-proposal".to_owned(),
                    OriginalThresholdRoute::CumulativeParked => {
                        binding.operation_id().as_str().to_owned()
                    }
                },
                request_id: binding.request_id().as_str().to_owned(),
                governed_intent_hash: chio_core::sha256_hex(b"witness-intent"),
                subject,
                authorizing_capability_digest: binding
                    .authorization_capability_hash()
                    .as_str()
                    .to_owned(),
                policy_hash: requirement.policy_hash.clone(),
                threshold: requirement.threshold,
                eligible_set_digest: requirement.eligible_set_digest.clone(),
                proposal_created_at: created_at,
                proposal_deadline: created_at + requirement.timeout_seconds,
                policy_authority,
            },
            &signer(AuthorityRole::Capability, POLICY_SEED),
        )?;
        Ok(Self {
            route,
            binding,
            proposal,
            requirement,
            policy_authority,
            keys,
            fresh: true,
        })
    }

    fn prepared(&self, fence: &StoreMutationFence) -> TestResult<AdmissionOperationV1> {
        Ok(AdmissionOperationV1::prepare(
            self.binding.clone(),
            fence.owner_epoch,
        )?)
    }

    fn threshold_reservation(
        &self,
        proposal: ThresholdApprovalProposal,
    ) -> TestResult<ThresholdApprovalReplayReservationV1> {
        let proposal_hash = proposal.proposal_hash()?;
        let body = proposal.body();
        let tokens = APPROVERS
            .into_iter()
            .map(|(id, seed)| {
                GovernedApprovalToken::sign(
                    GovernedApprovalTokenBody {
                        id: format!("token-{id}"),
                        approver: Keypair::from_seed(&[seed; 32]).public_key().id(),
                        subject: body.subject,
                        governed_intent_hash: body.governed_intent_hash.clone(),
                        request_id: body.request_id.clone(),
                        threshold_proposal_hash: Some(proposal_hash.clone()),
                        issued_at: body.proposal_created_at,
                        expires_at: body.proposal_created_at + 60,
                        decision: GovernedApprovalDecision::Approved,
                    },
                    &signer(AuthorityRole::Subject, seed),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ThresholdApprovalReplayReservationV1::from_evidence(
            proposal,
            tokens,
            &self.requirement,
            &self.policy_authority,
            self.keys.as_ref(),
        )?)
    }
}

fn hashes(
    reservation: &ThresholdApprovalReplayReservationV1,
) -> TestResult<Vec<AdmissionAttachment>> {
    Ok(vec![
        AdmissionAttachment::ThresholdProposalHash(AdmissionDigest::try_new(
            "threshold_proposal_hash",
            reservation.proposal().proposal_hash()?,
        )?),
        AdmissionAttachment::ApprovalSetHash(AdmissionDigest::try_new(
            "approval_set_hash",
            reservation.verified_set().approval_set_hash()?,
        )?),
    ])
}

fn pair(reservation: &ThresholdApprovalReplayReservationV1) -> [AdmissionAttachment; 2] {
    [
        AdmissionAttachment::ThresholdProposal(Box::new(reservation.proposal().clone())),
        AdmissionAttachment::ThresholdApprovalRequirement(Box::new(
            reservation.requirement().clone(),
        )),
    ]
}

fn advance(
    store: &SqliteAdmissionOperationStore,
    fence: &StoreMutationFence,
    operation: &AdmissionOperationV1,
    attachments: Vec<AdmissionAttachment>,
    state: AdmissionOperationState,
    now: u64,
    reservation: Option<&ThresholdApprovalReplayReservationV1>,
) -> TestResult<AdmissionOperationV1> {
    let lease = store.claim_recovery(
        operation.binding().operation_id(),
        operation.version(),
        &AdmissionIdentifier::try_new("claimant_id", "witness-worker")?,
        now,
        now + 10_000,
        fence,
    )?;
    let command = AdmissionOperationCommand::new(
        operation.binding().operation_id().clone(),
        operation.version(),
        lease,
        attachments,
        Some(state),
        None,
        None,
    )?;
    Ok(match reservation {
        Some(reservation) => {
            store.reserve_threshold_approval_and_commit_admission(&command, reservation, now)?
        }
        None => store.compare_and_swap(&command, now)?,
    }
    .into_operation())
}

fn qualify(
    store: &SqliteAdmissionOperationStore,
    fence: &StoreMutationFence,
    operation: &AdmissionOperationV1,
    now: u64,
    nonce_id: Option<&AdmissionIdentifier>,
) -> Result<Option<ReservedThresholdApproval>, AdmissionOperationStoreError> {
    let mut connection = store.connection()?;
    let transaction = store.begin_write(&mut connection, Some(fence))?;
    reserved_nonce_capture_approval(&transaction, operation, now, &store.serving_owner, nonce_id)
}

fn verify_unit(
    store: &SqliteAdmissionOperationStore,
    fence: &StoreMutationFence,
    operation: &AdmissionOperationV1,
    now: u64,
) -> Result<(), AdmissionOperationStoreError> {
    let mut connection = store.connection()?;
    let transaction = store.begin_write(&mut connection, Some(fence))?;
    verify_nonce_capture_approval(&transaction, operation, now, &store.serving_owner).map(|_| ())
}

/// Whether `result` is exactly the named store invariant refusal.
fn refused_by<T>(result: Result<T, AdmissionOperationStoreError>, invariant: &str) -> bool {
    matches!(result, Err(AdmissionOperationStoreError::Invariant(detail)) if detail == invariant)
}

fn rows(store: &SqliteAdmissionOperationStore) -> TestResult<(i64, i64, i64)> {
    Ok(store.connection()?.query_row(
        "SELECT (SELECT COUNT(*) FROM threshold_approval_proposals),
                (SELECT COUNT(*) FROM threshold_approval_tokens),
                (SELECT COUNT(*) FROM admission_operation_commits)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?)
}

fn reserve_direct(
    store: &SqliteAdmissionOperationStore,
    originals: &WitnessOriginals,
    now: u64,
) -> TestResult<(AdmissionOperationV1, ThresholdApprovalReplayReservationV1)> {
    let fence = &store.serving_owner.fence;
    let operation = originals.prepared(fence)?;
    let reservation = originals.threshold_reservation(originals.proposal.clone())?;
    let mut attachments = hashes(&reservation)?;
    attachments.extend(pair(&reservation));
    store.begin(&operation, fence, now)?;
    let reserved = advance(
        store,
        fence,
        &operation,
        attachments,
        AdmissionOperationState::ApprovalReserved,
        now + 1,
        Some(&reservation),
    )?;
    Ok((reserved, reservation))
}

fn persisted_pair(
    store: &SqliteAdmissionOperationStore,
    originals: &WitnessOriginals,
) -> TestResult {
    let (proposal, requirement): (Vec<u8>, Vec<u8>) = store.connection()?.query_row(
        "SELECT proposal_json, requirement_json FROM threshold_approval_proposals
         WHERE operation_id = ?1",
        [originals.binding.operation_id().as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(proposal, canonical_json_bytes(&originals.proposal)?);
    assert_eq!(requirement, canonical_json_bytes(&originals.requirement)?);
    Ok(())
}

#[test]
fn reserved_threshold_witness_binds_its_original_and_checks_only_signed_time() -> TestResult {
    let _clock =
        chio_test_support::clock::scope_unix_secs(chio_test_support::clock::unix_seconds());
    let (_temp, database, locks) = provision()?;
    let now = now_ms()?;
    let created_at = now / 1_000;
    let originals = Arc::new(WitnessOriginals::enroll(
        AdmissionOperationKind::GovernedActiveResponse,
        created_at,
    )?);
    let authority = open(&database, &locks, originals.clone())?;
    let store = authority.admission_operation_store();
    let fence = store.serving_owner.fence.clone();
    let (reserved, _) = reserve_direct(&store, &originals, now)?;
    assert_eq!(reserved.threshold_proposal(), Some(&originals.proposal));
    assert_eq!(
        reserved.threshold_approval_requirement(),
        Some(&originals.requirement)
    );
    persisted_pair(&store, &originals)?;
    let recorded_at = now + 1_000;
    let verification_time = {
        let connection = store.connection()?;
        nonce_verification_time_unix_ms(&connection, &reserved, recorded_at, originals.as_ref())?
    };
    assert_eq!(
        verification_time, recorded_at,
        "a direct approval never backdates an operation nonce",
    );

    // Qualification reads and verifies; it acquires and records nothing.
    let before = rows(&store)?;
    let witness = qualify(&store, &fence, &reserved, now + 2, None)?.ok_or("reserved witness")?;
    assert_eq!(rows(&store)?, before);
    assert!(witness.binds(&reserved, &store.serving_owner));
    let foreign_nonce = AdmissionIdentifier::try_new("execution_nonce_id", "foreign-nonce")?;
    assert!(
        !qualify(&store, &fence, &reserved, now + 2, Some(&foreign_nonce))?
            .ok_or("nonce-bound witness")?
            .binds(&reserved, &store.serving_owner)
    );
    assert!(verify_unit(&store, &fence, &reserved, now + 2).is_ok());

    // Only the original signed proposal and token windows remain to compare.
    let created_ms = created_at * 1_000;
    assert!(refused_by(
        witness.validate_at(created_ms - 1),
        WINDOW_INVARIANT
    ));
    assert!(witness.validate_at(created_ms).is_ok());
    assert!(witness.validate_at((created_at + 60) * 1_000 - 1).is_ok());
    assert!(refused_by(
        witness.validate_at((created_at + 60) * 1_000),
        WINDOW_INVARIANT
    ));
    assert!(refused_by(
        witness.validate_at((created_at + 300) * 1_000),
        WINDOW_INVARIANT
    ));

    // The committed lifecycle row never qualifies a fresh reservation, and a
    // witness never binds the committed successor or another serving fence.
    let ready = advance(
        &store,
        &fence,
        &reserved,
        Vec::new(),
        AdmissionOperationState::ReadyToDispatch,
        now + 3,
        None,
    )?;
    assert!(!witness.binds(&ready, &store.serving_owner));
    let committed = advance(
        &store,
        &fence,
        &ready,
        Vec::new(),
        AdmissionOperationState::DispatchCommitted,
        now + 4,
        None,
    )?;
    assert!(refused_by(
        qualify(&store, &fence, &committed, now + 5, None),
        RESERVED_INVARIANT
    ));
    assert!(refused_by(
        verify_unit(&store, &fence, &committed, now + 5),
        RESERVED_INVARIANT
    ));
    assert!(!witness.binds(&committed, &store.serving_owner));
    assert!(witness.validate_at(now + 5).is_ok());
    drop(store);
    drop(authority);
    let reopened = open(&database, &locks, originals.clone())?.admission_operation_store();
    persisted_pair(&reopened, &originals)?;
    assert_ne!(reopened.serving_owner.fence, fence);
    assert!(!witness.binds(&reserved, &reopened.serving_owner));
    Ok(())
}

#[test]
fn threshold_witness_rechecks_the_exact_parked_pair_before_reservation() -> TestResult {
    let _clock =
        chio_test_support::clock::scope_unix_secs(chio_test_support::clock::unix_seconds());
    let (_temp, database, locks) = provision()?;
    let now = now_ms()?;
    let originals = Arc::new(WitnessOriginals::enroll_for(
        AdmissionOperationKind::ToolDispatch,
        now / 1_000,
        OriginalThresholdRoute::CumulativeParked,
    )?);
    let reservation = originals.threshold_reservation(originals.proposal.clone())?;
    let store = open(&database, &locks, originals.clone())?.admission_operation_store();
    let fence = &store.serving_owner.fence;
    let prepared = originals.prepared(fence)?;
    store.begin(&prepared, fence, now)?;
    let registered = advance(
        &store,
        fence,
        &prepared,
        vec![AdmissionAttachment::BrokerAttempt(
            ProviderAttemptBindingV1 {
                operation_id: originals.binding.operation_id().as_str().to_owned(),
                attempt_id: "witness-attempt".into(),
                transport_id: "witness-transport".into(),
                transport_key_epoch: 1,
            },
        )],
        AdmissionOperationState::BrokerAttemptRegistered,
        now + 1,
        None,
    )?;
    // Exercise the approval attachment boundary only. No budget is captured.
    let mut parked_attachments = vec![
        AdmissionAttachment::ThresholdProposalHash(AdmissionDigest::try_new(
            "threshold_proposal_hash",
            originals.proposal.proposal_hash()?,
        )?),
        AdmissionAttachment::BudgetHoldId(AdmissionIdentifier::try_new(
            "budget_hold_id",
            "witness-hold",
        )?),
    ];
    parked_attachments.extend(pair(&reservation));
    let parked = advance(
        &store,
        fence,
        &registered,
        parked_attachments,
        AdmissionOperationState::ApprovalRequired,
        now + 2,
        None,
    )?;
    let authorized = advance(
        &store,
        fence,
        &parked,
        Vec::new(),
        AdmissionOperationState::BudgetAuthorized,
        now + 3,
        None,
    )?;
    let reserved = advance(
        &store,
        fence,
        &authorized,
        hashes(&reservation)?,
        AdmissionOperationState::ApprovalReserved,
        now + 4,
        Some(&reservation),
    )?;
    assert_eq!(reserved.threshold_proposal(), Some(&originals.proposal));
    assert_eq!(
        reserved.threshold_approval_requirement(),
        Some(&originals.requirement)
    );
    persisted_pair(&store, &originals)?;
    let before = rows(&store)?;
    let verification_time = {
        let connection = store.connection()?;
        nonce_verification_time_unix_ms(&connection, &reserved, now + 1_000, originals.as_ref())?
    };
    assert_eq!(
        verification_time,
        now / 1_000 * 1_000,
        "the retained parked proposal binds the nonce at its signed creation time",
    );
    let witness = qualify(&store, fence, &reserved, now + 5, None)?.ok_or("parked witness")?;
    assert!(witness.binds(&reserved, &store.serving_owner));
    assert!(!witness.binds(&parked, &store.serving_owner));
    assert_eq!(rows(&store)?, before);
    Ok(())
}

#[test]
fn threshold_original_requires_the_bound_operation_id_for_parked_issuance() -> TestResult {
    let mut original =
        WitnessOriginals::enroll(AdmissionOperationKind::ToolDispatch, now_ms()? / 1_000)?;
    for usage in [
        AdmissionAuthorityUse::Fresh,
        AdmissionAuthorityUse::Historical,
    ] {
        assert_eq!(
            original
                .resolve_threshold(&original.binding, usage)?
                .route(),
            OriginalThresholdRoute::Direct
        );
    }
    // The signatures, policy and roster still match, but this direct
    // proposal was never bound to the operation as a parked challenge.
    original.route = OriginalThresholdRoute::CumulativeParked;
    for usage in [
        AdmissionAuthorityUse::Fresh,
        AdmissionAuthorityUse::Historical,
    ] {
        assert!(matches!(
            original.resolve_threshold(&original.binding, usage),
            Err(AdmissionOperationStoreError::Fenced)
        ));
    }
    Ok(())
}

#[test]
fn threshold_parked_authority_cannot_reserve_directly_without_a_challenge() -> TestResult {
    let _clock =
        chio_test_support::clock::scope_unix_secs(chio_test_support::clock::unix_seconds());
    let (_temp, database, locks) = provision()?;
    let now = now_ms()?;
    let originals = Arc::new(WitnessOriginals::enroll_for(
        AdmissionOperationKind::GovernedActiveResponse,
        now / 1_000,
        OriginalThresholdRoute::CumulativeParked,
    )?);
    let store = open(&database, &locks, originals.clone())?.admission_operation_store();
    let error = reserve_direct(&store, &originals, now)
        .err()
        .ok_or("unexpected direct reservation")?;
    assert!(matches!(
        error.downcast_ref::<AdmissionOperationStoreError>(),
        Some(AdmissionOperationStoreError::Invariant(detail))
            if detail == "threshold reservation requires the exact original proposal and requirement"
    ));
    let (proposals, votes, _) = rows(&store)?;
    assert_eq!((proposals, votes), (0, 0));
    Ok(())
}

#[test]
fn retained_threshold_votes_require_the_original_issuance_and_a_verified_presentation() -> TestResult
{
    let original = WitnessOriginals::enroll(
        AdmissionOperationKind::GovernedActiveResponse,
        now_ms()? / 1_000,
    )?;
    let binding = &original.binding;
    let usage = AdmissionAuthorityUse::Historical;
    let proposal = &original.proposal;
    let rule = &original.requirement;
    let authority = original.resolve_threshold(binding, usage)?;
    assert!(matches!(
        authority.verify_retained_set(binding, usage, proposal, rule),
        Err(AdmissionOperationStoreError::Unavailable(_)),
    ));
    let first = original.threshold_reservation(proposal.clone())?;
    let authority = authority.with_retained_set(first.clone())?;
    let resigned = ThresholdApprovalProposal::sign(
        proposal.body().clone(),
        &signer(AuthorityRole::Capability, POLICY_SEED),
    )?;
    assert_eq!(
        authority.verify_retained_set(binding, usage, &resigned, rule)?,
        first
    );
    assert!(matches!(
        authority.verify_retained_set(binding, AdmissionAuthorityUse::Fresh, proposal, rule),
        Err(AdmissionOperationStoreError::Fenced),
    ));

    let mut changed = proposal.body().clone();
    changed.governed_intent_hash = chio_core::sha256_hex(b"different-retained-intent");
    let substituted =
        ThresholdApprovalProposal::sign(changed, &signer(AuthorityRole::Capability, POLICY_SEED))?;
    let mut wrong_signature = proposal.clone();
    wrong_signature.signature = substituted.signature.clone();
    assert!(matches!(
        authority.verify_retained_set(binding, usage, &wrong_signature, rule),
        Err(AdmissionOperationStoreError::Fenced),
    ));
    assert!(matches!(
        original
            .resolve_threshold(binding, usage)?
            .with_retained_set(original.threshold_reservation(substituted)?),
        Err(AdmissionOperationStoreError::Fenced),
    ));
    assert!(matches!(
        authority.with_retained_set(first),
        Err(AdmissionOperationStoreError::Fenced),
    ));
    Ok(())
}

#[test]
fn threshold_witness_distinguishes_two_signatures_from_two_approvers() -> TestResult {
    let originals = WitnessOriginals::enroll(
        AdmissionOperationKind::GovernedActiveResponse,
        now_ms()? / 1_000,
    )?;
    let reservation = originals.threshold_reservation(originals.proposal.clone())?;
    let [(_, seed), _] = APPROVERS;
    let approver = Keypair::from_seed(&[seed; 32]).public_key().id();
    let first = reservation
        .tokens()
        .iter()
        .find(|token| token.approver == approver)
        .ok_or("first signer")?;
    let second = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "distinct-second-id".into(),
            ..first.body()
        },
        &signer(AuthorityRole::Subject, seed),
    )?;
    assert_ne!(first.signature, second.signature);
    assert!(second.verify_signature(&approver, originals.keys.as_ref())?);
    let duplicate = [first.clone(), second];
    assert!(matches!(
        verify_approvals(
            &duplicate,
            &originals.proposal,
            &originals.requirement,
            &originals.policy_authority,
            originals.keys.as_ref()
        ),
        Err(chio_core::Error::ThresholdApprovalRefused(
            ThresholdApprovalRefusal::DuplicateApprover
        ))
    ));
    assert!(ThresholdApprovalReplayReservationV1::new(
        originals.proposal.clone(),
        duplicate.into(),
        reservation.verified_set().clone(),
        &originals.requirement,
        &originals.policy_authority,
        originals.keys.as_ref(),
    )
    .is_err());
    Ok(())
}

#[test]
fn threshold_witness_retired_policy_can_authenticate_history_but_not_fresh_capture() -> TestResult {
    let _clock =
        chio_test_support::clock::scope_unix_secs(chio_test_support::clock::unix_seconds());
    let (_temp, database, locks) = provision()?;
    let now = now_ms()?;
    let originals = Arc::new(WitnessOriginals::enroll(
        AdmissionOperationKind::GovernedActiveResponse,
        now / 1_000,
    )?);
    let store = open(&database, &locks, originals.clone())?.admission_operation_store();
    let (reserved, _) = reserve_direct(&store, &originals, now)?;
    verify_unit(&store, &store.serving_owner.fence, &reserved, now + 2)?;
    let before = rows(&store)?;
    drop(store);

    let retired = Arc::new(WitnessOriginals {
        fresh: false,
        ..originals.as_ref().clone()
    });
    let reopened = open(&database, &locks, retired)?.admission_operation_store();
    let historical = reopened
        .load_by_operation_id(originals.binding.operation_id())?
        .ok_or("historical operation")?;
    assert_eq!(historical, reserved);
    persisted_pair(&reopened, &originals)?;
    let fence = &reopened.serving_owner.fence;
    assert!(matches!(
        qualify(&reopened, fence, &historical, now + 3, None),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert!(matches!(
        verify_unit(&reopened, fence, &historical, now + 3),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert_eq!(rows(&reopened)?, before);
    Ok(())
}

#[test]
fn threshold_witness_revalidates_the_exact_requirement_including_directory_and_byte_limit(
) -> TestResult {
    let _clock =
        chio_test_support::clock::scope_unix_secs(chio_test_support::clock::unix_seconds());
    let (_temp, database, locks) = provision()?;
    let now = now_ms()?;
    let originals = Arc::new(WitnessOriginals::enroll(
        AdmissionOperationKind::GovernedActiveResponse,
        now / 1_000,
    )?);
    let store = open(&database, &locks, originals.clone())?.admission_operation_store();
    let fence = &store.serving_owner.fence;
    let (reserved, _) = reserve_direct(&store, &originals, now)?;
    let before = rows(&store)?;
    let mut changed = originals.requirement.clone();
    changed.directory_version.push_str("-replacement");
    changed.validate()?;
    assert_eq!(
        changed.eligible_set_digest,
        originals.requirement.eligible_set_digest
    );

    let mut connection = store.connection()?;
    let tx = store.begin_write(&mut connection, Some(fence))?;
    const REPLACE: &str = "UPDATE threshold_approval_proposals SET requirement_json = ?1";
    let bytes = canonical_json_bytes(&changed)?;
    assert!(matches!(
        tx.execute(REPLACE, [&bytes]),
        Err(rusqlite::Error::SqliteFailure(error, _)) if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER
    ));

    // Inject independently valid but unapproved policy material below the
    // immutability trigger. Schema and rows are restored in the same rollback.
    tx.execute_batch("DROP TRIGGER threshold_approval_proposals_immutable")?;
    let mut substituted_policy = originals.requirement.clone();
    substituted_policy.policy_hash = chio_core::sha256_hex(b"another-policy");
    substituted_policy.validate()?;
    let mut stale_digest = originals.requirement.clone();
    stale_digest
        .eligible_approvers
        .first_mut()
        .ok_or("eligible signer")?
        .identifier
        .push_str("-changed");
    assert!(stale_digest.validate().is_err());
    let recomputed = ThresholdApprovalRequirement::new(
        stale_digest.policy_hash.clone(),
        stale_digest.threshold,
        stale_digest.eligible_approvers.clone(),
        stale_digest.directory_version.clone(),
        stale_digest.timeout_seconds,
    )?;
    assert_ne!(
        recomputed.eligible_set_digest,
        originals.requirement.eligible_set_digest
    );
    let mut diminished = originals.requirement.clone();
    diminished.threshold = 1;
    diminished.validate()?;
    let mut noncanonical = canonical_json_bytes(&originals.requirement)?;
    noncanonical.push(b' ');
    for requirement_json in [
        bytes,
        canonical_json_bytes(&substituted_policy)?,
        canonical_json_bytes(&stale_digest)?,
        canonical_json_bytes(&recomputed)?,
        canonical_json_bytes(&diminished)?,
        b"{".to_vec(),
        noncanonical,
    ] {
        assert_eq!(tx.execute(REPLACE, [&requirement_json])?, 1);
        assert!(matches!(
            reserved_nonce_capture_approval(&tx, &reserved, now + 2, &store.serving_owner, None),
            Err(AdmissionOperationStoreError::Fenced | AdmissionOperationStoreError::Invariant(_))
        ));
    }
    // Size is a physical constraint. Even a canonical record at the ceiling
    // cannot substitute another directory for the one enrolled by the host.
    let mut largest = originals.requirement.clone();
    let padding = 262_144usize
        .checked_sub(canonical_json_bytes(&largest)?.len())
        .ok_or("oversized fixture")?;
    largest.directory_version.push_str(&"a".repeat(padding));
    largest.validate()?;
    let exact = canonical_json_bytes(&largest)?;
    assert_eq!(exact.len(), 262_144);
    assert_eq!(tx.execute(REPLACE, [&exact])?, 1);
    assert!(matches!(
        verify_nonce_capture_approval(&tx, &reserved, now + 2, &store.serving_owner),
        Err(AdmissionOperationStoreError::Fenced | AdmissionOperationStoreError::Invariant(_))
    ));
    largest.directory_version.push('a');
    let oversized = canonical_json_bytes(&largest)?;
    assert_eq!(oversized.len(), 262_145);
    assert!(matches!(
        tx.execute(REPLACE, [&oversized]),
        Err(rusqlite::Error::SqliteFailure(error, _)) if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
    ));
    tx.rollback()?;
    drop(connection);
    persisted_pair(&store, &originals)?;
    verify_unit(&store, fence, &reserved, now + 2)?;
    assert_eq!(rows(&store)?, before);
    Ok(())
}

#[test]
fn threshold_witness_rejects_substituted_intent_and_invalid_signature_over_the_same_body(
) -> TestResult {
    let _clock =
        chio_test_support::clock::scope_unix_secs(chio_test_support::clock::unix_seconds());
    let (_temp, database, locks) = provision()?;
    let now = now_ms()?;
    let originals = Arc::new(WitnessOriginals::enroll(
        AdmissionOperationKind::GovernedActiveResponse,
        now / 1_000,
    )?);
    let store = open(&database, &locks, originals.clone())?.admission_operation_store();
    let fence = &store.serving_owner.fence;
    let (reserved, _) = reserve_direct(&store, &originals, now)?;
    let before = rows(&store)?;
    let mut changed = originals.proposal.body().clone();
    changed.governed_intent_hash = chio_core::sha256_hex(b"substituted-intent");
    let substitute =
        ThresholdApprovalProposal::sign(changed, &signer(AuthorityRole::Capability, POLICY_SEED))?;
    assert!(substitute.verify_signature(&originals.policy_authority, originals.keys.as_ref())?);
    let mut invalid = originals.proposal.clone();
    invalid.signature = substitute.signature.clone();
    assert_eq!(
        invalid.proposal_hash()?,
        originals.proposal.proposal_hash()?
    );
    assert!(!invalid.verify_signature(&originals.policy_authority, originals.keys.as_ref())?);
    let original = originals.resolve_threshold(&originals.binding, AdmissionAuthorityUse::Fresh)?;
    let mut connection = store.connection()?;
    let tx = store.begin_write(&mut connection, Some(fence))?;
    tx.execute_batch("DROP TRIGGER threshold_approval_proposals_immutable")?;
    for proposal in [substitute, invalid] {
        assert!(matches!(
            original.verify_proposal(
                &originals.binding,
                AdmissionAuthorityUse::Fresh,
                &proposal,
                &originals.requirement
            ),
            Err(AdmissionOperationStoreError::Fenced)
        ));
        assert_eq!(
            tx.execute(
                "UPDATE threshold_approval_proposals SET proposal_json = ?1",
                [canonical_json_bytes(&proposal)?],
            )?,
            1
        );
        assert!(matches!(
            verify_nonce_capture_approval(&tx, &reserved, now + 2, &store.serving_owner),
            Err(AdmissionOperationStoreError::Fenced | AdmissionOperationStoreError::Invariant(_))
        ));
    }
    tx.rollback()?;
    drop(connection);
    persisted_pair(&store, &originals)?;
    verify_unit(&store, fence, &reserved, now + 2)?;
    assert_eq!(rows(&store)?, before);
    Ok(())
}

#[test]
fn threshold_witness_resigning_one_verified_set_never_replaces_durable_evidence() -> TestResult {
    let _clock =
        chio_test_support::clock::scope_unix_secs(chio_test_support::clock::unix_seconds());
    let (_temp, database, locks) = provision()?;
    let now = now_ms()?;
    let originals = Arc::new(WitnessOriginals::enroll(
        AdmissionOperationKind::GovernedActiveResponse,
        now / 1_000,
    )?);
    let store = open(&database, &locks, originals.clone())?.admission_operation_store();
    let fence = &store.serving_owner.fence;
    let (reserved, first) = reserve_direct(&store, &originals, now)?;
    let resigned = originals.threshold_reservation(ThresholdApprovalProposal::sign(
        originals.proposal.body().clone(),
        &signer(AuthorityRole::Capability, POLICY_SEED),
    )?)?;
    assert_ne!(first.proposal().signature, resigned.proposal().signature);
    assert!(first.same_verified_set(&resigned));
    assert_eq!(first.tokens().len(), 2);
    for (a, b) in first.tokens().iter().zip(resigned.tokens()) {
        assert_eq!(a.body(), b.body());
        assert_ne!(a.signature, b.signature);
    }

    // Claim first so any write by the retry itself is visible in the counts.
    let lease = store.claim_recovery(
        reserved.binding().operation_id(),
        reserved.version(),
        &AdmissionIdentifier::try_new("claimant_id", "witness-worker")?,
        now + 2,
        now + 10_000,
        fence,
    )?;
    let retry = AdmissionOperationCommand::new(
        reserved.binding().operation_id().clone(),
        reserved.version(),
        lease,
        hashes(&resigned)?,
        Some(AdmissionOperationState::ApprovalReserved),
        None,
        None,
    )?;
    let before = rows(&store)?;
    assert_eq!((before.0, before.1), (1, 2));
    let result =
        store.reserve_threshold_approval_and_commit_admission(&retry, &resigned, now + 2)?;
    assert!(
        matches!(result, AdmissionCommandResult::Idempotent(ref operation) if operation == &reserved)
    );
    assert_eq!(rows(&store)?, before);
    persisted_pair(&store, &originals)?;
    for token in first.tokens() {
        let retained: Vec<u8> = store.connection()?.query_row(
            "SELECT token_json FROM threshold_approval_tokens WHERE proposal_id = ?1 AND token_id = ?2",
            [&first.proposal().body().proposal_id, &token.id], |row| row.get(0),
        )?;
        assert_eq!(retained, canonical_json_bytes(token)?);
    }
    Ok(())
}
