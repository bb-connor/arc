use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, RoleKeyResolver, RoleSigner};
use AuthorityRole::{Capability, Dispatch, Receipt};

use super::{LeaseError, LeaseRequest, OriginalLeaseIdentity};
use crate::admission_operation::{
    qualify_recovery_claim_for_test, AdmissionBeginResult, AdmissionDigest, AdmissionIdentifier,
    AdmissionOperationBindingInputV1, AdmissionOperationBindingV1, AdmissionOperationError,
    AdmissionOperationKind, AdmissionOperationV1, AdmissionParticipantRequirements,
    AdmissionRecoveryLease, AdmissionRequestBindingV1, AuthenticatedRequestNamespace,
    SideEffectClass, StoreMutationFence, UntrustedAdmissionRecoveryClaim, I_JSON_MAX_SAFE_INTEGER,
};
use crate::kernel::authorities::{
    publication::{publish_next, select_request},
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
    KernelAuthoritySnapshot,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn slots(
    receipt: u8,
    dispatch: u8,
    capability: u8,
) -> Result<Arc<KernelAuthorities>, KernelAuthoritiesError> {
    let slot = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
    KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: slot(Receipt, receipt),
            dispatch: slot(Dispatch, dispatch),
            capability: slot(Capability, capability),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )
    .map(Arc::new)
}

fn prepared(
    namespace: &AuthenticatedRequestNamespace,
    request: &str,
    execution_nonce: bool,
) -> Result<AdmissionOperationV1, AdmissionOperationError> {
    prepare_for(
        namespace,
        request,
        AdmissionOperationKind::ToolDispatch,
        AdmissionParticipantRequirements {
            broker_attempt: true,
            budget_capture: true,
            execution_nonce,
            ..AdmissionParticipantRequirements::NONE
        },
    )
}

fn prepare_for(
    namespace: &AuthenticatedRequestNamespace,
    request: &str,
    kind: AdmissionOperationKind,
    participants: AdmissionParticipantRequirements,
) -> Result<AdmissionOperationV1, AdmissionOperationError> {
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind,
        namespace: namespace.clone(),
        request_id: AdmissionIdentifier::try_new("request_id", request)?,
        capability_id: AdmissionIdentifier::try_new("capability_id", "cap")?,
        authorization_capability_hash: AdmissionDigest::try_new(
            "authorization_capability_hash",
            "a".repeat(64),
        )?,
        request_binding: AdmissionRequestBindingV1::new(
            AdmissionDigest::try_new("immutable_request_hash", "b".repeat(64))?,
            participants,
        )?,
        policy_hash: AdmissionDigest::try_new("policy_hash", "c".repeat(64))?,
        effect_class: SideEffectClass::SideEffecting,
    })?;
    AdmissionOperationV1::prepare(binding, 7)
}

struct Admission {
    snapshot: Arc<KernelAuthoritySnapshot>,
    namespace: AuthenticatedRequestNamespace,
    claimant: AdmissionIdentifier,
    operation: AdmissionOperationV1,
    fence: StoreMutationFence,
}

impl Admission {
    fn new() -> TestResult<Self> {
        let namespace = AuthenticatedRequestNamespace::from_authentication_context(
            AdmissionIdentifier::try_new("store_uuid", "store")?,
            "tenant-a",
        )?;
        Ok(Self {
            snapshot: Arc::new(KernelAuthoritySnapshot::new(
                slots(1, 2, 3)?,
                &BTreeMap::new(),
                &KeySet::default(),
            )?),
            operation: prepared(&namespace, "request", true)?,
            namespace,
            claimant: AdmissionIdentifier::try_new("claimant", "authenticated-owner")?,
            fence: StoreMutationFence {
                store_uuid: "store".into(),
                lease_id: "begin".into(),
                owner_epoch: 7,
            },
        })
    }

    fn request(&self) -> LeaseRequest<'_> {
        LeaseRequest {
            namespace: &self.namespace,
            claimant: &self.claimant,
            operation: &self.operation,
            required_roles: &[Receipt, Dispatch],
            snapshot: &self.snapshot,
            active_fence: &self.fence,
        }
    }

    fn conflict(&self) -> LeaseError {
        LeaseError::OperationConflict {
            operation_id: self.operation.binding().operation_id().clone(),
        }
    }
}

fn created(request: &LeaseRequest<'_>) -> Result<OriginalLeaseIdentity, LeaseError> {
    request
        .prepare()?
        .record_created(&AdmissionBeginResult::Created(request.operation.clone()))
}

fn qualify(
    request: &LeaseRequest<'_>,
    coordinator_id: &str,
    expiry_ms: u64,
) -> Result<AdmissionRecoveryLease, AdmissionOperationError> {
    let op = request.operation;
    let claim = UntrustedAdmissionRecoveryClaim::new(
        op.binding().operation_id().clone(),
        request.claimant.clone(),
        AdmissionIdentifier::try_new("coordinator_lease_id", coordinator_id)?,
        op.coordinator_lease_epoch(),
        op.version(),
        expiry_ms,
        request.active_fence.clone(),
    )?;
    qualify_recovery_claim_for_test(op, claim, 1_000, request.active_fence)
}

#[test]
fn replay_conflict_and_qualified_claim_cannot_supply_a_missing_original() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    for result in [
        AdmissionBeginResult::ExactReplay {
            operation: admission.operation.clone(),
            terminal_replay: None,
        },
        AdmissionBeginResult::Conflict {
            existing_operation_id: admission.operation.binding().operation_id().clone(),
        },
    ] {
        assert_eq!(
            request.prepare()?.record_created(&result).err(),
            Some(LeaseError::MissingOriginal)
        );
    }
    let other = prepared(&admission.namespace, "other", true)?;
    assert_eq!(
        request
            .prepare()?
            .record_created(&AdmissionBeginResult::Created(other))
            .err(),
        Some(LeaseError::InvalidOperation)
    );
    let lease = qualify(&request, "begin", 2_000)?;
    assert_eq!(
        request.require_original(None),
        Err(LeaseError::MissingOriginal)
    );
    assert_eq!(
        request.bind(None, &lease, 1_001).err(),
        Some(LeaseError::MissingOriginal)
    );
    Ok(())
}

#[test]
fn signing_roles_are_ordered_required_and_exact_even_before_attachments() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    for roles in [
        &[][..],
        &[Dispatch],
        &[Receipt],
        &[Receipt, Dispatch, Dispatch],
        &[Receipt, Capability, Dispatch],
        &[Receipt, Dispatch, AuthorityRole::ActiveResponse],
        &[Receipt, Dispatch, AuthorityRole::Checkpoint],
    ] {
        let invalid = LeaseRequest {
            required_roles: roles,
            ..request
        };
        assert_eq!(invalid.prepare().err(), Some(LeaseError::InvalidSelection));
    }
    let original = created(&request)?;
    let extra = LeaseRequest {
        required_roles: &[Receipt, Dispatch, Capability],
        ..request
    };
    assert_eq!(
        extra.require_original(Some(&original)),
        Err(admission.conflict())
    );
    let pending = created(&extra)?;
    assert_eq!(
        request.require_original(Some(&pending)),
        Err(admission.conflict())
    );
    let plain = prepared(&admission.namespace, "plain", false)?;
    let receipt_only = LeaseRequest {
        operation: &plain,
        required_roles: &[Receipt],
        ..request
    };
    receipt_only.require_original(Some(&created(&receipt_only)?))?;
    Ok(())
}

#[test]
fn tenant_store_claimant_and_operation_are_independently_bound() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    let original = created(&request)?;
    let other = AuthenticatedRequestNamespace::from_authentication_context(
        AdmissionIdentifier::try_new("store_uuid", "store")?,
        "tenant-b",
    )?;
    let tenant = LeaseRequest {
        namespace: &other,
        ..request
    };
    assert_eq!(tenant.prepare().err(), Some(LeaseError::WrongOwner));
    let other_operation = prepared(&other, "request", true)?;
    let other_request = LeaseRequest {
        operation: &other_operation,
        ..tenant
    };
    assert_eq!(
        other_request.require_original(Some(&original)),
        Err(LeaseError::WrongOwner)
    );
    let foreign = StoreMutationFence {
        store_uuid: "foreign".into(),
        ..admission.fence.clone()
    };
    let foreign_store = LeaseRequest {
        active_fence: &foreign,
        ..request
    };
    assert_eq!(
        foreign_store.require_original(Some(&original)),
        Err(LeaseError::WrongOwner)
    );
    let principal = AdmissionIdentifier::try_new("claimant", "different-owner")?;
    let impostor = LeaseRequest {
        claimant: &principal,
        ..request
    };
    let other_claim = qualify(&impostor, "begin", 2_000)?;
    assert_eq!(
        impostor.require_original(Some(&original)),
        Err(LeaseError::WrongOwner)
    );
    assert_eq!(
        request.bind(Some(&original), &other_claim, 1_001).err(),
        Some(LeaseError::Fenced)
    );
    let another = prepared(&admission.namespace, "other", true)?;
    let crossed = LeaseRequest {
        operation: &another,
        ..request
    };
    assert_eq!(
        crossed.require_original(Some(&original)),
        Err(admission.conflict())
    );
    let crossed_claim = qualify(&crossed, "begin", 2_000)?;
    assert_eq!(
        request.bind(Some(&original), &crossed_claim, 1_001).err(),
        Some(LeaseError::Fenced)
    );
    Ok(())
}

#[test]
fn active_roles_must_match_but_generation_and_unselected_slots_may_change() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    let original = created(&request)?;
    let proposal = LeaseRequest {
        required_roles: &[Receipt, Dispatch, Capability],
        ..request
    };
    let proposal_original = created(&proposal)?;
    let next = admission
        .snapshot
        .next(slots(1, 2, 4)?, &BTreeMap::new(), &KeySet::default())?;
    assert_ne!(next.generation(), admission.snapshot.generation());
    LeaseRequest {
        snapshot: &next,
        ..request
    }
    .require_original(Some(&original))?;
    assert_eq!(
        LeaseRequest {
            snapshot: &next,
            ..proposal
        }
        .require_original(Some(&proposal_original)),
        Err(admission.conflict())
    );
    for changed in [slots(4, 2, 3)?, slots(2, 1, 3)?] {
        let snapshot = admission
            .snapshot
            .next(changed, &BTreeMap::new(), &KeySet::default())?;
        let retry = LeaseRequest {
            snapshot: &snapshot,
            ..request
        };
        assert_eq!(
            retry.require_original(Some(&original)),
            Err(admission.conflict())
        );
    }
    Ok(())
}

#[test]
fn admitted_request_survives_concurrent_rotation_but_verify_only_dispatch_cannot_resume(
) -> TestResult {
    let admission = Admission::new()?;
    let current = ArcSwap::from(Arc::clone(&admission.snapshot));
    let selected = select_request(&current);
    let request = LeaseRequest {
        snapshot: &selected,
        ..admission.request()
    };
    let original = created(&request)?;
    let claim = qualify(&request, "begin", 2_000)?;
    let admitted = request.bind(Some(&original), &claim, 1_001)?;
    let retired = BTreeMap::from([(
        Dispatch,
        KeySet::from_untrusted_keys([selected.dispatch_key().clone()])?,
    )]);
    let replacement = slots(1, 4, 3)?;
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                publish_next(
                    &current,
                    &selected,
                    Arc::clone(&replacement),
                    &retired,
                    &KeySet::default(),
                    &BTreeMap::new(),
                )
            })
            .join()
    })
    .map_err(|_| "authority publisher panicked")??;
    let _completed = admitted.recheck(&admission.operation, &claim, &admission.fence, 1_002)?;
    let fresh = select_request(&current);
    assert_ne!(fresh.dispatch_id(), selected.dispatch_id());
    assert_eq!(
        fresh.resolve(Dispatch, &selected.dispatch_id()).as_ref(),
        Some(selected.dispatch_key())
    );
    let retry = LeaseRequest {
        snapshot: &fresh,
        ..request
    };
    assert_eq!(
        retry.require_original(Some(&original)),
        Err(admission.conflict())
    );
    assert_eq!(
        retry.bind(Some(&original), &claim, 1_002).err(),
        Some(admission.conflict())
    );
    Ok(())
}

#[test]
fn historical_coordinator_and_live_store_fence_are_both_required() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    let original = created(&request)?;
    let claim = qualify(&request, "begin", 2_000)?;
    let wrong_coordinator = qualify(&request, "other", 2_000)?;
    assert_eq!(
        request
            .bind(Some(&original), &wrong_coordinator, 1_001)
            .err(),
        Some(LeaseError::Fenced)
    );
    for epoch in [6, 7] {
        let wrong = StoreMutationFence {
            lease_id: "other".into(),
            owner_epoch: epoch,
            ..admission.fence.clone()
        };
        let stale = LeaseRequest {
            active_fence: &wrong,
            ..request
        };
        assert_eq!(
            stale.require_original(Some(&original)),
            Err(LeaseError::Fenced)
        );
    }
    let next = StoreMutationFence {
        lease_id: "successor".into(),
        owner_epoch: 8,
        ..admission.fence.clone()
    };
    let successor = LeaseRequest {
        active_fence: &next,
        ..request
    };
    assert_eq!(
        successor.prepare().err(),
        Some(LeaseError::InvalidOperation)
    );
    assert_eq!(
        successor.bind(Some(&original), &claim, 1_001).err(),
        Some(LeaseError::Fenced)
    );
    let substituted = qualify(&successor, "successor", 2_000)?;
    assert_eq!(
        successor.bind(Some(&original), &substituted, 1_001).err(),
        Some(LeaseError::Fenced)
    );
    let new_claim = qualify(&successor, "begin", 2_000)?;
    let _current = successor.bind(Some(&original), &new_claim, 1_001)?;
    let prior = request.bind(Some(&original), &claim, 1_001)?;
    assert_eq!(
        prior
            .recheck(&admission.operation, &claim, &next, 1_002)
            .err(),
        Some(LeaseError::Fenced)
    );
    Ok(())
}

#[test]
fn version_advance_requires_a_new_claim_and_never_recreates_the_original() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    let original = created(&request)?;
    let claim = qualify(&request, "begin", 2_000)?;
    let mut persisted = admission.operation.to_persisted();
    persisted.version += 1;
    let operation = AdmissionOperationV1::from_persisted(persisted)?;
    let later = LeaseRequest {
        operation: &operation,
        ..request
    };
    assert_eq!(later.prepare().err(), Some(LeaseError::InvalidOperation));
    assert_eq!(
        later.bind(Some(&original), &claim, 1_001).err(),
        Some(LeaseError::Fenced)
    );
    let fresh = qualify(&later, "begin", 2_000)?;
    let _advanced = later.bind(Some(&original), &fresh, 1_001)?;
    let prior = request.bind(Some(&original), &claim, 1_001)?;
    assert_eq!(
        prior
            .recheck(&operation, &claim, &admission.fence, 1_002)
            .err(),
        Some(LeaseError::Fenced)
    );
    Ok(())
}

#[test]
fn same_version_replacement_cannot_extend_an_inflight_callback() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    let original = created(&request)?;
    let claim = qualify(&request, "begin", 2_000)?;
    let replacement = qualify(&request, "begin", 3_000)?;
    let guard = request.bind(Some(&original), &claim, 1_001)?;
    assert_eq!(
        guard
            .recheck(&admission.operation, &replacement, &admission.fence, 2_001)
            .err(),
        Some(LeaseError::Fenced)
    );
    let _new_request = request.bind(Some(&original), &replacement, 2_001)?;
    Ok(())
}

#[test]
fn lease_clock_is_positive_monotonic_safe_and_exclusive_at_expiry() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    let original = created(&request)?;
    let claim = qualify(&request, "begin", 2_000)?;
    for (now, expected) in [
        (0, LeaseError::InvalidClock),
        (I_JSON_MAX_SAFE_INTEGER + 1, LeaseError::InvalidClock),
        (2_000, LeaseError::Expired),
        (2_001, LeaseError::Expired),
    ] {
        assert_eq!(
            request.bind(Some(&original), &claim, now).err(),
            Some(expected)
        );
    }
    let checked = || request.bind(Some(&original), &claim, 1_001);
    let guard = checked()?.recheck(&admission.operation, &claim, &admission.fence, 1_999)?;
    assert_eq!(
        guard
            .recheck(&admission.operation, &claim, &admission.fence, 1_998)
            .err(),
        Some(LeaseError::InvalidClock)
    );
    let guard = checked()?.recheck(&admission.operation, &claim, &admission.fence, 1_001)?;
    assert_eq!(
        guard
            .recheck(&admission.operation, &claim, &admission.fence, 2_000)
            .err(),
        Some(LeaseError::Expired)
    );
    Ok(())
}

#[test]
fn channel_and_economic_operations_cannot_borrow_a_tool_original() -> TestResult {
    let admission = Admission::new()?;
    let request = admission.request();
    let original = created(&request)?;
    let channel = AdmissionParticipantRequirements {
        channel: true,
        obligation: true,
        broker_attempt: true,
        budget_capture: true,
        ..AdmissionParticipantRequirements::NONE
    };
    for operation in [
        prepare_for(
            &admission.namespace,
            "channel",
            AdmissionOperationKind::ToolDispatch,
            channel,
        )?,
        prepare_for(
            &admission.namespace,
            "economic",
            AdmissionOperationKind::GovernedEconomicMutation,
            AdmissionParticipantRequirements::NONE,
        )?,
    ] {
        operation.validate()?;
        let unrelated = LeaseRequest {
            operation: &operation,
            ..request
        };
        assert_eq!(
            unrelated.prepare().err(),
            Some(LeaseError::UnsupportedOperation)
        );
        assert_eq!(
            unrelated.require_original(Some(&original)),
            Err(LeaseError::UnsupportedOperation)
        );
    }
    Ok(())
}
