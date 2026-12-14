//! Ordinary caller evidence in memory. This models an original admission
//! and its immutable return, without a physical store or a release permit.

use super::*;
use crate::admission_operation::{
    execution_nonce_coordinator_id, immutable_tool_request_hash, AdmissionAuthorityProfileV1,
    AdmissionAuthorityUse, AdmissionCallerDispatchContextV1, AdmissionExecutionNonceReservationV1,
    OriginalAdmissionAuthority, RetainedToolAdmissionRequestV1,
    UnavailableOriginalAdmissionAuthorities, CALLER_RETURN_CONTEXT_SCHEMA,
};
use crate::caller_delivery::{
    CallerCommittedDispatchV1, CallerDeliveryHistory, CallerDeliveryReportBodyV1,
    CallerDispatchAuthorizationBodyV1, CallerExecutorIdentityV1, CallerInvocationBindingV1,
    SignedCallerDeliveryReportV1, SignedCallerDispatchAuthorizationV1, VerifiedCallerDelivery,
    CALLER_DELIVERY_REPORT_SCHEMA, CALLER_DISPATCH_AUTHORIZATION_SCHEMA,
};
use crate::execution_nonce::ExecutionNonceConfig;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use crate::receipt_support::{
    merge_metadata_objects, receipt_attribution_metadata, request_receipt_metadata,
    ReceiptApprovalEvidence,
};
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::features::CapabilityNegotiation;
use chio_core_types::capability::scope::{Operation, ToolGrant};
use chio_core_types::crypto::KeyId;
use chio_kernel_core::{verify_capability_full, FixedClock, NoopBudgetRegistry};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const FROZEN_MS: u64 = 110_000;
const STARTED_MS: u64 = FROZEN_MS + 100;
const FINISHED_MS: u64 = STARTED_MS + 100;
const OBSERVED_MS: u64 = FINISHED_MS + 1;

struct Enrollment {
    snapshot: Arc<KernelAuthoritySnapshot>,
    executor: CallerExecutorIdentityV1,
    signer: RoleSigner,
    original: RetainedToolAdmissionRequestV1,
    binding: AdmissionOperationBindingV1,
    admitted_metadata: Option<Value>,
}

fn enroll() -> TestResult<Enrollment> {
    let key = |seed| Arc::new(Keypair::from_seed(&[seed; 32]));
    let receipt = key(51);
    let issuer = key(53);
    let subject = key(54).public_key().id();
    let worker = key(55);
    let executor = CallerExecutorIdentityV1 {
        executor_id: id("caller-worker"),
        public_key: worker.public_key(),
        key_epoch: 7,
    };
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "docs".into(),
            tool_name: "read".into(),
            operations: vec![Operation::Invoke],
            constraints: Vec::new(),
            max_invocations: Some(1),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, receipt.clone()),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, key(52)),
            capability: RoleSigner::new(AuthorityRole::Capability, issuer.clone()),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    let issuer_id = issuer.public_key().id();
    let snapshot = Arc::new(KernelAuthoritySnapshot::new_with_roots(
        Arc::new(slots),
        &Default::default(),
        &Default::default(),
        &[(issuer_id, scope_hash(&scope)?)].into(),
    )?);
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "caller-capability".into(),
            issuer: issuer_id,
            subject,
            scope,
            issued_at: 100,
            expires_at: 120,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        snapshot.authorities().capability(),
    )?;
    let verified = verify_capability_full(
        &capability,
        snapshot.as_ref(),
        &FixedClock::from_millis(FROZEN_MS),
        &CapabilityNegotiation::v1_default(),
        &|id: &KeyId| snapshot.trusted_scope_hash(id),
        &mut NoopBudgetRegistry,
    )
    .map_err(|_| "original capability did not verify")?;
    let request = ToolCallRequest {
        request_id: "checked-ordinary-caller".into(),
        capability,
        agent_id: subject.to_hex(),
        arguments: json!({"document": "A"}),
        server_id: "docs".into(),
        tool_name: "read".into(),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    assert!(verified.matches_verified_token_body(&request.capability));
    let profile = AdmissionAuthorityProfileV1::unconfigured_for_test()?
        .with_caller_executor(executor.clone())?;
    let frozen_receipt = snapshot.authorities().freeze(AuthorityRole::Receipt)?;
    assert!(frozen_receipt.matches_receipt_key(&receipt.public_key()));
    let (original, binding) = bind_request(&request, &profile, &frozen_receipt)?;
    let admitted_metadata = merge_metadata_objects(
        request_receipt_metadata(
            &request,
            None,
            FROZEN_MS / 1_000,
            None,
            ReceiptApprovalEvidence::Authenticated(None),
        )?,
        receipt_attribution_metadata(&request.capability, Some(0))?,
    );
    Ok(Enrollment {
        admitted_metadata,
        snapshot,
        executor,
        signer: RoleSigner::new(AuthorityRole::Subject, worker),
        original,
        binding,
    })
}

fn bind_request(
    request: &ToolCallRequest,
    profile: &AdmissionAuthorityProfileV1,
    receipt: &FrozenSignerIdentityV1,
) -> TestResult<(RetainedToolAdmissionRequestV1, AdmissionOperationBindingV1)> {
    let grants = crate::resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        None,
    )?;
    assert_eq!(grants.len(), 1);
    let original = RetainedToolAdmissionRequestV1::from_admission(
        request,
        &grants,
        &[],
        None,
        profile,
        receipt,
        None,
    )?;
    let immutable =
        immutable_tool_request_hash(request, &grants, &[], None, profile, receipt, None)?;
    let action = ToolCallAction::from_parameters(request.arguments.clone())?;
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::ToolDispatch,
        namespace: AuthenticatedRequestNamespace::for_local_system(id(&fence().store_uuid))?,
        request_id: id(&request.request_id),
        capability_id: id(&request.capability.id),
        authorization_capability_hash: AdmissionDigest::try_new(
            "capability",
            sha256_hex(&canonical_json_bytes(&request.capability)?),
        )?,
        request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
            immutable,
            AdmissionDigest::try_new("action", action.parameter_hash)?,
            AdmissionParticipantRequirements {
                broker_attempt: true,
                budget_capture: true,
                execution_nonce: true,
                ..AdmissionParticipantRequirements::NONE
            },
        )?,
        policy_hash: admission_digest("ordinary-caller-policy"),
        effect_class: SideEffectClass::ReadOnly,
    })?;
    original.validate_binding(&binding)?;
    original.validate_request_material(request)?;
    Ok((original, binding))
}

fn transition(
    operation: &AdmissionOperationV1,
    claimant: &AdmissionIdentifier,
    next: AdmissionOperationState,
    attachments: Vec<AdmissionAttachment>,
) -> TestResult<AdmissionOperationV1> {
    let claim = UntrustedAdmissionRecoveryClaim::new(
        operation.binding().operation_id().clone(),
        claimant.clone(),
        id("caller-lease"),
        operation.coordinator_lease_epoch(),
        operation.version(),
        OBSERVED_MS + 1_000,
        fence(),
    )?;
    let lease = qualify_recovery_claim_for_test(operation, claim, FROZEN_MS, &fence())?;
    let command = AdmissionOperationCommand::new(
        operation.binding().operation_id().clone(),
        operation.version(),
        lease,
        attachments,
        Some(next),
        None,
        None,
    )?;
    let AdmissionCommandResult::Applied(next) = operation.apply_command(&command, FROZEN_MS)?
    else {
        return Err("caller operation did not advance".into());
    };
    Ok(next)
}

// Match the private CallerReturnWire for an ordinary direct invocation.
// The admission codec frames these bytes and the operation commits the digest
// before either caller message is signed.
fn prepare_frame(
    capture: &AdmissionOperationV1,
    enrollment: &Enrollment,
    deadline_ms: u64,
) -> TestResult<AdmissionCallerDispatchContextV1> {
    let Enrollment {
        original, snapshot, ..
    } = enrollment;
    let request = original.request_for_revalidation();
    let participants = json!({
        "provider_attempt": capture.provider_attempt(),
        "budget_hold_id": capture.budget_hold_id(),
        "execution_nonce_id": capture.execution_nonce_id(),
        "execution_nonce_issuance_digest": capture.execution_nonce_issuance_digest(),
        "threshold_proposal_hash": null,
        "threshold_proposal_body_digest": null,
        "supplemental_authorization_digest": null,
        "approval_set_hash": null,
        "execution_nonce_preflight_digest": null,
        "outcome_eligibility_digest": null,
        "payment_participant_id": null,
        "channel_reservation_proposal_digest": null,
        "channel_reservation_digest": null,
        "credit_exposure_reservation_digest": null,
        "runtime_participant_ledger_digest": null,
        "governed_approval_ledger_digest": null,
        "dpop_replay_ledger_digest": null,
        "native_dispatch_ledger_digest": null,
    });
    let payload = json!({
        "schema": CALLER_RETURN_CONTEXT_SCHEMA,
        "signer": snapshot.dispatch_id(),
        "frozen_at_unix_ms": FROZEN_MS,
        "operation_id": capture.binding().operation_id(),
        "request_binding_hash": capture.binding().request_binding_hash(),
        "request_material_digest": RetainedToolAdmissionRequestV1::request_material_digest(request)?,
        "request_id": request.request_id,
        "matched_grant_index": 0,
        "stream_limits": stream_limits(),
        "admitted_metadata": enrollment.admitted_metadata,
        "purchase_replay_metadata": null,
        "recovery_replay_metadata": null,
        "pre_invocation_guard_output": crate::kernel::PreInvocationGuardOutput::default(),
        "security_invocation_context": null,
        "federation_context_json": null,
        "runtime_participant_ledger_digest": null,
        "receipt_signing_identity": original.frozen_receipt_signing_identity(),
        "participants": participants,
        "participant_custody": {"runtime": null, "approval": null, "dpop": null},
        "native_custody": null,
        "start_valid_until_unix_ms": deadline_ms,
    });
    Ok(AdmissionCallerDispatchContextV1::prepare(
        capture,
        original,
        &canonical_json_bytes(&payload)?,
    )?)
}

struct CommittedCaller {
    enrollment: Enrollment,
    history_pin: OriginalAdmissionAuthority,
    operation: AdmissionOperationV1,
    nonce: AdmissionExecutionNonceReservationV1,
    frame: AdmissionCallerDispatchContextV1,
    deadline_ms: u64,
}

fn committed_caller() -> TestResult<CommittedCaller> {
    let enrollment = enroll()?;
    let Enrollment {
        snapshot,
        original,
        binding,
        executor,
        ..
    } = &enrollment;
    let request = original.request_for_revalidation();
    assert!(!binding.participant_requirements().approval);
    assert!(request.threshold_approval_proposal.is_none());
    assert!(request.approval_token.is_none() && request.approval_tokens.is_empty());
    let history_pin = OriginalAdmissionAuthority::for_test(
        binding,
        snapshot.clone(),
        AdmissionAuthorityUse::Historical,
    )?;
    let claimant = execution_nonce_coordinator_id(snapshot.dispatch_key())?;
    let mut operation = AdmissionOperationV1::prepare(binding.clone(), 7)?;
    let nonce = AdmissionExecutionNonceReservationV1::mint_for_operation(
        &operation,
        original,
        snapshot,
        &ExecutionNonceConfig::default(),
        FROZEN_MS,
    )?;
    nonce.require_operation_bound_profile()?;
    let deadline_ms = u64::try_from(nonce.signed_nonce().expires_at())?
        .min(request.capability.expires_at)
        .checked_mul(1_000)
        .ok_or("caller deadline out of range")?;
    let attempt = ProviderAttemptBindingV1 {
        operation_id: binding.operation_id().as_str().to_owned(),
        attempt_id: "caller-attempt".into(),
        transport_id: format!(
            "{}{}",
            ProviderAttemptBindingV1::CALLER_REPORT_TRANSPORT_PREFIX,
            request.server_id
        ),
        transport_key_epoch: executor.key_epoch,
    };
    let hold = id(&format!(
        "admission-budget:{}:0",
        binding.operation_id().as_str()
    ));
    for (next, attachments) in [
        (
            AdmissionOperationState::Prepared,
            vec![AdmissionAttachment::ExecutionNonceIssuanceDigest(
                digest_bytes("execution_nonce_issuance_digest", nonce.canonical_bytes())?,
            )],
        ),
        (
            AdmissionOperationState::BrokerAttemptRegistered,
            vec![AdmissionAttachment::BrokerAttempt(attempt)],
        ),
        (
            AdmissionOperationState::BudgetAuthorized,
            vec![AdmissionAttachment::BudgetHoldId(hold)],
        ),
        (
            AdmissionOperationState::ReadyToDispatch,
            vec![AdmissionAttachment::ExecutionNonceId(
                nonce.nonce_id().clone(),
            )],
        ),
        (AdmissionOperationState::CapturePending, vec![]),
    ] {
        operation = transition(&operation, &claimant, next, attachments)?;
    }
    let frame = prepare_frame(&operation, &enrollment, deadline_ms)?;
    let operation = transition(
        &operation,
        &claimant,
        AdmissionOperationState::DispatchCommitted,
        vec![AdmissionAttachment::CallerDispatchContextDigest(
            frame.digest().clone(),
        )],
    )?;
    let frame = AdmissionCallerDispatchContextV1::from_canonical_bytes(
        frame.canonical_bytes(),
        &operation,
        original,
    )?;
    let nonce =
        history_pin.verify_reservation(nonce.canonical_bytes(), &operation, original, FROZEN_MS)?;
    assert_eq!(operation.execution_nonce_id(), Some(nonce.nonce_id()));
    assert_eq!(
        operation.caller_dispatch_context_digest(),
        Some(frame.digest())
    );
    assert!(operation.threshold_proposal().is_none());
    assert!(operation.threshold_approval_requirement().is_none());
    assert!(operation.threshold_proposal_hash().is_none());
    assert!(operation.approval_set_hash().is_none());
    Ok(CommittedCaller {
        enrollment,
        history_pin,
        operation,
        nonce,
        frame,
        deadline_ms,
    })
}

impl CommittedCaller {
    fn history(&self) -> CallerDeliveryHistory<'_> {
        CallerDeliveryHistory {
            authority: &self.history_pin,
            operation: &self.operation,
            original: &self.enrollment.original,
            nonce: &self.nonce,
            frame: &self.frame,
            // This direct operation has no threshold authority or parked deadline.
            authorities: &UnavailableOriginalAdmissionAuthorities,
        }
    }

    fn delivery(&self) -> TestResult<VerifiedCallerDelivery> {
        let Enrollment {
            snapshot,
            original,
            executor,
            signer,
            binding,
            ..
        } = &self.enrollment;
        let request = original.request_for_revalidation();
        let expected = CallerDispatchAuthorizationBodyV1 {
            schema: CALLER_DISPATCH_AUTHORIZATION_SCHEMA.into(),
            signer: snapshot.dispatch_id(),
            executor: executor.clone(),
            invocation: CallerInvocationBindingV1 {
                operation_id: binding.operation_id().clone(),
                request_id: binding.request_id().clone(),
                request_binding_hash: binding.request_binding_hash().clone(),
                capability_id: binding.capability_id().clone(),
                capability_digest: binding.authorization_capability_hash().clone(),
                server_id: id(&request.server_id),
                tool_name: id(&request.tool_name),
                parameters_digest: binding.action_parameter_hash().clone(),
            },
            committed: CallerCommittedDispatchV1 {
                execution_nonce_id: self.nonce.nonce_id().clone(),
                budget_hold_id: self
                    .operation
                    .budget_hold_id()
                    .ok_or("missing budget hold")?
                    .clone(),
                dispatch_commit: self
                    .operation
                    .dispatch_commit()
                    .ok_or("missing commitment")?
                    .clone(),
                frozen_context_digest: self.frame.digest().clone(),
            },
            not_before_unix_ms: FROZEN_MS,
            expires_at_unix_ms: self.deadline_ms,
        };
        let authorization = SignedCallerDispatchAuthorizationV1::sign(expected.clone(), snapshot)?;
        let claim =
            authorization.verify_for_claim(snapshot, executor, &expected.invocation, STARTED_MS)?;
        let report = SignedCallerDeliveryReportV1::sign(
            CallerDeliveryReportBodyV1 {
                schema: CALLER_DELIVERY_REPORT_SCHEMA.into(),
                authorization_digest: claim.digest().clone(),
                executor: executor.clone(),
                claim_id: id("caller-claim"),
                execution_started_at_unix_ms: STARTED_MS,
                completed_at_unix_ms: FINISHED_MS,
                output: json!({"returned": true}),
                realized_cost: None,
            },
            signer,
        )?;
        Ok(VerifiedCallerDelivery::verify_committed(
            snapshot,
            original,
            &expected,
            &authorization,
            &report,
        )?)
    }

    fn checked_return(&self) -> TestResult<RawInvocationOutcomeV1> {
        let delivery = self.delivery()?;
        let signed = &delivery.evidence().report;
        let report = &signed.report;
        let elapsed = report
            .completed_at_unix_ms
            .checked_sub(report.execution_started_at_unix_ms)
            .ok_or("invalid execution interval")?;
        let metadata = merge_metadata_objects(
            self.enrollment.admitted_metadata.clone(),
            Some(json!({
                "receipt_context": {"request_id": self.operation.binding().request_id()},
                "caller_delivery": {
                    "schema": "chio.authenticated-caller-observation.v1",
                    "report_digest": sha256_hex(&signed.canonical_bytes()?),
                    "authorization_digest": report.authorization_digest,
                    "executor": report.executor,
                    "claim_id": report.claim_id,
                    "execution_started_at_unix_ms": report.execution_started_at_unix_ms,
                    "completed_at_unix_ms": report.completed_at_unix_ms,
                }
            })),
        );
        let output = InvocationOutputV1::Value {
            value: report.output.clone(),
        };
        let attempt = self
            .operation
            .provider_attempt()
            .ok_or("missing caller attempt")?;
        let guard = crate::kernel::PreInvocationGuardOutput::default();
        let observation = json!({
            "schema": "chio.local-tool-return-evidence.v1",
            "operation_id": self.operation.binding().operation_id(),
            "provider_attempt": attempt,
            "matched_grant_index": 0,
            "elapsed_millis": elapsed,
            "stream_limits": stream_limits(),
            "output": output,
            "reported_cost": null,
            "receipt_metadata_snapshot": metadata,
            "pre_invocation_guard_output": guard,
        });
        let original = &self.enrollment.original;
        let request = original.request_for_revalidation();
        Ok(RawInvocationOutcomeV1::from_committed_dispatch(
            &self.operation,
            self.operation
                .dispatch_commit()
                .ok_or("missing committed dispatch")?,
            id(&request.server_id),
            id(&request.tool_name),
            attempt.clone(),
            digest_bytes(
                "transport_terminal_evidence_digest",
                &canonical_json_bytes(&observation)?,
            )?,
            0,
            elapsed,
            stream_limits(),
            output,
            None,
            metadata,
            guard,
            RawInvocationContext {
                request,
                security_invocation_context: None,
                federation_context_json: None,
                security_release_required: false,
                receipt_signing_identity: *original.frozen_receipt_signing_identity(),
                caller_delivery_evidence: Some(delivery),
                original_security_dispatch_binding: None,
            },
        )?)
    }
}

#[test]
fn checked_caller_blob_round_trips_but_detached_evidence_is_refused() -> TestResult {
    let caller = committed_caller()?;
    let raw = caller.checked_return()?;
    let persisted = raw.to_persisted();
    assert!(persisted.provider_attempt.is_caller_report());
    assert!(!persisted.provider_attempt.is_native_caller_report());
    assert!(persisted.caller_delivery_evidence.is_some());
    assert!(persisted.caller_delivery_evidence.as_deref() == raw.caller_delivery_evidence());
    let bytes = canonical_json_bytes(&persisted)?;
    let blob = raw.canonical_blob()?;
    let record = ToolOutcomeRecordV1::record_tool_returned(
        &caller.operation,
        &raw,
        &blob,
        fence(),
        OBSERVED_MS,
    )?;
    record.validate_canonical_blob(&caller.operation, &blob)?;
    assert_eq!(blob.bytes(), bytes.as_slice());
    assert_eq!(record.raw_output_digest().as_str(), sha256_hex(&bytes));
    let reopened = blob.decode()?;
    assert_eq!(reopened, raw);
    assert_eq!(reopened.canonical_blob()?, blob);
    assert_eq!(canonical_json_bytes(&reopened.to_persisted())?, bytes);

    assert_eq!(
        RawInvocationOutcomeV1::from_persisted(persisted),
        Err(ToolOutcomeError::Binding("raw.caller_delivery_evidence"))
    );
    assert_eq!(
        RawInvocationOutcomeV1::from_canonical_bytes(blob.bytes()),
        Err(ToolOutcomeError::Binding("raw.caller_delivery_evidence"))
    );
    assert!(RawInvocationOutcomeV1::decode_compaction_candidate(blob.bytes())?.is_none());
    assert_eq!(blob.bytes(), bytes.as_slice());
    assert_eq!(blob.decode()?, raw);
    Ok(())
}

#[test]
fn caller_history_cannot_be_replaced_with_exact_compaction_metadata() -> TestResult {
    let caller = committed_caller()?;
    let raw = caller.checked_return()?;
    let blob = raw.canonical_blob()?;
    let outcome = ToolOutcomeRecordV1::record_tool_returned(
        &caller.operation,
        &raw,
        &blob,
        fence(),
        OBSERVED_MS,
    )?;
    let claimant = execution_nonce_coordinator_id(caller.enrollment.snapshot.dispatch_key())?;
    let retained = transition(
        &caller.operation,
        &claimant,
        AdmissionOperationState::Finalizing,
        vec![AdmissionAttachment::ToolOutcomeId(
            outcome.outcome_id().clone(),
        )],
    )?;
    outcome.require_retained_attachment(&retained)?;
    outcome.validate_canonical_blob(&retained, &blob)?;
    assert!(matches!(
        outcome.validate_compacted_metadata(
            &retained,
            outcome.raw_output_digest(),
            u64::try_from(blob.bytes().len())?,
        ),
        Err(ToolOutcomeError::Binding(
            "outcome.caller_delivery_required"
        ))
    ));
    Ok(())
}

#[test]
fn ordinary_caller_reopens_with_original_history() -> TestResult {
    let caller = committed_caller()?;
    let raw = caller.checked_return()?;
    let blob = raw.canonical_blob()?;
    let record = ToolOutcomeRecordV1::record_tool_returned(
        &caller.operation,
        &raw,
        &blob,
        fence(),
        OBSERVED_MS,
    )?;
    let history = caller.history();
    assert_eq!(
        RawInvocationOutcomeV1::from_persisted_with_history(raw.to_persisted(), &history)?,
        raw,
    );
    assert_eq!(
        RawInvocationOutcomeV1::from_canonical_bytes_with_history(blob.bytes(), &history)?,
        raw,
    );
    let restored = record.decode_canonical_bytes_with_history(&history, blob.bytes())?;
    assert_eq!(restored, raw);
    assert_eq!(restored.canonical_blob()?, blob);
    Ok(())
}

#[test]
fn persisted_caller_wire_recovers_the_signed_pair_under_original_history() -> TestResult {
    let caller = committed_caller()?;
    let history = caller.history();
    let receipt = caller
        .enrollment
        .snapshot
        .authorities()
        .freeze(AuthorityRole::Receipt)?;
    assert!(receipt.matches_receipt_key(history.authority.receipt_key()));

    // Drop the checked blob before recovery. The outcome decoder receives
    // only the persisted bytes and independently retained history.
    let (outcome, wire, signed_pair) = {
        let raw = caller.checked_return()?;
        let blob = raw.canonical_blob()?;
        let outcome = ToolOutcomeRecordV1::record_tool_returned(
            history.operation,
            &raw,
            &blob,
            fence(),
            OBSERVED_MS,
        )?;
        let pair = raw
            .caller_delivery_evidence()
            .ok_or("missing checked caller pair")?;
        let persisted = raw.to_persisted();
        assert_eq!(persisted.receipt_signing_identity, receipt);
        assert!(persisted.caller_delivery_evidence.as_deref() == Some(pair));
        let wire = canonical_json_bytes(&persisted)?;
        assert!(wire.as_slice() == blob.bytes());
        assert_eq!(outcome.raw_output_digest().as_str(), sha256_hex(&wire));
        (outcome, wire, canonical_json_bytes(pair)?)
    };

    let recovered = outcome.decode_canonical_bytes_with_history(&history, &wire)?;
    history
        .original
        .validate_request_material(&recovered.recovery_request()?)?;
    let pair = recovered
        .caller_delivery_evidence()
        .ok_or("missing recovered caller pair")?;
    assert!(canonical_json_bytes(pair)? == signed_pair);
    let persisted = recovered.to_persisted();
    assert_eq!(persisted.receipt_signing_identity, receipt);
    assert!(canonical_json_bytes(&persisted)? == wire);
    let restored_blob = recovered.canonical_blob()?;
    outcome.validate_canonical_blob(history.operation, &restored_blob)?;
    assert!(restored_blob.bytes() == wire.as_slice());
    Ok(())
}

#[test]
fn caller_copy_requires_an_independently_checked_exact_original() -> TestResult {
    let caller = committed_caller()?;
    let raw = caller.checked_return()?;
    let id = caller.operation.binding().operation_id();
    let reply = raw.to_persisted();
    let rejected = Err(ToolOutcomeError::Binding("raw.caller_delivery_evidence"));
    assert_eq!(
        RawInvocationOutcomeV1::from_persisted(reply.clone()),
        rejected
    );

    let original = RawInvocationOutcomeV1::from_canonical_bytes_with_history(
        raw.canonical_blob()?.bytes(),
        &caller.history(),
    )?;
    let checked = original.clone().corroborate_caller_copy(id, &reply)?;
    assert_eq!(checked, raw);
    assert_eq!(checked.canonical_blob()?, raw.canonical_blob()?);

    let other = AdmissionOperationId::from_persisted("b".repeat(64))?;
    assert_ne!(id, &other);
    assert_eq!(
        original.clone().corroborate_caller_copy(&other, &reply),
        rejected
    );
    let mut changed = reply.clone();
    changed.operation_id = other;
    assert_eq!(
        original.clone().corroborate_caller_copy(id, &changed),
        rejected
    );
    let mut changed = reply.clone();
    changed.elapsed_millis += 1;
    assert_eq!(
        original.clone().corroborate_caller_copy(id, &changed),
        rejected
    );
    let mut changed = reply.clone();
    changed.receipt_metadata_snapshot = Some(json!({"changed": true}));
    assert_eq!(
        original.clone().corroborate_caller_copy(id, &changed),
        rejected
    );
    let mut changed = reply;
    let evidence = changed
        .caller_delivery_evidence
        .as_mut()
        .ok_or("missing signed pair")?;
    evidence.report.report.executor.key_epoch += 1;
    assert_eq!(
        original.clone().corroborate_caller_copy(id, &changed),
        rejected
    );
    changed.caller_delivery_evidence = None;
    assert_eq!(original.corroborate_caller_copy(id, &changed), rejected);
    Ok(())
}

#[test]
fn ordinary_returns_cannot_corroborate_a_caller_copy() {
    let operation = committed_operation("checked-return-copy");
    let raw = raw_for(&operation, json!({"returned": true}));
    let row = raw.to_persisted();
    assert_eq!(
        raw.corroborate_caller_copy(operation.binding().operation_id(), &row),
        Err(ToolOutcomeError::Binding("raw.caller_delivery_evidence"))
    );
}
