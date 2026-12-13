//! Signed ordinary caller evidence, from physical nonce capture through owner rotation.
use super::*;
use chio_core::crypto::{AuthorityRole, RoleSigner};
use chio_kernel::admission_operation::CALLER_RETURN_CONTEXT_SCHEMA;
use chio_kernel::caller_delivery::{
    CallerCommittedDispatchV1, CallerDeliveryEvidenceV1, CallerDeliveryReportBodyV1,
    CallerDispatchAuthorizationBodyV1, CallerExecutorIdentityV1, CallerInvocationBindingV1,
    SignedCallerDeliveryReportV1, SignedCallerDispatchAuthorizationV1,
    CALLER_DELIVERY_REPORT_SCHEMA, CALLER_DISPATCH_AUTHORIZATION_SCHEMA,
};
use chio_kernel::tool_outcome::{
    InvocationOutputV1, InvocationStreamLimitsV1, PersistedRawInvocationOutcomeV1,
    RawInvocationOutcomeV1, ResolvedToolOutcomeV1, ToolOutcomeInsertResultV1, ToolOutcomeRecordV1,
    ToolOutcomeStore, ToolOutcomeStoreError, RAW_INVOCATION_OUTCOME_SCHEMA, TOOL_OUTCOME_SCHEMA,
};
use chio_kernel::{FrozenSignerIdentityV1, PreInvocationGuardOutput};
use serde_json::{json, Value as Json};

const LIMITS: InvocationStreamLimitsV1 = InvocationStreamLimitsV1 {
    max_total_bytes: 1024,
    max_chunks: 16,
    max_duration_secs: 30,
};

fn prepared_caller(executor: &CallerExecutorIdentityV1) -> TestResult<NonceFixture> {
    let (fixture, originals) = anchored_fixture()?;
    let subject = Keypair::generate().public_key();
    let (operation, original) = nonce_original(
        &fixture,
        &originals,
        &subject,
        "signed-caller-return",
        nonce_requirements(None),
    )?;
    let profile = original
        .authority_profile()
        .clone()
        .with_caller_executor(executor.clone())?;
    let (operation, original) =
        retained_request::authority_profile::prepare_with_profile(operation, original, profile)?;
    // Enrol the final binding before begin. Neither a database read nor the
    // executor's later report can populate this independent authority source.
    let enrolled =
        unowned_prepared_nonce_fixture_in(fixture, originals, subject, operation, original)?;
    pending_from(own_prepared(enrolled)?, "caller-report:server")
}

fn attribution(fixture: &NonceFixture) -> Json {
    let capability = &fixture.original.request_for_revalidation().capability;
    json!({
        "subject_key": capability.subject.to_hex(),
        "issuer_key": capability.issuer.to_hex(),
        "delegation_depth": capability.delegation_chain.len(),
        "grant_index": 0,
    })
}

// Match the ordinary private caller frame before the store commits its digest.
fn return_frame(
    fixture: &NonceFixture,
    receipt: FrozenSignerIdentityV1,
    deadline: u64,
) -> TestResult<AdmissionCallerDispatchContextV1> {
    let op = &fixture.operation;
    let request = fixture.original.request_for_revalidation();
    let material = json!({"schema": "chio.frozen-tool-request-material.v1", "request": request});
    let participants = json!({
        "provider_attempt": op.provider_attempt(),
        "budget_hold_id": op.budget_hold_id(),
        "execution_nonce_id": op.execution_nonce_id(),
        "execution_nonce_issuance_digest": op.execution_nonce_issuance_digest(),
        "execution_nonce_preflight_digest": op.execution_nonce_preflight_digest(),
        "threshold_proposal_hash": null, "threshold_proposal_body_digest": null,
        "supplemental_authorization_digest": null, "approval_set_hash": null,
        "outcome_eligibility_digest": null, "payment_participant_id": null,
        "channel_reservation_proposal_digest": null, "channel_reservation_digest": null,
        "credit_exposure_reservation_digest": null, "runtime_participant_ledger_digest": null,
        "governed_approval_ledger_digest": null, "dpop_replay_ledger_digest": null,
        "native_dispatch_ledger_digest": null,
    });
    let payload = json!({
        "schema": CALLER_RETURN_CONTEXT_SCHEMA,
        "signer": fixture.originals.snapshot.dispatch_id(),
        "frozen_at_unix_ms": now_ms(),
        "operation_id": op.binding().operation_id(),
        "request_binding_hash": op.binding().request_binding_hash(),
        "request_material_digest": sha256_hex(&canonical_json_bytes(&material)?),
        "request_id": request.request_id,
        "matched_grant_index": 0, "stream_limits": LIMITS,
        "admitted_metadata": {"attribution": attribution(fixture)},
        "purchase_replay_metadata": null, "recovery_replay_metadata": null,
        "pre_invocation_guard_output": PreInvocationGuardOutput::default(),
        "security_invocation_context": null, "federation_context_json": null,
        "runtime_participant_ledger_digest": null,
        "receipt_signing_identity": receipt,
        "participants": participants,
        "participant_custody": {"runtime": null, "approval": null, "dpop": null},
        "native_custody": null, "start_valid_until_unix_ms": deadline,
    });
    Ok(AdmissionCallerDispatchContextV1::prepare(
        op,
        &fixture.original,
        &canonical_json_bytes(&payload)?,
    )?)
}

fn sign_delivery(
    fixture: &NonceFixture,
    frame: &AdmissionCallerDispatchContextV1,
    executor: &CallerExecutorIdentityV1,
    signer: &RoleSigner,
    deadline: u64,
) -> TestResult<CallerDeliveryEvidenceV1> {
    let snapshot = &fixture.originals.snapshot;
    let op = &fixture.operation;
    let binding = op.binding();
    let request = fixture.original.request_for_revalidation();
    let invocation = CallerInvocationBindingV1 {
        operation_id: binding.operation_id().clone(),
        request_id: binding.request_id().clone(),
        request_binding_hash: binding.request_binding_hash().clone(),
        capability_id: binding.capability_id().clone(),
        capability_digest: binding.authorization_capability_hash().clone(),
        server_id: AdmissionIdentifier::try_new("server_id", &request.server_id)?,
        tool_name: AdmissionIdentifier::try_new("tool_name", &request.tool_name)?,
        parameters_digest: binding.action_parameter_hash().clone(),
    };
    let authorization = SignedCallerDispatchAuthorizationV1::sign(
        CallerDispatchAuthorizationBodyV1 {
            schema: CALLER_DISPATCH_AUTHORIZATION_SCHEMA.into(),
            signer: snapshot.dispatch_id(),
            executor: executor.clone(),
            invocation: invocation.clone(),
            committed: CallerCommittedDispatchV1 {
                execution_nonce_id: fixture.reservation.nonce_id().clone(),
                budget_hold_id: op.budget_hold_id().ok_or("missing hold")?.clone(),
                dispatch_commit: op.dispatch_commit().ok_or("missing dispatch")?.clone(),
                frozen_context_digest: frame.digest().clone(),
            },
            not_before_unix_ms: now_ms(),
            expires_at_unix_ms: deadline,
        },
        snapshot,
    )?;
    let claim = authorization.verify_for_claim(snapshot, executor, &invocation, now_ms())?;
    let report = SignedCallerDeliveryReportV1::sign(
        CallerDeliveryReportBodyV1 {
            schema: CALLER_DELIVERY_REPORT_SCHEMA.into(),
            authorization_digest: claim.digest().clone(),
            executor: executor.clone(),
            claim_id: AdmissionIdentifier::try_new("claim", "one-return")?,
            execution_started_at_unix_ms: now_ms(),
            completed_at_unix_ms: now_ms(),
            output: json!({"returned": true}),
            realized_cost: None,
        },
        signer,
    )?;
    Ok(CallerDeliveryEvidenceV1 {
        authorization,
        report,
    })
}

fn wire_return(
    fixture: &NonceFixture,
    evidence: CallerDeliveryEvidenceV1,
    receipt: FrozenSignerIdentityV1,
) -> TestResult<PersistedRawInvocationOutcomeV1> {
    let op = &fixture.operation;
    let commit = op.dispatch_commit().ok_or("missing dispatch")?;
    let attempt = op.provider_attempt().ok_or("missing attempt")?;
    let invocation = &evidence.authorization.authorization.invocation;
    let report = &evidence.report.report;
    let metadata = json!({
        "attribution": attribution(fixture),
        "receipt_context": {"request_id": op.binding().request_id()},
        "caller_delivery": {
            "schema": "chio.authenticated-caller-observation.v1",
            "report_digest": sha256_hex(&evidence.report.canonical_bytes()?),
            "authorization_digest": report.authorization_digest,
            "executor": report.executor, "claim_id": report.claim_id,
            "execution_started_at_unix_ms": report.execution_started_at_unix_ms,
            "completed_at_unix_ms": report.completed_at_unix_ms,
        }
    });
    let output = InvocationOutputV1::Value {
        value: report.output.clone(),
    };
    let guard = PreInvocationGuardOutput::default();
    let elapsed = report.completed_at_unix_ms - report.execution_started_at_unix_ms;
    let observation = json!({
        "schema": "chio.local-tool-return-evidence.v1",
        "operation_id": op.binding().operation_id(), "provider_attempt": attempt,
        "matched_grant_index": 0, "elapsed_millis": elapsed, "stream_limits": LIMITS,
        "output": output, "reported_cost": null,
        "receipt_metadata_snapshot": metadata, "pre_invocation_guard_output": guard,
    });
    Ok(PersistedRawInvocationOutcomeV1 {
        schema: RAW_INVOCATION_OUTCOME_SCHEMA.into(),
        operation_id: op.binding().operation_id().clone(),
        request_id: op.binding().request_id().clone(),
        dispatch_operation_version: commit.committed_version,
        dispatch_fence: commit.store_fence.owner_epoch,
        tool_server: invocation.server_id.clone(),
        tool_name: invocation.tool_name.clone(),
        provider_attempt: attempt.clone(),
        transport_terminal_evidence_digest: AdmissionDigest::try_new(
            "observation",
            sha256_hex(&canonical_json_bytes(&observation)?),
        )?,
        matched_grant_index: 0,
        elapsed_millis: elapsed,
        stream_limits: LIMITS,
        output,
        reported_cost: None,
        receipt_metadata_snapshot: Some(metadata),
        pre_invocation_guard_output: guard,
        request_canonical_json: String::from_utf8(canonical_json_bytes(
            fixture.original.request_for_revalidation(),
        )?)?,
        security_invocation_context: None,
        federation_context_json: None,
        security_release_required: false,
        receipt_signing_identity: receipt,
        caller_delivery_evidence: Some(Box::new(evidence)),
        original_security_dispatch_binding: None,
    })
}

// Build the public wire record as a sender would. The store must decode and
// verify it independently. The detached non-caller fixture cannot mint this.
fn wire_record(
    fixture: &NonceFixture,
    wire: &PersistedRawInvocationOutcomeV1,
) -> TestResult<ToolOutcomeRecordV1> {
    let bytes = canonical_json_bytes(wire)?;
    let digest = sha256_hex(&bytes);
    let mut record = json!({
        "operation_id": wire.operation_id,
        "request_id": wire.request_id,
        "dispatch_operation_version": wire.dispatch_operation_version,
        "dispatch_fence": wire.dispatch_fence,
        "dispatch_commit": fixture.operation.dispatch_commit().ok_or("missing dispatch")?,
        "tool_server": wire.tool_server,
        "tool_name": wire.tool_name,
        "provider_attempt": wire.provider_attempt,
        "transport_terminal_evidence_digest": wire.transport_terminal_evidence_digest,
        "raw_output": {"digest": digest, "uri": format!("sha256:{digest}")},
        "raw_output_size_bytes": bytes.len(),
        "reported_cost": wire.reported_cost,
    });
    let identity = json!({"domain": "chio.tool-outcome.identity.v1", "value": record});
    let lifecycle = json!({
        "outcome_id": sha256_hex(&canonical_json_bytes(&identity)?),
        "disposition": ResolvedToolOutcomeV1::Returned,
        "recording_fence": fixture.fixture.fence,
        "recorded_at_unix_ms": now_ms(),
        "version": 1,
    });
    let commitment = json!({"domain": "chio.tool-outcome.lifecycle.v1", "value": lifecycle});
    record["schema"] = TOOL_OUTCOME_SCHEMA.into();
    record["lifecycle_digest"] = sha256_hex(&canonical_json_bytes(&commitment)?).into();
    record
        .as_object_mut()
        .ok_or("record")?
        .extend(lifecycle.as_object().ok_or("lifecycle")?.clone());
    Ok(ToolOutcomeRecordV1::from_persisted(
        serde_json::from_value(record)?,
    )?)
}

fn check_readback(
    fixture: &NonceFixture,
    frame: &AdmissionCallerDispatchContextV1,
    wire: &PersistedRawInvocationOutcomeV1,
    record: &ToolOutcomeRecordV1,
) -> TestResult {
    let store = &fixture.fixture.store;
    let fence = &fixture.fixture.fence;
    let op_id = fixture.operation.binding().operation_id();
    let (selected, request) = store
        .load_retained_tool_request_by_execution_nonce(
            fixture.reservation.nonce_id(),
            fence,
            now_ms(),
        )?
        .ok_or("original nonce lost its request")?;
    assert_eq!(selected, fixture.operation);
    assert_eq!(
        request.canonical_bytes(),
        fixture.original.canonical_bytes()
    );
    let nonce = store
        .load_execution_nonce_reservation(op_id, fence, now_ms())?
        .ok_or("missing original nonce")?;
    assert_eq!(
        nonce.canonical_bytes(),
        fixture.reservation.canonical_bytes()
    );
    assert_eq!(
        nonce.issuer().as_bytes(),
        fixture.originals.dispatch.public_key().as_bytes()
    );
    assert_eq!(load(fixture)?.canonical_bytes(), frame.canonical_bytes());
    let outcomes = fixture.fixture.authority.tool_outcome_store();
    assert_eq!(outcomes.lookup_by_operation(op_id)?.as_ref(), Some(record));
    let raw = outcomes
        .load_raw_invocation_by_operation(op_id)?
        .ok_or("missing return")?;
    assert_eq!(&raw.to_persisted(), wire);
    let stored: Vec<u8> = store.connection()?.query_row(
        "SELECT canonical_bytes FROM tool_outcome_blobs WHERE digest = ?1",
        [record.raw_output_digest().as_str()],
        |row| row.get(0),
    )?;
    assert_eq!(stored, canonical_json_bytes(wire)?);
    assert_eq!(stored, raw.canonical_blob()?.bytes());
    assert_eq!(sha256_hex(&stored), record.raw_output_digest().as_str());
    assert!(RawInvocationOutcomeV1::decode_compaction_candidate(&stored)?.is_none());
    assert_eq!(lifecycle::state(fixture)?, ("captured".into(), 2, 1));
    Ok(())
}

fn require_independent_enrollment(fixture: &NonceFixture) -> TestResult {
    // Keep both original slots and all bytes intact. Withhold only the
    // pre-begin binding, then restore that exact in-memory registration.
    let bindings = &fixture.originals.bindings;
    let enrollment = bindings
        .lock()
        .map_err(|_| "lost registration")?
        .pop()
        .ok_or("missing registration")?;
    assert_eq!(&enrollment, fixture.operation.binding());
    let read = fixture
        .fixture
        .authority
        .tool_outcome_store()
        .load_raw_invocation_by_operation(enrollment.operation_id());
    bindings
        .lock()
        .map_err(|_| "lost registration")?
        .push(enrollment);
    assert!(matches!(read, Err(ToolOutcomeStoreError::Fenced)));
    Ok(())
}

#[test]
fn signed_caller_return_reopens_with_original_history_and_survives_maintenance() -> TestResult {
    let worker = Arc::new(Keypair::generate());
    let executor = CallerExecutorIdentityV1 {
        executor_id: AdmissionIdentifier::try_new("executor", "original-worker")?,
        public_key: worker.public_key(),
        key_epoch: 1,
    };
    let signer = RoleSigner::new(AuthorityRole::Subject, worker);
    let mut fixture = prepared_caller(&executor)?;
    let receipt = fixture
        .originals
        .snapshot
        .authorities()
        .freeze(AuthorityRole::Receipt)?;
    assert_eq!(receipt.key_id(), fixture.originals.signer.public_key().id());
    assert_ne!(receipt.key_id(), fixture.originals.snapshot.dispatch_id());
    let deadline = u64::try_from(fixture.reservation.signed_nonce().expires_at())?.min(
        fixture
            .original
            .request_for_revalidation()
            .capability
            .expires_at,
    ) * 1_000;
    let frame = return_frame(&fixture, receipt, deadline)?;
    capture(&mut fixture, &frame)?;
    let evidence = sign_delivery(&fixture, &frame, &executor, &signer, deadline)?;
    let wire = wire_return(&fixture, evidence, receipt)?;
    assert!(RawInvocationOutcomeV1::from_persisted(wire.clone()).is_err());
    let record = wire_record(&fixture, &wire)?;
    let committed = fixture.operation.clone();
    let old_fence = fixture.fixture.fence.clone();
    let claimant = execution_nonce_coordinator_id(fixture.originals.snapshot.dispatch_key())?;
    let lease = fixture.fixture.store.claim_recovery(
        committed.binding().operation_id(),
        committed.version(),
        &claimant,
        now_ms(),
        now_ms() + 60_000,
        &old_fence,
    )?;
    assert_eq!(lease.claimant_id(), &claimant);
    assert_eq!(lease.store_fence(), &old_fence);
    {
        let outcomes = fixture.fixture.authority.tool_outcome_store();
        let submit = || {
            outcomes.record_caller_returned_from_wire(
                &committed,
                &lease,
                &wire,
                &record,
                &old_fence,
                now_ms(),
            )
        };
        fixture.originals.fresh.store(false, Ordering::SeqCst);
        assert!(matches!(submit(), Err(ToolOutcomeStoreError::Fenced)));
        assert!(outcomes
            .lookup_by_operation(record.operation_id())?
            .is_none());
        assert_eq!(
            fixture
                .fixture
                .store
                .load_by_operation_id(record.operation_id())?
                .as_ref(),
            Some(&committed)
        );
        fixture.originals.fresh.store(true, Ordering::SeqCst);
        let inserted = submit()?;
        assert!(matches!(
            inserted,
            ToolOutcomeInsertResultV1::Inserted { .. }
        ));
        assert_eq!(inserted.outcome(), &record);
        fixture.operation = inserted.operation().clone();
        assert_eq!(
            fixture.operation.state(),
            AdmissionOperationState::Finalizing
        );
        assert_eq!(
            fixture.operation.tool_outcome_id(),
            Some(record.outcome_id())
        );
        fixture.originals.fresh.store(false, Ordering::SeqCst);
        let replay = submit()?;
        assert!(matches!(
            replay,
            ToolOutcomeInsertResultV1::ExactReplay { .. }
        ));
        assert_eq!(replay.operation(), &fixture.operation);
        assert_eq!(replay.outcome(), &record);
    }
    let finalizing = fixture.operation.clone();
    check_readback(&fixture, &frame, &wire, &record)?;
    // A restart must authenticate the historical capture even when neither
    // the signed nonce nor the original coordinator lease can be used again.
    let expires = u64::try_from(fixture.reservation.signed_nonce().expires_at())?;
    drop(fixture.fixture._clock.take());
    fixture.fixture._clock = Some(chio_test_support::clock::scope_unix_secs(
        expires.max(lease.expires_at_unix_ms() / 1_000) + 1,
    ));
    let fixture = lifecycle::reopen(fixture)?;
    assert!(now_ms() > lease.expires_at_unix_ms());
    assert!(now_ms() / 1_000 > expires);
    assert_ne!(fixture.fixture.fence, old_fence);
    assert_eq!(fixture.operation, finalizing);
    assert!(matches!(
        fixture.fixture.store.load_caller_dispatch_context(
            record.operation_id(),
            &old_fence,
            now_ms()
        ),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    require_independent_enrollment(&fixture)?;
    check_readback(&fixture, &frame, &wire, &record)?;
    {
        // A finalizing owner is live. Exercise the actual bounded maintenance
        // page and its cursor without fabricating a completed receipt.
        let outcomes = fixture.fixture.authority.tool_outcome_store();
        let page = outcomes.compact_retained_invocation_blobs_page(
            now_ms(),
            &fixture.fixture.fence,
            now_ms(),
            None,
            1,
        )?;
        assert_eq!(
            (page.inspected, page.retained_live, page.compacted),
            (1, 1, 0)
        );
        assert_eq!(page.next_digest.as_ref(), Some(record.raw_output_digest()));
        let end = outcomes.compact_retained_invocation_blobs_page(
            now_ms(),
            &fixture.fixture.fence,
            now_ms(),
            page.next_digest.as_ref(),
            1,
        )?;
        assert_eq!(
            (end.inspected, end.compacted, end.next_digest),
            (0, 0, None)
        );
    }
    let fixture = lifecycle::reopen(fixture)?;
    assert_eq!(fixture.operation, finalizing);
    check_readback(&fixture, &frame, &wire, &record)
}
