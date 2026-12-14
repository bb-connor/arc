use super::*;

#[test]
fn caller_report_outcome_requires_delivery_evidence() {
    let operation = committed_operation("caller-report-evidence");
    let mut persisted = raw_for(&operation, json!({"returned": true})).to_persisted();
    persisted.provider_attempt.transport_id = "caller-report:executor-1".to_owned();
    assert_eq!(
        RawInvocationOutcomeV1::from_persisted(persisted),
        Err(ToolOutcomeError::Binding("raw.caller_delivery_evidence"))
    );
}

#[test]
fn checked_noncaller_blob_preserves_the_wire_record() -> Result<(), Box<dyn std::error::Error>> {
    let operation = committed_operation("noncaller-blob-identity");
    let raw = raw_for(&operation, json!({"returned": true}));
    let blob = raw.canonical_blob()?;
    let restored = blob.decode()?;
    assert_eq!(restored.canonical_blob()?, blob);
    assert_eq!(
        canonical_json_bytes(&restored.to_persisted())?,
        blob.bytes()
    );
    assert_eq!(
        RawInvocationOutcomeV1::from_canonical_bytes(blob.bytes())?,
        raw
    );
    Ok(())
}

#[test]
fn noncaller_outcome_refuses_caller_delivery_evidence() -> Result<(), Box<dyn std::error::Error>> {
    use crate::caller_delivery::{
        CallerCommittedDispatchV1, CallerDeliveryEvidenceV1, CallerDeliveryReportBodyV1,
        CallerDispatchAuthorizationBodyV1, CallerExecutorIdentityV1, CallerInvocationBindingV1,
        SignedCallerDeliveryReportV1, SignedCallerDispatchAuthorizationV1,
        CALLER_DELIVERY_REPORT_SCHEMA, CALLER_DISPATCH_AUTHORIZATION_SCHEMA,
    };
    use crate::kernel::authorities::{
        AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
    };
    use chio_core_types::crypto::KeySet;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    let operation = committed_operation("noncaller-delivery-evidence");
    let mut persisted = raw_for(&operation, json!({"returned": true})).to_persisted();
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(
                AuthorityRole::Receipt,
                Arc::new(Keypair::from_seed(&[43; 32])),
            ),
            dispatch: RoleSigner::new(
                AuthorityRole::Dispatch,
                Arc::new(Keypair::from_seed(&[41; 32])),
            ),
            capability: RoleSigner::new(
                AuthorityRole::Capability,
                Arc::new(Keypair::from_seed(&[44; 32])),
            ),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    let snapshot =
        KernelAuthoritySnapshot::new(Arc::new(authorities), &BTreeMap::new(), &KeySet::default())?;
    let executor_key = Arc::new(Keypair::from_seed(&[42; 32]));
    let executor = CallerExecutorIdentityV1 {
        executor_id: id("caller-worker"),
        public_key: executor_key.public_key(),
        key_epoch: 7,
    };
    let executor_signer = RoleSigner::new(AuthorityRole::Subject, executor_key);
    let mut dispatch_commit = operation
        .dispatch_commit()
        .ok_or("missing dispatch commit")?
        .clone();
    dispatch_commit
        .provider_attempt
        .as_mut()
        .ok_or("missing provider attempt")?
        .transport_id = "caller-report:server".into();
    let invocation = CallerInvocationBindingV1 {
        operation_id: operation.binding().operation_id().clone(),
        request_id: operation.binding().request_id().clone(),
        request_binding_hash: operation.binding().request_binding_hash().clone(),
        capability_id: id("capability"),
        capability_digest: admission_digest("capability"),
        server_id: id("server"),
        tool_name: id("tool"),
        parameters_digest: admission_digest("parameters"),
    };
    let authorization = SignedCallerDispatchAuthorizationV1::sign(
        CallerDispatchAuthorizationBodyV1 {
            schema: CALLER_DISPATCH_AUTHORIZATION_SCHEMA.into(),
            signer: snapshot.dispatch_id(),
            executor: executor.clone(),
            invocation: invocation.clone(),
            committed: CallerCommittedDispatchV1 {
                execution_nonce_id: id("nonce"),
                budget_hold_id: id("hold"),
                dispatch_commit,
                frozen_context_digest: admission_digest("context"),
            },
            not_before_unix_ms: 1_000,
            expires_at_unix_ms: 2_000,
        },
        &snapshot,
    )?;
    let authorization_digest =
        authorization.verify_historical(&snapshot, &executor, &invocation)?;
    let report = SignedCallerDeliveryReportV1::sign(
        CallerDeliveryReportBodyV1 {
            schema: CALLER_DELIVERY_REPORT_SCHEMA.into(),
            authorization_digest,
            executor: executor.clone(),
            claim_id: id("claim"),
            execution_started_at_unix_ms: 1_100,
            completed_at_unix_ms: 1_200,
            output: json!({"returned": true}),
            realized_cost: None,
        },
        &executor_signer,
    )?;
    // The signed pair is genuine even though this return uses a noncaller transport.
    report.verify(&authorization, &snapshot, &executor, &invocation)?;
    persisted.caller_delivery_evidence = Some(Box::new(CallerDeliveryEvidenceV1 {
        authorization,
        report,
    }));
    assert_eq!(
        RawInvocationOutcomeV1::from_persisted(persisted),
        Err(ToolOutcomeError::Binding("raw.caller_delivery_evidence"))
    );
    Ok(())
}

#[path = "caller_delivery/ordinary.rs"]
mod ordinary;
