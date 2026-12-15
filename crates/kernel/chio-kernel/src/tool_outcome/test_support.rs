#![allow(
    clippy::panic,
    reason = "This feature-gated test support deliberately rejects malformed fixture identifiers."
)]

use chio_core::capability::scope::{ChioScope, MonetaryAmount};
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_core::sha256_hex;
use serde_json::{json, Value};

use super::*;

fn identifier(value: &str) -> AdmissionIdentifier {
    AdmissionIdentifier::try_new("tool_outcome_test_identifier", value)
        .unwrap_or_else(|error| panic!("invalid tool outcome test identifier: {error}"))
}

fn digest(value: &str) -> AdmissionDigest {
    AdmissionDigest::try_new("tool_outcome_test_digest", sha256_hex(value.as_bytes()))
        .unwrap_or_else(|error| panic!("invalid tool outcome test digest: {error}"))
}

/// One signed fixture capability per id. Signatures are hedged, so signing
/// again would change every digest that covers the request.
pub fn fixture_capability(capability_id: &str) -> chio_core::error::Result<CapabilityToken> {
    static SIGNED: std::sync::Mutex<std::collections::BTreeMap<String, CapabilityToken>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    let mut signed = SIGNED.lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(capability) = signed.get(capability_id) {
        return Ok(capability.clone());
    }
    let issuer = Keypair::from_seed(&[0x71; 32]);
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: capability_id.to_owned(),
            issuer: issuer.public_key().id(),
            subject: Keypair::from_seed(&[0x74; 32]).public_key().id(),
            scope: ChioScope::default(),
            issued_at: 1,
            expires_at: 2,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, std::sync::Arc::new(issuer)),
    )?;
    signed.insert(capability_id.to_owned(), capability.clone());
    Ok(capability)
}

pub fn returned_value(
    operation: &AdmissionOperationV1,
    recording_fence: StoreMutationFence,
    recorded_at_unix_ms: u64,
    value: Value,
    reported_cost: Option<MonetaryAmount>,
) -> Result<(CanonicalInvocationBlobV1, ToolOutcomeRecordV1), ToolOutcomeError> {
    let commit = operation
        .dispatch_commit()
        .ok_or(ToolOutcomeError::Binding("test_support.dispatch_commit"))?;
    let provider_attempt = operation
        .provider_attempt()
        .cloned()
        .ok_or(ToolOutcomeError::Binding("test_support.provider_attempt"))?;
    let capability = fixture_capability(operation.binding().capability_id().as_str())
        .map_err(|error| ToolOutcomeError::Canonical(error.to_string()))?;
    let request: ToolCallRequest = serde_json::from_value(json!({
        "request_id": operation.binding().request_id(),
        "capability": capability,
        "agent_id": capability.subject.to_hex(),
        "arguments": {},
        "server_id": "tool-outcome-test-server",
        "tool_name": "tool-outcome-test-tool",
    }))
    .map_err(|error| ToolOutcomeError::Canonical(error.to_string()))?;
    let raw = RawInvocationOutcomeV1::from_committed_dispatch(
        operation,
        commit,
        identifier("tool-outcome-test-server"),
        identifier("tool-outcome-test-tool"),
        provider_attempt,
        digest("transport-terminal"),
        0,
        7,
        InvocationStreamLimitsV1 {
            max_total_bytes: 1024,
            max_chunks: 16,
            max_duration_secs: 30,
        },
        InvocationOutputV1::Value { value },
        reported_cost,
        None,
        crate::kernel::PreInvocationGuardOutput::default(),
        RawInvocationContext {
            request: &request,
            security_invocation_context: None,
            federation_context_json: None,
            security_release_required: false,
            receipt_signing_identity: FrozenSignerIdentityV1::receipt_for_test(
                &Keypair::from_seed(&[0x72; 32]).public_key(),
            ),
            caller_delivery_evidence: None,
            original_security_dispatch_binding: None,
        },
    )?;
    let blob = raw.canonical_blob()?;
    let outcome = ToolOutcomeRecordV1::record_tool_returned(
        operation,
        &raw,
        &blob,
        recording_fence,
        recorded_at_unix_ms,
    )?;
    Ok((blob, outcome))
}

/// Construct record data for a canonical adversarial candidate. Physical
/// mutation still requires its original captured operation and real lease.
pub fn record_returned_blob(
    operation: &AdmissionOperationV1,
    blob: &CanonicalInvocationBlobV1,
    recording_fence: StoreMutationFence,
    recorded_at_unix_ms: u64,
) -> Result<ToolOutcomeRecordV1, ToolOutcomeError> {
    let raw = RawInvocationOutcomeV1::from_canonical_bytes(blob.bytes())?;
    ToolOutcomeRecordV1::record_tool_returned(
        operation,
        &raw,
        blob,
        recording_fence,
        recorded_at_unix_ms,
    )
}

/// Exact fixture inputs, not native capture or release authority.
pub struct NativeReturnedValueContext<'a> {
    pub request: &'a ToolCallRequest,
    pub security_context: &'a crate::SecurityInvocationContext,
    pub ledger: &'a crate::admission_operation::NativeSecurityDispatchLedgerRecordV1,
    pub receipt_signing_public_key: chio_core::PublicKey,
}

/// Build native return data for physical journal tests. This bypasses connector
/// execution, not native capture, and is compiled only as test support.
pub fn native_returned_value(
    operation: &AdmissionOperationV1,
    recording_fence: StoreMutationFence,
    recorded_at_unix_ms: u64,
    input: NativeReturnedValueContext<'_>,
    value: Value,
) -> Result<(CanonicalInvocationBlobV1, ToolOutcomeRecordV1), ToolOutcomeError> {
    let NativeReturnedValueContext {
        request,
        security_context: context,
        ledger,
        receipt_signing_public_key,
    } = input;
    let live =
        crate::admission_operation::NativeSecurityDispatchRequestBindingV1::from_live_request(
            request, context,
        )
        .map_err(|error| ToolOutcomeError::Canonical(error.to_string()))?;
    let original = crate::admission_operation::NativeSecurityDispatchRequestBindingV1::from_ledger(
        ledger, context,
    )
    .map_err(|error| ToolOutcomeError::Canonical(error.to_string()))?;
    if live != original || operation.native_dispatch_ledger_digest() != Some(&ledger.record_digest)
    {
        return Err(ToolOutcomeError::Binding("test_support.original_dispatch"));
    }
    let original = OriginalSecurityDispatchBindingV1::from_ledger(ledger, context)?;
    let commit = operation
        .dispatch_commit()
        .ok_or(ToolOutcomeError::Binding("test_support.dispatch_commit"))?;
    let provider_attempt = operation
        .provider_attempt()
        .cloned()
        .ok_or(ToolOutcomeError::Binding("test_support.provider_attempt"))?;
    let raw = RawInvocationOutcomeV1::from_committed_dispatch(
        operation,
        commit,
        identifier(&request.server_id),
        identifier(&request.tool_name),
        provider_attempt,
        digest("transport-terminal"),
        0,
        7,
        InvocationStreamLimitsV1 {
            max_total_bytes: 1024,
            max_chunks: 16,
            max_duration_secs: 30,
        },
        InvocationOutputV1::Value { value },
        None,
        None,
        crate::kernel::PreInvocationGuardOutput::default(),
        RawInvocationContext {
            request,
            security_invocation_context: Some(context.clone()),
            federation_context_json: None,
            security_release_required: true,
            receipt_signing_identity: FrozenSignerIdentityV1::receipt_for_test(
                &receipt_signing_public_key,
            ),
            caller_delivery_evidence: None,
            original_security_dispatch_binding: Some(Box::new(original)),
        },
    )?;
    let blob = raw.canonical_blob()?;
    let outcome = ToolOutcomeRecordV1::record_tool_returned(
        operation,
        &raw,
        &blob,
        recording_fence,
        recorded_at_unix_ms,
    )?;
    Ok((blob, outcome))
}

/// Inspect resolved test artifacts through the real payload binding validator.
/// This constructs no lifecycle owner, release acknowledgement or execution
/// permit. The borrowed context cannot escape the callback.
pub fn with_security_release_output<T>(
    operation: &AdmissionOperationV1,
    raw: &RawInvocationOutcomeV1,
    outcome: &ToolOutcomeRecordV1,
    evaluation: &PostReturnEvaluationRecordV1,
    output: &crate::ToolCallOutput,
    inspect: impl FnOnce(&DurableSecurityReleaseContext<'_>) -> T,
) -> Result<T, ToolOutcomeError> {
    let preimage = crate::receipt_support::receipt_content_for_output(Some(output), None)
        .map_err(|_| ToolOutcomeError::Binding("test_support.output"))?
        .canonical_content;
    SecurityReleaseArtifacts {
        operation,
        raw,
        outcome,
        evaluation,
        output,
        resolved_output: &preimage,
    }
    .inspect_for_test(inspect)
}

pub fn prepared_evaluation(
    operation: &AdmissionOperationV1,
    outcome: &ToolOutcomeRecordV1,
    trusted_time_unix_ms: u64,
) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeError> {
    PostReturnEvaluationRecordV1::prepare(
        operation,
        outcome,
        vec![
            FrozenEvaluationStepV1 {
                phase: EvaluationPhaseV1::OutputGuard,
                position: 0,
                component_id: identifier("test-output-guard"),
                component_version: identifier("1.0.0"),
                implementation_digest: digest("test-output-guard-implementation"),
                mode: EvaluationModeV1::Pure,
            },
            FrozenEvaluationStepV1 {
                phase: EvaluationPhaseV1::Pricing,
                position: 0,
                component_id: identifier("test-pricing-policy"),
                component_version: identifier("1.0.0"),
                implementation_digest: digest("test-pricing-policy-implementation"),
                mode: EvaluationModeV1::ExternalStateful {
                    call_id: identifier("test-pricing-call"),
                },
            },
        ],
        trusted_time_unix_ms,
        PostReturnNormalizedRequestContextV1::from_verified_normalization(json!({
            "request": "normalized"
        }))?,
    )
}

pub fn prepared_pure_evaluation(
    operation: &AdmissionOperationV1,
    outcome: &ToolOutcomeRecordV1,
    trusted_time_unix_ms: u64,
) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeError> {
    let mut steps = prepared_evaluation(operation, outcome, trusted_time_unix_ms)?.frozen_steps;
    for step in &mut steps {
        step.mode = EvaluationModeV1::Pure;
    }
    PostReturnEvaluationRecordV1::prepare(
        operation,
        outcome,
        steps,
        trusted_time_unix_ms,
        PostReturnNormalizedRequestContextV1::from_verified_normalization(json!({
            "request": "normalized"
        }))?,
    )
}

pub fn record_pure_step(
    evaluation: &PostReturnEvaluationRecordV1,
) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeError> {
    evaluation.transition(
        evaluation.version(),
        PostReturnEvaluationTransitionV1::RecordStepResult(EvaluationStepResultV1::pure(
            0,
            evaluation.exact_inputs_digest.clone(),
            digest("test-output-guard-result"),
        )),
    )
}

pub fn record_external_step(
    evaluation: &PostReturnEvaluationRecordV1,
    authenticated_at_unix_ms: u64,
) -> Result<PostReturnEvaluationRecordV1, ToolOutcomeError> {
    let step = evaluation
        .frozen_steps
        .get(1)
        .ok_or(ToolOutcomeError::Invalid("test_support.pricing_step"))?;
    let dependency = evaluation
        .step_results
        .last()
        .ok_or(ToolOutcomeError::Invalid("test_support.guard_result"))?
        .result_digest
        .clone();
    let external = ExternalEvaluationResultRefV1::new(
        1,
        step,
        digest("test-pricing-result"),
        identifier("test-pricing-verifier"),
        1,
        authenticated_at_unix_ms,
    )?;
    evaluation.transition(
        evaluation.version(),
        PostReturnEvaluationTransitionV1::RecordStepResult(EvaluationStepResultV1::external(
            dependency, external,
        )),
    )
}

pub fn resolve(
    outcome: &ToolOutcomeRecordV1,
    evaluation: &PostReturnEvaluationRecordV1,
    settlement_disposition: SettlementDispositionV1,
) -> Result<(PostReturnEvaluationRecordV1, ToolOutcomeRecordV1), ToolOutcomeError> {
    let (terminal_evaluation, terminal_outcome, _) =
        resolve_with_blob(outcome, evaluation, settlement_disposition)?;
    Ok((terminal_evaluation, terminal_outcome))
}

pub fn resolve_with_blob(
    outcome: &ToolOutcomeRecordV1,
    evaluation: &PostReturnEvaluationRecordV1,
    settlement_disposition: SettlementDispositionV1,
) -> Result<
    (
        PostReturnEvaluationRecordV1,
        ToolOutcomeRecordV1,
        CanonicalResolvedOutputBlobV1,
    ),
    ToolOutcomeError,
> {
    resolve_output_with_blob(
        outcome,
        evaluation,
        settlement_disposition,
        &crate::ToolCallOutput::Value(json!({"allowed": true})),
    )
}

pub fn resolve_output_with_blob(
    outcome: &ToolOutcomeRecordV1,
    evaluation: &PostReturnEvaluationRecordV1,
    settlement_disposition: SettlementDispositionV1,
    output: &crate::ToolCallOutput,
) -> Result<
    (
        PostReturnEvaluationRecordV1,
        ToolOutcomeRecordV1,
        CanonicalResolvedOutputBlobV1,
    ),
    ToolOutcomeError,
> {
    let content = crate::receipt_support::receipt_content_for_output(Some(output), None)
        .map_err(|_| ToolOutcomeError::Binding("test_support.output"))?;
    let (resolution, blob) = PostReturnResolutionV1::from_signing_preimage(
        evaluation,
        content.canonical_content,
        digest("test-output-guard-decision"),
        digest("test-pricing-verdict"),
        settlement_disposition,
    )?;
    let terminal_evaluation = evaluation.transition(
        evaluation.version(),
        PostReturnEvaluationTransitionV1::Resolve(resolution),
    )?;
    let terminal_outcome = outcome.transition(
        outcome.version(),
        ToolOutcomeTransitionV1::Resolve(terminal_evaluation.terminal_evidence()?),
    )?;
    Ok((terminal_evaluation, terminal_outcome, blob))
}
