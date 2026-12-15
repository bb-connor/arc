use chio_core_types::crypto::AuthorityRole;
use chio_kernel_core::VerifiedCapability;
use serde::Serialize;

use super::finding_caller::BoundFindingCaller;
use super::*;
use crate::admission_operation::{AdmissionAuthorityUse, OriginalAdmissionAuthority};
use crate::finding_denial::{record_finding_denial, FindingDenial};
#[cfg(feature = "finding-market")]
use crate::finding_pool::FindingPoolDelivery;
use crate::finding_purchase::PurchaseSubjectUse;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::construction::federation::FederationAuthority;
use crate::kernel::delivery_contract;
#[path = "terminal/publication_release.rs"]
mod publication_release;
use publication_release::TerminalPublicationInput;
#[path = "terminal/memory_write.rs"]
mod memory_write;
#[path = "terminal/record_return.rs"]
mod record_return;

#[path = "terminal_payment.rs"]
mod payment;
use payment::DurablePaymentSettlementInput;

#[path = "terminal/payment_pricing.rs"]
mod payment_pricing;
use payment_pricing::{DurablePaymentDispositionInput, DurablePaymentPricing};
#[path = "terminal/resolved_snapshot.rs"]
mod resolved_snapshot;
use resolved_snapshot::DurableTerminalSnapshot;

#[path = "terminal/evaluation_contract.rs"]
mod evaluation_contract;

#[path = "terminal/compacted_replay.rs"]
mod compacted_replay;
#[path = "terminal/financial_receipt.rs"]
mod financial_receipt;
#[path = "terminal/signing.rs"]
mod signing;
pub(in crate::kernel) use signing::DurableTerminalAttempt;
use signing::TerminalEvidence;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DurableReturnOrigin {
    Observed,
    Retained,
}

pub(crate) struct DurableToolReturn {
    origin: DurableReturnOrigin,
    raw: RawInvocationOutcomeV1,
    outcome: ToolOutcomeRecordV1,
}

enum RetainedDurableToolReturn {
    Present(Box<DurableToolReturn>),
    Compacted {
        outcome: Box<ToolOutcomeRecordV1>,
        digest: AdmissionDigest,
        size_bytes: u64,
    },
}

impl DurableToolReturn {
    pub(super) fn caller_report_digest(&self) -> Option<&str> {
        self.raw
            .receipt_metadata_snapshot()?
            .get("caller_delivery")?
            .get("report_digest")?
            .as_str()
    }
    pub(super) fn recovery_request(&self) -> Result<ToolCallRequest, ToolOutcomeError> {
        self.raw.recovery_request()
    }
}

pub(crate) struct DurableToolReturnInput<'a> {
    pub(crate) request: &'a ToolCallRequest,
    pub(crate) output: &'a ToolServerOutput,
    pub(crate) reported_cost: Option<ToolInvocationCost>,
    pub(crate) context: &'a DurableToolReturnContext,
    pub(crate) elapsed: Duration,
    pub(crate) trusted_now_unix_ms: u64,
}

#[derive(Serialize)]
struct LocalToolReturnEvidence<'a> {
    schema: &'static str,
    operation_id: &'a str,
    provider_attempt: &'a ProviderAttemptBindingV1,
    matched_grant_index: u64,
    elapsed_millis: u64,
    stream_limits: InvocationStreamLimitsV1,
    output: &'a InvocationOutputV1,
    reported_cost: &'a Option<ToolInvocationCost>,
    receipt_metadata_snapshot: &'a Option<serde_json::Value>,
    pre_invocation_guard_output: &'a crate::kernel::PreInvocationGuardOutput,
}

#[derive(Serialize)]
struct KernelPostReturnContext<'a> {
    schema: &'static str,
    request_binding_hash: &'a str,
    matched_grant_index: usize,
    elapsed_millis: u64,
    max_stream_total_bytes: u64,
    max_stream_chunks: u64,
    max_stream_duration_secs: u64,
}

#[derive(Serialize)]
struct KernelOutputMaterialization<'a> {
    schema: &'static str,
    content_hash: &'a str,
    incomplete_reason: Option<&'a str>,
}

struct DurableEvaluatedOutput {
    output: ToolCallOutput,
    incomplete_reason: Option<String>,
    post_invocation_metadata: Option<serde_json::Value>,
    post_invocation_evidence: Vec<chio_core::receipt::metadata::GuardEvidence>,
    step_result_digests: Vec<AdmissionDigest>,
}

#[derive(Serialize)]
struct KernelOutputGuardDecision<'a> {
    schema: &'static str,
    resolved_output_digest: &'a str,
    decision: &'a Decision,
}

#[derive(Serialize)]
struct KernelPricingVerdict<'a> {
    schema: &'static str,
    disposition: &'a SettlementDispositionV1,
}

struct CompletedDurableReceiptExpectation<'a> {
    original: &'a OriginalAdmissionAuthority,
    verified: &'a VerifiedCapability,
    content_hash: &'a str,
    non_admission_metadata: Option<serde_json::Value>,
    decision: &'a Decision,
    post_invocation_evidence: &'a [chio_core::receipt::metadata::GuardEvidence],
}

impl DurableAdmissionRuntime {
    // The caller retains the original snapshot and full verification. Stored
    // request and outcome fields can corroborate them but never supply keys.
    pub(super) fn terminal_authority(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        verified: &VerifiedCapability,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, KernelError> {
        let binding = admission.operation.binding();
        let original = self.original_authority(binding, usage)?;
        let retained = admission
            .original_retained_request()
            .ok_or_else(Self::authority_mismatch)?;
        retained
            .validate_binding(binding)
            .map_err(durable_store_error)?;
        retained
            .validate_request_material(request)
            .map_err(durable_store_error)?;
        if !verified.matches_verified_token_body(&retained.request_for_revalidation().capability)
            || !verified.matches_verified_token_body(&request.capability)
            || !retained
                .frozen_receipt_signing_identity()
                .matches_receipt_key(original.receipt_key())
            || original.dispatch_key() != snapshot.dispatch_key()
            || original.dispatch_key().as_bytes() != snapshot.dispatch_key().as_bytes()
            || !snapshot.authorities().slot_keys().any(|(role, key)| {
                role == AuthorityRole::Receipt
                    && key == original.receipt_key()
                    && key.as_bytes() == original.receipt_key().as_bytes()
            })
        {
            return Err(Self::authority_mismatch());
        }
        Ok(original)
    }

    // Recheck before mutations after callbacks, outside the mutation lock.
    // Historical verification by itself never authorizes publication.
    pub(super) fn fresh_terminal_authority(
        &self,
        admission: &DurableToolAdmission,
        original: &OriginalAdmissionAuthority,
    ) -> Result<OriginalAdmissionAuthority, KernelError> {
        let fresh =
            self.original_authority(admission.operation.binding(), AdmissionAuthorityUse::Fresh)?;
        if fresh.receipt_key() != original.receipt_key()
            || fresh.receipt_key().as_bytes() != original.receipt_key().as_bytes()
            || fresh.dispatch_key() != original.dispatch_key()
            || fresh.dispatch_key().as_bytes() != original.dispatch_key().as_bytes()
        {
            return Err(Self::authority_mismatch());
        }
        Ok(fresh)
    }
}

const DELIVERY_MISMATCH_REDACTION_DOMAIN: &[u8] = b"chio.delivery-mismatch.redacted.v1\0";

#[path = "terminal/receipt_content.rs"]
mod receipt_content;
use receipt_content::receipt_visible_delivery_content;

fn record_terminal_finding_denial(
    metadata: Option<serde_json::Value>,
    denial: Option<&FindingDenial>,
) -> Option<serde_json::Value> {
    match denial {
        Some(denial) => record_finding_denial(metadata, denial.code()),
        None => metadata,
    }
}

impl ChioKernel {
    fn require_caller_output_release(
        &self,
        returned: &DurableToolReturn,
        request: &ToolCallRequest,
    ) -> Result<(), KernelError> {
        if self.is_emergency_stopped() {
            return Err(KernelError::OutputWithheld);
        }
        if returned.caller_report_digest().is_some() {
            self.check_revocation(&request.capability)?;
            #[cfg(feature = "delegation")]
            super::super::delegation::consult_revocation_view(
                &request.capability,
                self.revocation_view.as_ref(),
                self.trusted_now_millis()?,
            )?;
        }
        Ok(())
    }

    pub(super) fn load_durable_tool_return(
        &self,
        admission: &DurableToolAdmission,
    ) -> Result<DurableToolReturn, KernelError> {
        match self.load_retained_durable_tool_return(admission)? {
            RetainedDurableToolReturn::Present(tool_return) => Ok(*tool_return),
            RetainedDurableToolReturn::Compacted {
                digest, size_bytes, ..
            } => Err(durable_outcome_store_error(
                ToolOutcomeStoreError::Compacted {
                    raw_output_digest: digest,
                    raw_output_size_bytes: size_bytes,
                },
            )),
        }
    }

    fn load_retained_durable_tool_return(
        &self,
        admission: &DurableToolAdmission,
    ) -> Result<RetainedDurableToolReturn, KernelError> {
        let runtime = self.durable_runtime()?;
        let operation_id = admission.operation.binding().operation_id();
        let outcome = runtime
            .outcome_store
            .lookup_by_operation(operation_id)
            .map_err(durable_outcome_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission("recorded tool outcome disappeared".to_owned())
            })?;
        outcome
            .require_retained_attachment(&admission.operation)
            .map_err(tool_outcome_error)?;
        let raw = match runtime
            .outcome_store
            .load_raw_invocation_by_operation(operation_id)
        {
            Ok(Some(raw)) => raw,
            Ok(None) => {
                return Err(KernelError::DurableAdmission(
                    "raw tool return disappeared".into(),
                ))
            }
            Err(ToolOutcomeStoreError::Compacted {
                raw_output_digest,
                raw_output_size_bytes,
            }) => {
                outcome
                    .validate_compacted_metadata(
                        &admission.operation,
                        &raw_output_digest,
                        raw_output_size_bytes,
                    )
                    .map_err(tool_outcome_error)?;
                return Ok(RetainedDurableToolReturn::Compacted {
                    outcome: Box::new(outcome),
                    digest: raw_output_digest,
                    size_bytes: raw_output_size_bytes,
                });
            }
            Err(error) => return Err(durable_outcome_store_error(error)),
        };
        let blob = raw.canonical_blob().map_err(tool_outcome_error)?;
        outcome
            .validate_canonical_blob(&admission.operation, &blob)
            .map_err(tool_outcome_error)?;
        Ok(RetainedDurableToolReturn::Present(Box::new(
            DurableToolReturn {
                raw,
                outcome,
                origin: DurableReturnOrigin::Retained,
            },
        )))
    }

    fn terminal_tool_call_output(output: ToolServerOutput) -> (ToolCallOutput, Option<String>) {
        match output {
            ToolServerOutput::Value(value) => (ToolCallOutput::Value(value), None),
            ToolServerOutput::Stream(ToolServerStreamResult::Complete(stream)) => {
                (ToolCallOutput::Stream(stream), None)
            }
            ToolServerOutput::Stream(ToolServerStreamResult::Incomplete { stream, reason }) => {
                (ToolCallOutput::Stream(stream), Some(reason))
            }
        }
    }

    fn evaluate_durable_post_return_output(
        &self,
        request: &ToolCallRequest,
        raw: &RawInvocationOutcomeV1,
        matched_grant_index: usize,
        plan: &DurablePostReturnPlan,
    ) -> Result<DurableEvaluatedOutput, KernelError> {
        let materialized = self.apply_stream_limit_snapshot(
            invocation_output_to_server_output(raw.output()),
            Duration::from_millis(raw.elapsed_millis()),
            raw.stream_limits(),
        )?;
        let (materialized_output, materialized_incomplete_reason) =
            Self::terminal_tool_call_output(materialized.clone());
        let materialized_chunks = match (&materialized_output, &materialized_incomplete_reason) {
            (ToolCallOutput::Stream(stream), None) => Some(stream.chunk_count()),
            (ToolCallOutput::Value(_), _) => None,
            (ToolCallOutput::Stream(_), Some(_)) => None,
        };
        let materialized_content =
            receipt_content_for_output(Some(&materialized_output), materialized_chunks)?;
        let materialization_digest = admission_digest(
            "output_materialization_digest",
            &KernelOutputMaterialization {
                schema: "chio.kernel-output-materialization.v1",
                content_hash: &materialized_content.content_hash,
                incomplete_reason: materialized_incomplete_reason.as_deref(),
            },
        )?;
        let (handling, hook_results) = self.apply_durable_post_invocation_pipeline(
            request,
            materialized,
            matched_grant_index,
            None,
            raw.security_invocation_context(),
            &plan.hook_identities,
            raw.stream_limits(),
        )?;
        if handling.blocked_reason.is_some() {
            return Err(super::recovery::failure::item_failure(
                crate::admission_operation::AdmissionRecoveryFailureKind::OutputDenied,
                "durable post-invocation pipeline returned an unsupported blocking verdict",
            ));
        }
        self.validate_guarded_output(request, matched_grant_index, &handling.output, true)?;
        let (output, transformed_incomplete_reason) =
            Self::terminal_tool_call_output(handling.output);
        let incomplete_reason = materialized_incomplete_reason.or(transformed_incomplete_reason);
        let mut step_result_digests = Vec::with_capacity(hook_results.len() + 1);
        step_result_digests.push(materialization_digest);
        for result in hook_results {
            step_result_digests.push(admission_digest(
                "post_invocation_step_result_digest",
                &result,
            )?);
        }
        if step_result_digests.len() != plan.frozen_steps.len() {
            return Err(KernelError::DurableAdmission(
                "durable post-invocation result count changed after admission".to_owned(),
            ));
        }
        Ok(DurableEvaluatedOutput {
            output,
            incomplete_reason,
            post_invocation_metadata: handling.extra_metadata,
            post_invocation_evidence: handling.evidence,
            step_result_digests,
        })
    }
}

struct DurableEvaluationContract {
    matched_grant_index: usize,
    plan: DurablePostReturnPlan,
    normalized_context: PostReturnNormalizedRequestContextV1,
    expected_output_digest: Option<String>,
    purchase: Option<crate::finding_purchase::VerifiedFindingPurchase>,
    recovery: Option<crate::finding_recovery::VerifiedFindingRecovery>,
    recovery_status: Option<crate::finding_purchase::VerifiedFindingStatusProof>,
}

// Replaying a completed delivery must authenticate its retained evidence
// before committing a pool terminal. The settlement callback can outlive
// the current grant, so recheck authority before publishing the receipt.
#[cfg(feature = "finding-market")]
fn verified_replay_settlement<T>(
    verify_receipt: impl FnOnce() -> Result<(), KernelError>,
    verify_recovery: impl FnOnce() -> Result<(), KernelError>,
    inspect: impl FnOnce() -> Result<FindingPoolDelivery<T>, KernelError>,
    mut require_fresh: impl FnMut() -> Result<(), KernelError>,
    settle: impl FnOnce(T) -> Result<bool, KernelError>,
    publish: impl FnOnce() -> Result<(), KernelError>,
) -> Result<bool, KernelError> {
    verify_receipt()?;
    verify_recovery()?;
    match inspect()? {
        FindingPoolDelivery::Exact => return Ok(false),
        FindingPoolDelivery::NonPool => require_fresh()?,
        FindingPoolDelivery::Pending(pending) => {
            require_fresh()?;
            if !settle(pending)? {
                // Another writer committed this same terminal under its lock.
                return Ok(false);
            }
            require_fresh()?;
        }
    }
    publish()?;
    Ok(true)
}

// Without the market lane no pool terminal exists, and a retained purchase
// is refused before any freshness check or publication.
#[cfg(not(feature = "finding-market"))]
fn verified_replay_without_pool(
    verify_receipt: impl FnOnce() -> Result<(), KernelError>,
    verify_recovery: impl FnOnce() -> Result<(), KernelError>,
    refuse_purchase: impl FnOnce() -> Result<(), KernelError>,
    require_fresh: impl FnOnce() -> Result<(), KernelError>,
    publish: impl FnOnce() -> Result<(), KernelError>,
) -> Result<bool, KernelError> {
    verify_receipt()?;
    verify_recovery()?;
    refuse_purchase()?;
    require_fresh()?;
    publish()?;
    Ok(true)
}

#[cfg(all(test, feature = "finding-market"))]
#[path = "terminal/verified_replay_tests.rs"]
mod verified_replay_tests;

impl ChioKernel {
    /// Resolve the buyer through the original enrollment even when the
    /// admission already contains a verified purchase snapshot. A signed
    /// receipt alone does not authenticate its payer.
    fn terminal_purchase_caller<'a>(
        &self,
        original: (&KernelAuthoritySnapshot, &'a VerifiedCapability),
        admission: &DurableToolAdmission,
        request: &'a ToolCallRequest,
        usage: PurchaseSubjectUse,
    ) -> Result<(BoundFindingCaller<'a>, chio_core::PublicKey), KernelError> {
        let bound = self.bound_finding_admission(original, admission, request, usage)?;
        let caller = self
            .resolve_finding_purchase_caller(&bound.binding(), usage)
            .map_err(KernelError::FindingDenied)?;
        Ok((bound, caller))
    }

    pub(super) fn completed_durable_tool_response(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        verified: &VerifiedCapability,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
    ) -> Result<ToolCallResponse, KernelError> {
        if self.is_emergency_stopped() {
            return Err(KernelError::OutputWithheld);
        }
        let runtime = self.durable_runtime()?;
        let original = runtime.terminal_authority(
            snapshot,
            verified,
            admission,
            request,
            AdmissionAuthorityUse::Historical,
        )?;
        let tool_return = match self.load_retained_durable_tool_return(admission)? {
            RetainedDurableToolReturn::Present(tool_return) => *tool_return,
            RetainedDurableToolReturn::Compacted {
                outcome,
                digest,
                size_bytes,
            } => {
                return self.completed_compacted_value_response(
                    admission,
                    request,
                    &outcome,
                    digest,
                    size_bytes,
                    (&original, verified),
                );
            }
        };
        if !tool_return
            .raw
            .receipt_signing_identity()
            .matches_receipt_key(original.receipt_key())
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        self.require_caller_output_release(&tool_return, request)?;
        self.require_durable_security_release(admission, &tool_return.raw, &tool_return.outcome)?;
        let receipt_id = match admission.operation.terminal_replay() {
            Some(AdmissionTerminalReplay::Receipt { receipt_id, .. }) => receipt_id,
            _ => {
                return Err(KernelError::DurableAdmission(
                    "completed admission has no receipt replay reference".to_owned(),
                ));
            }
        };
        let receipt = runtime
            .store
            .load_chio_receipt(receipt_id.as_str())
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))?
            .ok_or_else(|| {
                KernelError::DurableAdmission("projected receipt disappeared".to_owned())
            })?;
        // The retained receipt and fenced projection must agree before a
        // live callback sees the output. The full recomputed admission
        // metadata is checked below, before any ledger decision.
        let binding = admission.operation.binding().to_persisted();
        let tenant = binding.authenticated_tenant_id.as_str();
        let tenant_id = (tenant != LOCAL_SYSTEM_TENANT_ID).then_some(tenant);
        if receipt.id != receipt_id.as_str()
            || receipt.tenant_id.as_deref() != tenant_id
            || !receipt
                .verify_signature_for_subject(original.receipt_key(), &verified.subject())
                .map_err(KernelError::ReceiptVerificationFailed)?
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        crate::receipt_store::verify_retained_terminal_receipt(
            runtime.store.as_ref(),
            &admission.operation,
            &runtime.fence,
            &receipt,
        )
        .map_err(terminal_receipt_error)?;
        // A non-compacted replay invokes configured post-return hooks.
        runtime.fresh_terminal_authority(admission, &original)?;
        let _federation_scope = self.scope_retained_federation_return(
            admission,
            request,
            &tool_return.raw,
            &tool_return.outcome,
        )?;
        let DurableEvaluationContract {
            matched_grant_index,
            plan,
            normalized_context,
            expected_output_digest,
            purchase,
            recovery,
            recovery_status,
        } = self.durable_evaluation_contract(
            admission,
            request,
            &tool_return.raw,
            (snapshot, verified),
        )?;
        let DurableEvaluatedOutput {
            output,
            incomplete_reason,
            post_invocation_metadata,
            post_invocation_evidence,
            step_result_digests,
        } = self.evaluate_durable_post_return_output(
            request,
            &tool_return.raw,
            matched_grant_index,
            &plan,
        )?;
        let expected_chunks = match (&output, &incomplete_reason) {
            (ToolCallOutput::Stream(stream), None) => Some(stream.chunk_count()),
            _ => None,
        };
        let receipt_content = receipt_content_for_output(Some(&output), expected_chunks)?;
        let mut delivery_evaluation = delivery_contract::evaluate_delivery(
            expected_output_digest.as_deref(),
            &receipt_content.content_hash,
            matches!(output, ToolCallOutput::Value(_)),
            &receipt_content.canonical_content,
            purchase.as_ref(),
        );
        if let Some(reason) = self.revalidate_replayed_purchase_delivery(
            receipt.decision.as_ref(),
            &mut delivery_evaluation,
            purchase.as_ref(),
            self.read_authority_time()?.get() / 1_000,
        ) {
            warn!(request_id = %request.request_id, reason = %redacted!(&reason), "finding purchase replay output withheld");
        }
        let receipt_visible_content = receipt_visible_delivery_content(
            &receipt_content,
            delivery_evaluation.digest_mismatched,
            expected_output_digest.as_deref(),
        );
        let expected_decision = match &delivery_evaluation.denial {
            Some(denial) => Decision::Deny {
                reason: denial.message.to_owned(),
                guard: denial.guard.to_owned(),
            },
            None => incomplete_reason
                .as_ref()
                .map_or(Decision::Allow, |reason| Decision::Incomplete {
                    reason: reason.clone(),
                }),
        };
        let expected_non_financial_metadata = merge_metadata_objects(
            merge_metadata_objects(
                receipt_visible_content.metadata.clone(),
                tool_return.raw.receipt_metadata_snapshot().cloned(),
            ),
            post_invocation_metadata,
        );
        let evaluation = runtime
            .outcome_store
            .lookup_post_return_evaluation(admission.operation.binding().operation_id())
            .map_err(durable_outcome_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission("terminal evaluation disappeared".to_owned())
            })?;
        evaluation
            .validate_against(&admission.operation, &tool_return.outcome)
            .and_then(|_| {
                evaluation.validate_replay_contract(&plan.frozen_steps, &normalized_context)
            })
            .map_err(tool_outcome_error)?;
        if !matches!(
            evaluation.state(),
            PostReturnEvaluationStateV1::Resolved { .. }
        ) {
            return Err(KernelError::DurableAdmission(
                "completed admission retains a nonterminal evaluation".to_owned(),
            ));
        }
        for (index, expected) in step_result_digests.iter().enumerate() {
            if evaluation.step_result_digest(index) != Some(expected) {
                return Err(KernelError::DurableAdmission(
                    "completed post-invocation result conflicts with replay".to_owned(),
                ));
            }
        }
        if evaluation
            .step_result_digest(step_result_digests.len())
            .is_some()
        {
            return Err(KernelError::DurableAdmission(
                "completed post-invocation result count conflicts with replay".to_owned(),
            ));
        }
        let resolved_output = runtime
            .outcome_store
            .load_resolved_output_by_operation(admission.operation.binding().operation_id())
            .map_err(durable_outcome_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission("resolved output preimage disappeared".to_owned())
            })?;
        let ResolvedToolOutcomeV1::Resolved {
            resolved_output: expected_output,
            resolved_output_size_bytes,
            #[cfg(feature = "finding-market")]
            settlement_disposition,
            ..
        } = tool_return.outcome.disposition()
        else {
            return Err(KernelError::DurableAdmission(
                "completed admission retains an unresolved tool outcome".to_owned(),
            ));
        };
        if resolved_output.blob_ref() != expected_output
            || u64::try_from(resolved_output.bytes().len()).ok()
                != Some(*resolved_output_size_bytes)
            || resolved_output.bytes() != receipt_content.canonical_content.as_slice()
        {
            return Err(KernelError::DurableAdmission(
                "completed output conflicts with its retained preimage".to_owned(),
            ));
        }
        let retained_financial_metadata = receipt
            .metadata
            .as_ref()
            .and_then(serde_json::Value::as_object)
            .and_then(|metadata| metadata.get("financial"))
            .cloned()
            .map(|financial| serde_json::json!({ "financial": financial }));
        let retained_session_anchor_metadata =
            retained_session_anchor_metadata(receipt.metadata.as_ref())?;
        let expected_non_admission_metadata = merge_metadata_objects(
            merge_metadata_objects(expected_non_financial_metadata, retained_financial_metadata),
            retained_session_anchor_metadata,
        );
        // Reproduce the delivery-contract and finding-delivery blocks so
        // the replayed metadata byte-matches the persisted receipt.
        let expected_non_admission_metadata =
            if let Some(expected) = expected_output_digest.as_deref() {
                let block = chio_core::receipt::metadata::DeliveryContract {
                    schema: chio_core::receipt::metadata::DELIVERY_CONTRACT_SCHEMA.to_owned(),
                    expected_digest: expected.to_owned(),
                    observed_digest: receipt_visible_content.content_hash.clone(),
                    result: if delivery_evaluation.digest_mismatched {
                        chio_core::receipt::metadata::DeliveryResult::Mismatched
                    } else {
                        chio_core::receipt::metadata::DeliveryResult::Matched
                    },
                };
                merge_metadata_objects(
                    expected_non_admission_metadata,
                    Some(serde_json::json!({
                        chio_core::receipt::metadata::DELIVERY_CONTRACT_METADATA_KEY: block
                    })),
                )
            } else {
                expected_non_admission_metadata
            };
        let expected_non_admission_metadata = if let Some(binding) = purchase.as_ref() {
            let block = delivery_contract::finding_delivery_block(binding, &delivery_evaluation);
            merge_metadata_objects(
                expected_non_admission_metadata,
                Some(serde_json::json!({
                    chio_core::receipt::metadata::FINDING_DELIVERY_METADATA_KEY: block
                })),
            )
        } else {
            expected_non_admission_metadata
        };
        let expected_non_admission_metadata = if let Some(binding) = recovery.as_ref() {
            let block = delivery_contract::finding_recovery_block(binding);
            merge_metadata_objects(
                expected_non_admission_metadata,
                Some(serde_json::json!({
                    chio_core::receipt::metadata::FINDING_RECOVERY_METADATA_KEY: block
                })),
            )
        } else {
            expected_non_admission_metadata
        };
        let verify_receipt = || {
            self.validate_completed_durable_receipt(
                admission,
                request,
                &tool_return,
                CompletedDurableReceiptExpectation {
                    original: &original,
                    verified,
                    content_hash: &receipt_visible_content.content_hash,
                    non_admission_metadata: expected_non_admission_metadata,
                    decision: &expected_decision,
                    post_invocation_evidence: &post_invocation_evidence,
                },
                &receipt,
            )
        };
        let verify_recovery = || {
            self.revalidate_completed_recovery_status(
                matched_grant_index,
                request,
                recovery.as_ref(),
                recovery_status.as_ref(),
                self.read_authority_time()?.get() / 1_000,
            )
            .map_err(|reason| {
                KernelError::DurableAdmission(format!(
                    "finding recovery terminal status revalidation failed: {reason}"
                ))
            })
        };
        let require_fresh = || {
            runtime
                .fresh_terminal_authority(admission, &original)
                .map(|_| ())
        };
        let publish = || {
            self.materialize_durable_admission_receipt(&receipt)?;
            self.mirror_durable_admission_receipt(&receipt)
        };
        #[cfg(feature = "finding-market")]
        let publish_followups = verified_replay_settlement(
            verify_receipt,
            verify_recovery,
            || match purchase.as_ref() {
                Some(purchase) => {
                    let (bound, caller) = self.terminal_purchase_caller(
                        (snapshot, verified),
                        admission,
                        request,
                        PurchaseSubjectUse::Historical,
                    )?;
                    self.lookup_finding_pool_delivery_terminal(
                        crate::finding_purchase::FindingBuyer {
                            binding: &bound.binding(),
                            key: &caller,
                        },
                        admission.operation.binding().operation_id().as_str(),
                        tenant_id,
                        purchase,
                        settlement_disposition,
                        &receipt,
                    )
                }
                None => Ok(FindingPoolDelivery::NonPool),
            },
            require_fresh,
            |pending| {
                let (bound, caller) = self.terminal_purchase_caller(
                    (snapshot, verified),
                    admission,
                    request,
                    PurchaseSubjectUse::Fresh,
                )?;
                let checked = self.revalidate_finding_pool_delivery_terminal(
                    pending,
                    &bound.binding(),
                    &caller,
                )?;
                let applied = self.settle_finding_pool_delivery_terminal(checked, || {
                    runtime
                        .fresh_terminal_authority(admission, &original)
                        .map(|_| ())
                })?;
                if applied {
                    runtime.fresh_terminal_authority(admission, &original)?;
                    self.publish_finding_pool_delivery_terminal()?;
                }
                Ok(applied)
            },
            publish,
        )?;
        #[cfg(not(feature = "finding-market"))]
        let publish_followups = verified_replay_without_pool(
            verify_receipt,
            verify_recovery,
            || match purchase.as_ref() {
                Some(_) => Err(Self::finding_pool_delivery_unavailable()),
                None => Ok(()),
            },
            require_fresh,
            publish,
        )?;
        if publish_followups {
            if let Some(binding) = recovery.as_ref() {
                let verifier = self.finding_recovery_verifier.as_ref().ok_or_else(|| {
                    KernelError::DurableAdmission(
                        "finding recovery verifier disappeared during replay".to_owned(),
                    )
                })?;
                verifier
                    .record_recovery_receipt(binding, &receipt.id, receipt.timestamp)
                    .map_err(|error| {
                        KernelError::DurableAdmission(format!(
                            "finding recovery lineage could not be recorded: {error}"
                        ))
                    })?;
            }
            if request.federated_origin_kernel_id.is_some()
                && self.federation_dsse_envelope(&receipt.id).is_none()
            {
                let fresh = runtime.fresh_terminal_authority(admission, &original)?;
                self.apply_federation_cosign_for_admitted_request(
                    FederationAuthority::durable(
                        admission.operation.binding(),
                        &original,
                        AdmissionAuthorityUse::Historical,
                        &fresh,
                    )?,
                    request,
                    &receipt,
                )?;
            }
            self.append_terminal_memory_write(admission, &original, verified, request, &receipt)?;
        } else if request.federated_origin_kernel_id.is_some() {
            // Exact settlement and a concurrent winner never authorize another
            // co-sign. A cache hit or a statement naming this receipt cannot
            // prove both original federation signers. Until those independent
            // pins and the verified signed artifact are retained, withhold it.
            return Err(KernelError::OutputWithheld);
        }
        // Exact replays remain subject to the independent live output gate.
        let (verdict, reason, terminal_state) =
            if let Some(denial) = delivery_evaluation.denial.as_ref() {
                (
                    Verdict::Deny,
                    Some(denial.message.to_owned()),
                    OperationTerminalState::Completed,
                )
            } else {
                incomplete_reason.map_or(
                    (Verdict::Allow, None, OperationTerminalState::Completed),
                    |reason| {
                        (
                            Verdict::Deny,
                            Some(reason.clone()),
                            OperationTerminalState::Incomplete { reason },
                        )
                    },
                )
            };
        runtime.fresh_terminal_authority(admission, &original)?;
        self.require_caller_output_release(&tool_return, request)?;
        Ok(ToolCallResponse {
            request_id: request.request_id.clone(),
            verdict,
            // A denied delivery returns no payload. An actual digest mismatch
            // exposes only the deterministic redaction binding; another
            // delivery denial may retain the already-committed matched digest.
            output: delivery_evaluation.denial.is_none().then_some(output),
            reason,
            terminal_state,
            receipt,
            execution_nonce: None,
            denial_code: delivery_evaluation
                .denial
                .as_ref()
                .map(delivery_contract::DeliveryDenial::client_code),
        })
    }

    fn validate_completed_durable_receipt(
        &self,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
        tool_return: &DurableToolReturn,
        expectation: CompletedDurableReceiptExpectation<'_>,
        receipt: &chio_core::receipt::body::ChioReceipt,
    ) -> Result<(), KernelError> {
        let CompletedDurableReceiptExpectation {
            original,
            verified,
            content_hash: expected_content_hash,
            non_admission_metadata: expected_non_admission_metadata,
            decision: expected_decision,
            post_invocation_evidence: expected_post_invocation_evidence,
        } = expectation;
        // A delivery-digest mismatch is the only durable terminal that renders
        // a Deny: it persists as DeniedAfterDelivery and attaches no
        // completed-tool-outcome, unlike an Allow or Incomplete Completed.
        let denied = matches!(expected_decision, Decision::Deny { .. });
        let runtime = self.durable_runtime()?;
        let operation = &admission.operation;
        let replay_receipt_id = match operation.terminal_replay() {
            Some(AdmissionTerminalReplay::Receipt { receipt_id, .. }) => receipt_id.as_str(),
            _ => "",
        };
        let action =
            ToolCallAction::from_parameters(request.arguments.clone()).map_err(|error| {
                KernelError::DurableAdmission(format!("replay action is invalid: {error}"))
            })?;
        let binding = operation.binding().to_persisted();
        let expected_tenant = (binding.authenticated_tenant_id.as_str() != LOCAL_SYSTEM_TENANT_ID)
            .then_some(binding.authenticated_tenant_id.as_str());
        let signature_valid = receipt
            .verify_signature_for_subject(original.receipt_key(), &verified.subject())
            .map_err(|error| {
                KernelError::DurableAdmission(format!(
                    "replay original receipt verification failed: {error}"
                ))
            })?;
        let metadata = receipt
            .metadata
            .as_ref()
            .and_then(serde_json::Value::as_object)
            .and_then(|value| value.get(ADMISSION_RECEIPT_METADATA_KEY))
            .cloned()
            .and_then(|value| serde_json::from_value::<AdmissionReceiptMetadataV1>(value).ok())
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "replay receipt admission metadata is invalid".to_owned(),
                )
            })?;
        let expected_outcome_id = Some(tool_return.outcome.outcome_id());
        self.validate_retained_financial_receipt(operation, request, receipt)?;
        let signing_nonce = receipt
            .metadata
            .as_ref()
            .and_then(serde_json::Value::as_object)
            .and_then(|metadata| {
                metadata.get(chio_core::receipt::signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY)
            })
            .and_then(serde_json::Value::as_str)
            .filter(|nonce| !nonce.is_empty())
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "projected receipt has no canonical signing nonce".to_owned(),
                )
            })?;
        let expected_non_admission_metadata = crate::receipt_support::bind_decision_model_witness(
            expected_non_admission_metadata,
            tool_return
                .raw
                .pre_invocation_guard_output()
                .witness
                .as_ref(),
        )?;
        let expected_metadata = merge_metadata_objects(
            merge_metadata_objects(
                expected_non_admission_metadata,
                Some(serde_json::json!({
                    ADMISSION_RECEIPT_METADATA_KEY: metadata.clone()
                })),
            ),
            Some(serde_json::json!({
                chio_core::receipt::signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY:
                    signing_nonce
            })),
        );
        let expected_metadata =
            RefusalReceiptMetadata::new(expected_metadata, IdentityDisposition::Terminal)
                .into_signed_metadata(operation.binding().request_namespace_digest());
        let dispatch_fence = operation
            .dispatch_commit()
            .map(|commit| &commit.store_fence);
        if receipt.metadata != expected_metadata {
            return Err(KernelError::DurableAdmission(
                "projected receipt metadata conflicts with the retained snapshot".to_owned(),
            ));
        }
        if dispatch_fence.is_none_or(|fence| {
            metadata.store_fence.store_uuid != fence.store_uuid
                || metadata.store_fence.owner_epoch < fence.owner_epoch
        }) || metadata.store_fence.store_uuid != runtime.fence.store_uuid
            || metadata.store_fence.owner_epoch > runtime.fence.owner_epoch
        {
            return Err(KernelError::DurableAdmission(
                "projected receipt store fence conflicts with the admission lineage".to_owned(),
            ));
        }
        if !signature_valid
            || receipt.id != replay_receipt_id
            || receipt.signer != original.receipt_key().id()
            || receipt.decision.as_ref() != Some(expected_decision)
            || receipt.capability_id != request.capability.id
            || receipt.tool_server != request.server_id
            || receipt.tool_name != request.tool_name
            || receipt.action.parameters != action.parameters
            || receipt.action.parameter_hash != action.parameter_hash
            || receipt.content_hash != expected_content_hash
            || receipt.policy_hash != operation.binding().policy_hash().as_str()
            || receipt.tenant_id.as_deref() != expected_tenant
            || receipt.evidence
                != tool_return
                    .raw
                    .pre_invocation_guard_output()
                    .evidence
                    .iter()
                    .chain(expected_post_invocation_evidence)
                    .cloned()
                    .collect::<Vec<_>>()
            || metadata.schema != AdmissionReceiptSchema::V1
            || metadata.operation_id != *operation.binding().operation_id()
            || metadata.request_id != *operation.binding().request_id()
            || metadata.request_namespace_digest != *operation.binding().request_namespace_digest()
            || metadata.request_binding_hash != *operation.binding().request_binding_hash()
            || metadata.projected_operation_version != operation.version()
            || metadata.projected_state
                != if denied {
                    AdmissionOperationState::DeniedAfterDelivery
                } else {
                    AdmissionOperationState::Completed
                }
            || metadata.projected_dispatch_state != AdmissionDispatchState::Terminal
            || metadata.trusted_time_unix_ms == 0
            || receipt.timestamp != metadata.trusted_time_unix_ms / 1_000
            || metadata.coordinator_lease_epoch != operation.coordinator_lease_epoch()
            || metadata.retained_dispatch_commit != operation.dispatch_commit().cloned()
            || metadata.compensation_status != AdmissionCompensationStatus::NotCompensated
            || metadata.tool_outcome_id.as_ref() != if denied { None } else { expected_outcome_id }
            || metadata.tool_outcome_version
                != if denied {
                    None
                } else {
                    Some(tool_return.outcome.version())
                }
        {
            return Err(KernelError::DurableAdmission(
                "projected receipt conflicts with the completed admission".to_owned(),
            ));
        }
        Ok(())
    }

    pub(crate) fn finalize_durable_tool_return_with_security_release(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        verified: &VerifiedCapability,
        admission: &mut DurableToolAdmission,
        request: &ToolCallRequest,
        tool_return: &DurableToolReturn,
        security_release: Option<SecurityRequestLifecycleHandle>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.require_caller_output_release(tool_return, request)?;
        let runtime = self.durable_runtime()?;
        if admission.operation.state() != AdmissionOperationState::Finalizing {
            return Err(KernelError::DurableAdmission(format!(
                "terminal projection cannot start from state {:?}",
                admission.operation.state()
            )));
        }
        let original = runtime.terminal_authority(
            snapshot,
            verified,
            admission,
            request,
            AdmissionAuthorityUse::Fresh,
        )?;
        let enrollment =
            runtime.fresh_terminal_enrollment(admission.operation.binding(), &original)?;
        let (enrolled_snapshot, enrolled) =
            enrollment.require_original_fresh(admission.operation.binding(), request, &original)?;
        if !verified.same_verified_body(enrolled) {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        // Never sign with the incoming snapshot, even if its key IDs match.
        let (snapshot, verified) = (enrolled_snapshot, enrolled);
        let _federation_scope = self.scope_retained_federation_return(
            admission,
            request,
            &tool_return.raw,
            &tool_return.outcome,
        )?;
        let raw_blob = tool_return
            .raw
            .canonical_blob()
            .map_err(tool_outcome_error)?;
        tool_return
            .outcome
            .validate_canonical_blob(&admission.operation, &raw_blob)
            .map_err(tool_outcome_error)?;
        // Output evaluation and settlement require the original receipt signer.
        let frozen = snapshot
            .authorities()
            .freeze(AuthorityRole::Receipt)
            .map_err(|_| DurableAdmissionRuntime::authority_mismatch())?;
        let receipt_signer = snapshot
            .authorities()
            .receipt()
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
        let selected =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| receipt_signer.public_key()))
                .map_err(|_| {
                    KernelError::ReceiptSigningFailed("receipt identity callback panicked".into())
                })?
                .map_err(crate::kernel::signing_task::signing_error)?;
        if frozen.key_id() != original.receipt_key().id()
            || &selected != original.receipt_key()
            || selected.as_bytes() != original.receipt_key().as_bytes()
            || tool_return.raw.receipt_signing_identity() != &frozen
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let existing_evaluation = runtime
            .outcome_store
            .lookup_post_return_evaluation(admission.operation.binding().operation_id())
            .map_err(durable_outcome_store_error)?;
        if let Some(existing) = existing_evaluation.as_ref() {
            existing
                .validate_against(&admission.operation, &tool_return.outcome)
                .map_err(tool_outcome_error)?;
        }
        let finalization_resolved = existing_evaluation.as_ref().is_some_and(|evaluation| {
            matches!(
                evaluation.state(),
                PostReturnEvaluationStateV1::Resolved { .. }
            )
        });
        let retained_snapshot = existing_evaluation
            .as_ref()
            .map(DurableTerminalSnapshot::from_evaluation)
            .transpose()?
            .flatten();

        let _guard_evidence_scope = scope_pre_invocation_guard_output(
            tool_return.raw.pre_invocation_guard_output().clone(),
        );
        let DurableEvaluationContract {
            matched_grant_index,
            plan,
            normalized_context,
            expected_output_digest,
            purchase,
            recovery,
            recovery_status,
        } = self.durable_evaluation_contract(
            admission,
            request,
            &tool_return.raw,
            (snapshot, verified),
        )?;
        let DurableEvaluatedOutput {
            output,
            incomplete_reason,
            post_invocation_metadata,
            post_invocation_evidence,
            step_result_digests,
        } = self.evaluate_durable_post_return_output(
            request,
            &tool_return.raw,
            matched_grant_index,
            &plan,
        )?;
        let _post_invocation_evidence_scope =
            scope_post_invocation_guard_evidence(post_invocation_evidence.clone());
        let expected_chunks = match (&output, &incomplete_reason) {
            (ToolCallOutput::Stream(stream), None) => Some(stream.chunk_count()),
            _ => None,
        };
        let receipt_content = receipt_content_for_output(Some(&output), expected_chunks)?;
        let resolved_output_digest = AdmissionDigest::try_new(
            "resolved_output_digest",
            receipt_content.content_hash.clone(),
        )?;
        // Evaluate the frozen delivery contract after transforms and before settlement.
        if purchase.is_some() && !plan.hook_identities.is_empty() {
            return Err(KernelError::DurableAdmission(
                "purchase-marked delivery requires the frozen identity output plan".to_owned(),
            ));
        }
        let mut terminal_finding_denial: Option<FindingDenial> = None;
        let mut delivery_evaluation = delivery_contract::evaluate_delivery(
            expected_output_digest.as_deref(),
            resolved_output_digest.as_str(),
            matches!(output, ToolCallOutput::Value(_)),
            &receipt_content.canonical_content,
            purchase.as_ref(),
        );
        if let Some(snapshot) = retained_snapshot.as_ref() {
            terminal_finding_denial = snapshot.restore_delivery(&mut delivery_evaluation);
        }
        if !finalization_resolved && delivery_evaluation.denial.is_none() {
            if let Err(denial) = self.revalidate_completed_purchase_status(
                purchase.as_ref(),
                self.read_authority_time()?.get() / 1_000,
            ) {
                warn!(request_id = %request.request_id, reason = %redacted!(&denial), "finding purchase terminal output withheld");
                #[cfg(feature = "finding-market")]
                {
                    terminal_finding_denial = Some(denial);
                }
                delivery_evaluation.denial =
                    Some(delivery_contract::finding_status_delivery_denial());
            }
        }
        let stored_outcome = runtime
            .outcome_store
            .lookup_by_operation(admission.operation.binding().operation_id())
            .map_err(durable_outcome_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission("recorded tool outcome disappeared".to_owned())
            })?;
        if !stored_outcome.same_immutable_outcome(&tool_return.outcome) {
            return Err(KernelError::DurableAdmission(
                "recorded tool outcome conflicts with the recovery input".to_owned(),
            ));
        }
        stored_outcome
            .validate_canonical_blob(&admission.operation, &raw_blob)
            .map_err(tool_outcome_error)?;
        runtime.fresh_terminal_authority(admission, &original)?;
        let mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = self
            .read_authority_time()?
            .get()
            .max(stored_outcome.recorded_at_unix_ms())
            .max(
                existing_evaluation
                    .as_ref()
                    .map_or(0, PostReturnEvaluationRecordV1::trusted_time_unix_ms),
            )
            .max(1);
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let (mut evaluation, lease) = match existing_evaluation {
            Some(existing) => (
                existing,
                self.claim_admission_recovery(&admission.operation, trusted_now_unix_ms)?,
            ),
            None => {
                if !matches!(
                    stored_outcome.disposition(),
                    ResolvedToolOutcomeV1::Returned
                ) {
                    return Err(KernelError::DurableAdmission(
                        "terminal tool outcome has no retained evaluation".to_owned(),
                    ));
                }
                let prepared = PostReturnEvaluationRecordV1::prepare(
                    &admission.operation,
                    &stored_outcome,
                    plan.frozen_steps.clone(),
                    trusted_now_unix_ms,
                    normalized_context.clone(),
                )
                .map_err(tool_outcome_error)?;
                let claim = Self::recovery_claim_request(
                    runtime,
                    &admission.operation,
                    trusted_now_unix_ms,
                )?;
                let admission_store: &dyn QualifiedAdmissionOperationStore = runtime.store.as_ref();
                let begun = runtime
                    .outcome_store
                    .claim_and_begin_post_return_evaluation(
                        admission_store,
                        claim,
                        &mut qualified_lease(claim, trusted_now_unix_ms),
                        &prepared,
                        &runtime.fence,
                        trusted_now_unix_ms,
                    )
                    .map_err(durable_outcome_store_error)?;
                self.reach_durable_finalization_cutpoint(
                    DurableFinalizationCutpoint::PostReturnEvaluationBegun,
                );
                begun
            }
        };
        evaluation
            .validate_against(&admission.operation, &stored_outcome)
            .and_then(|_| {
                evaluation.validate_replay_contract(&plan.frozen_steps, &normalized_context)
            })
            .map_err(tool_outcome_error)?;
        let mut mutation_lock = ExternalCallLock::new(
            runtime,
            mutation_guard,
            &admission.operation,
            trusted_now_unix_ms,
        )?;
        // Begin evaluation durably before oracle I/O. Relocking validates the
        // original claim and samples fresh trusted time before pricing uses
        // the quote. Resolved replays retain their committed pricing.
        let prefetched_rate = if finalization_resolved || delivery_evaluation.denial.is_some() {
            None
        } else {
            mutation_lock.call_unlocked(&admission.operation, &lease, || {
                self.prefetch_durable_payment_rate(admission, runtime, &tool_return.raw)
            })??
        };
        let trusted_now_unix_ms = mutation_lock.trusted_now_unix_ms();
        if !finalization_resolved && delivery_evaluation.denial.is_none() {
            if let Err(denial) = self.revalidate_completed_purchase_status(
                purchase.as_ref(),
                self.read_authority_time()?.get() / 1_000,
            ) {
                warn!(request_id = %request.request_id, reason = %redacted!(&denial), "finding purchase final terminal output withheld");
                #[cfg(feature = "finding-market")]
                {
                    terminal_finding_denial = Some(denial);
                }
                delivery_evaluation.denial =
                    Some(delivery_contract::finding_status_delivery_denial());
            }
        }
        if !finalization_resolved && delivery_evaluation.denial.is_none() {
            if let Err(denial) = self.revalidate_completed_recovery_status(
                matched_grant_index,
                request,
                recovery.as_ref(),
                recovery_status.as_ref(),
                self.read_authority_time()?.get() / 1_000,
            ) {
                warn!(request_id = %request.request_id, reason = %redacted!(&denial), "finding recovery final terminal output withheld");
                terminal_finding_denial = Some(denial);
                delivery_evaluation.denial =
                    Some(delivery_contract::finding_status_delivery_denial());
            }
        }
        let delivery_denied = delivery_evaluation.denial.is_some();
        let projected_terminal_state = if delivery_denied {
            AdmissionOperationState::DeniedAfterDelivery
        } else {
            AdmissionOperationState::Completed
        };
        let receipt_visible_content = receipt_visible_delivery_content(
            &receipt_content,
            delivery_evaluation.digest_mismatched,
            expected_output_digest.as_deref(),
        );
        let receipt_visible_digest = AdmissionDigest::try_new(
            "receipt_visible_output_digest",
            receipt_visible_content.content_hash.clone(),
        )?;
        let terminal_decision = match &delivery_evaluation.denial {
            Some(denial) => Decision::Deny {
                reason: denial.message.to_owned(),
                guard: denial.guard.to_owned(),
            },
            None => incomplete_reason
                .as_ref()
                .map_or(Decision::Allow, |reason| Decision::Incomplete {
                    reason: reason.clone(),
                }),
        };
        let post_guard_decision_digest = admission_digest(
            "post_guard_decision_digest",
            &KernelOutputGuardDecision {
                schema: "chio.kernel-output-guard-decision.post-return.v1",
                resolved_output_digest: resolved_output_digest.as_str(),
                decision: &terminal_decision,
            },
        )?;
        let retained_disposition = if finalization_resolved {
            match stored_outcome.disposition() {
                ResolvedToolOutcomeV1::Resolved {
                    settlement_disposition,
                    ..
                } => Some((
                    settlement_disposition,
                    retained_snapshot
                        .as_ref()
                        .and_then(|snapshot| snapshot.pricing.as_ref()),
                )),
                _ => {
                    return Err(KernelError::DurableAdmission(
                        "resolved evaluation lost its financial disposition".into(),
                    ))
                }
            }
        } else {
            None
        };
        let payment_plan = self.durable_payment_disposition(DurablePaymentDispositionInput {
            admission,
            runtime,
            raw: &tool_return.raw,
            trusted_now_unix_ms,
            delivery_denied,
            retained: retained_disposition,
            prefetched_rate,
        })?;
        let payment_pricing = payment_plan.as_ref().and_then(|plan| plan.pricing.clone());
        let settlement_disposition = payment_plan
            .as_ref()
            .map_or(SettlementDispositionV1::NotApplicable, |plan| {
                plan.disposition.clone()
            });
        // Use only the authenticated operation bound by terminal_authority.
        // Capture the same ledger, allocation and tenant across payment.
        let pool_operation = admission.operation.binding().operation_id().clone();
        let pool_binding = admission.operation.binding().to_persisted();
        let pool_tenant = pool_binding.authenticated_tenant_id.as_str();
        let pool_tenant_id = (pool_tenant != LOCAL_SYSTEM_TENANT_ID).then_some(pool_tenant);
        let pending_pool = match purchase.as_ref() {
            Some(binding) => {
                mutation_lock.call_unlocked(&admission.operation, &lease, || {
                    let (bound, caller) = self.terminal_purchase_caller(
                        (snapshot, verified),
                        admission,
                        request,
                        PurchaseSubjectUse::Fresh,
                    )?;
                    self.require_finding_pool_delivery_terminal(
                        &bound.binding(),
                        pool_operation.as_str(),
                        pool_tenant_id,
                        binding,
                        &settlement_disposition,
                        &caller,
                    )
                })??
            }
            None => None,
        };
        let pricing_verdict_digest = admission_digest(
            "pricing_verdict_digest",
            &KernelPricingVerdict {
                schema: "chio.kernel-pricing-verdict.v1",
                disposition: &settlement_disposition,
            },
        )?;
        let (terminal_evaluation, terminal_outcome) = match evaluation.state() {
            PostReturnEvaluationStateV1::Evaluating => {
                let expected_evaluation_version = evaluation.version();
                let mut pending_results = Vec::new();
                for (index, expected_digest) in step_result_digests.iter().enumerate() {
                    match evaluation.step_result_digest(index) {
                        Some(recorded) if recorded != expected_digest => {
                            return Err(KernelError::DurableAdmission(
                                "retained post-invocation result conflicts with replay".to_owned(),
                            ));
                        }
                        Some(_) => {}
                        None => {
                            evaluation = evaluation
                                .record_next_pure_result(expected_digest.clone())
                                .map_err(tool_outcome_error)?;
                            pending_results.push(expected_digest.clone());
                        }
                    }
                }
                if evaluation
                    .step_result_digest(step_result_digests.len())
                    .is_some()
                {
                    return Err(KernelError::DurableAdmission(
                        "retained post-invocation result count conflicts with replay".to_owned(),
                    ));
                }
                if !matches!(
                    stored_outcome.disposition(),
                    ResolvedToolOutcomeV1::Returned
                ) {
                    return Err(KernelError::DurableAdmission(
                        "resolved tool outcome retains an incomplete evaluation".to_owned(),
                    ));
                }
                let (terminal_evaluation, resolved_output) = evaluation
                    .resolve_with_signing_preimage_and_snapshot(
                        receipt_content.canonical_content.clone(),
                        post_guard_decision_digest.clone(),
                        pricing_verdict_digest.clone(),
                        settlement_disposition.clone(),
                        Some(
                            DurableTerminalSnapshot::prepare(
                                &delivery_evaluation,
                                terminal_finding_denial.as_ref(),
                                payment_pricing.clone(),
                            )
                            .canonical_value()?,
                        ),
                    )
                    .map_err(tool_outcome_error)?;
                let terminal_outcome = stored_outcome
                    .transition(
                        stored_outcome.version(),
                        ToolOutcomeTransitionV1::Resolve(
                            terminal_evaluation
                                .terminal_evidence()
                                .map_err(tool_outcome_error)?,
                        ),
                    )
                    .map_err(tool_outcome_error)?;
                let (committed_evaluation, committed_outcome) = runtime
                    .outcome_store
                    .finalize_post_return_with_pure_results(
                        admission.operation.binding().operation_id(),
                        expected_evaluation_version,
                        &pending_results,
                        &lease,
                        &terminal_evaluation,
                        stored_outcome.version(),
                        &terminal_outcome,
                        Some(&resolved_output),
                        &runtime.fence,
                        trusted_now_unix_ms,
                    )
                    .map_err(durable_outcome_store_error)?;
                if committed_evaluation != terminal_evaluation
                    || committed_outcome != terminal_outcome
                {
                    return Err(DurableAdmissionRuntime::authority_mismatch());
                }
                self.reach_durable_finalization_cutpoint(
                    DurableFinalizationCutpoint::PostReturnResolved,
                );
                (terminal_evaluation, terminal_outcome)
            }
            PostReturnEvaluationStateV1::Resolved { .. } => {
                let ResolvedToolOutcomeV1::Resolved {
                    resolved_output: expected_output,
                    resolved_output_size_bytes,
                    post_guard_decision_digest: recorded_guard,
                    pricing_verdict_digest: recorded_pricing,
                    settlement_disposition: recorded_settlement,
                    ..
                } = stored_outcome.disposition()
                else {
                    return Err(KernelError::DurableAdmission(
                        "resolved evaluation has no resolved tool outcome".to_owned(),
                    ));
                };
                let resolved_output = runtime
                    .outcome_store
                    .load_resolved_output_by_operation(admission.operation.binding().operation_id())
                    .map_err(durable_outcome_store_error)?
                    .ok_or_else(|| {
                        KernelError::DurableAdmission(
                            "resolved output preimage disappeared".to_owned(),
                        )
                    })?;
                if step_result_digests
                    .iter()
                    .enumerate()
                    .any(|(index, expected)| evaluation.step_result_digest(index) != Some(expected))
                    || evaluation
                        .step_result_digest(step_result_digests.len())
                        .is_some()
                    || resolved_output.blob_ref() != expected_output
                    || u64::try_from(resolved_output.bytes().len()).ok()
                        != Some(*resolved_output_size_bytes)
                    || resolved_output.bytes() != receipt_content.canonical_content.as_slice()
                    || recorded_guard != &post_guard_decision_digest
                    || recorded_pricing != &pricing_verdict_digest
                    || recorded_settlement != &settlement_disposition
                {
                    return Err(super::recovery::failure::item_failure(
                        crate::admission_operation::AdmissionRecoveryFailureKind::ContractChanged,
                        "resolved finalization artifacts conflict with replay",
                    ));
                }
                (evaluation, stored_outcome)
            }
            PostReturnEvaluationStateV1::Frozen { .. } => {
                return Err(super::recovery::failure::item_failure(
                    crate::admission_operation::AdmissionRecoveryFailureKind::UnsupportedState,
                    "post-return evaluation is frozen",
                ));
            }
        };
        let context = AdmissionProjectionContext {
            operation_id: admission.operation.binding().operation_id().clone(),
            request_id: admission.operation.binding().request_id().clone(),
            expected_operation_version: admission.operation.version(),
            trusted_time_unix_ms: trusted_now_unix_ms,
            coordinator_lease_id: lease.coordinator_lease_id().clone(),
            coordinator_lease_epoch: lease.coordinator_lease_epoch(),
            store_fence: runtime.fence.clone(),
        };
        runtime.fresh_terminal_authority(admission, &original)?;
        let capture_caller = purchase
            .as_ref()
            .map(|_| {
                self.terminal_purchase_caller(
                    (snapshot, verified),
                    admission,
                    request,
                    PurchaseSubjectUse::Fresh,
                )
            })
            .transpose()?;
        let payment_terminal = payment_plan
            .map(|plan| {
                self.settle_durable_payment(
                    DurablePaymentSettlementInput {
                        admission,
                        runtime,
                        lease: &lease,
                        journal: plan.journal,
                        disposition: &settlement_disposition,
                        context: &context,
                        purchase: purchase
                            .as_ref()
                            .zip(capture_caller.as_ref().map(|(bound, _)| bound.binding())),
                        trusted_now_unix_ms,
                    },
                    &mut mutation_lock,
                )
            })
            .transpose()?;
        if let Some(pending) = pending_pool {
            // Payment may have invoked an external owner. Check the buyer
            // and mandate again, then revalidate this exact recovery claim
            // on relock before crossing the ledger's commit boundary.
            let checked = mutation_lock.call_unlocked(&admission.operation, &lease, || {
                let (bound, caller) = self.terminal_purchase_caller(
                    (snapshot, verified),
                    admission,
                    request,
                    PurchaseSubjectUse::Fresh,
                )?;
                self.revalidate_finding_pool_delivery_terminal(pending, &bound.binding(), &caller)
            })??;
            if !self.settle_finding_pool_delivery_terminal(checked, || {
                runtime
                    .fresh_terminal_authority(admission, &original)
                    .map(|_| ())
            })? {
                // The economic mutation already exists. It is not an admission
                // receipt or permission to issue one after an interruption.
                return Err(KernelError::DurableAdmission(
                    "pool settlement already committed; authenticated admission completion required".into(),
                ));
            }
            runtime.fresh_terminal_authority(admission, &original)?;
            self.publish_finding_pool_delivery_terminal()?;
        }
        // A release owner may need the same fenced authority to inspect or
        // mutate current security state. Never invoke or dispose of that owner
        // under the kernel sequencer. The checkpoint transaction revalidates
        // the original lease and records before publishing its acknowledgement.
        drop(mutation_lock);
        runtime.fresh_terminal_authority(admission, &original)?;
        self.complete_durable_security_release(
            DurableSecurityReleaseInput {
                snapshot,
                admission,
                raw: &tool_return.raw,
                outcome: &terminal_outcome,
                evaluation: &terminal_evaluation,
                output: &output,
                resolved_output: &receipt_content.canonical_content,
                lease: &lease,
                trusted_now_unix_ms,
            },
            security_release,
        )?;
        runtime.fresh_terminal_authority(admission, &original)?;
        let mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let context = AdmissionProjectionContext {
            trusted_time_unix_ms: trusted_now_unix_ms,
            ..context
        };
        let tool_outcome = runtime
            .verify_terminal_outcome(&admission.operation, &context)
            .map_err(tool_outcome_error)?;
        if tool_outcome
            != ToolOutcomeTerminalEvidenceV1::from_records(
                &admission.operation,
                &context,
                &terminal_outcome,
                &terminal_evaluation,
            )
            .map_err(tool_outcome_error)?
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let projected_operation_version =
            admission
                .operation
                .version()
                .checked_add(1)
                .ok_or_else(|| {
                    KernelError::DurableAdmission("operation version overflowed".to_owned())
                })?;
        let admission_metadata = AdmissionReceiptMetadataV1 {
            schema: AdmissionReceiptSchema::V1,
            operation_id: context.operation_id.clone(),
            request_id: context.request_id.clone(),
            request_namespace_digest: admission
                .operation
                .binding()
                .request_namespace_digest()
                .clone(),
            request_binding_hash: admission.operation.binding().request_binding_hash().clone(),
            projected_operation_version,
            // A delivery denial terminates as DeniedAfterDelivery, which,
            // like the other non-Completed terminals, attaches no public
            // completed-tool-outcome reference. The actual output remains in
            // the durable outcome store. On a digest mismatch, the receipt
            // exposes only a domain-separated redaction commitment.
            projected_state: projected_terminal_state,
            projected_dispatch_state: AdmissionDispatchState::Terminal,
            trusted_time_unix_ms: trusted_now_unix_ms,
            coordinator_lease_id: context.coordinator_lease_id.clone(),
            coordinator_lease_epoch: context.coordinator_lease_epoch,
            store_fence: context.store_fence.clone(),
            retained_dispatch_commit: admission.operation.dispatch_commit().cloned(),
            compensation_status: AdmissionCompensationStatus::NotCompensated,
            tool_outcome_id: if delivery_denied {
                None
            } else {
                Some(terminal_outcome.outcome_id().clone())
            },
            tool_outcome_version: if delivery_denied {
                None
            } else {
                Some(terminal_outcome.version())
            },
        };
        let timestamp = trusted_now_unix_ms / 1_000;
        let financial_metadata = payment_terminal.as_ref().map(|payment| -> Result<_, KernelError> {
            let budget_total = request
                .capability
                .scope
                .grants
                .get(matched_grant_index)
                .and_then(|grant| grant.max_total_cost.as_ref())
                .map(|amount| amount.units);
            let payment_reference = payment
                .journal
                .transaction_id
                .clone()
                .or_else(|| payment.journal.authorization_id.clone());
            Ok(serde_json::json!({
                "financial": FinancialReceiptMetadata {
                    grant_index: payment.journal.grant_index,
                    cost_charged: payment.amount_units,
                    currency: payment.journal.currency.clone(),
                    budget_remaining: financial_budget_remaining(budget_total, payment.reconcile.committed_cost_units_after)?,
                    budget_total,
                    delegation_depth: crate::receipt_support::checked_receipt_count(request.capability.delegation_chain.len(), "delegation depth")?,
                    root_budget_holder: request.capability.issuer.to_hex(),
                    payment_reference,
                    settlement_status: payment_pricing.as_ref().map_or(SettlementStatus::Settled, DurablePaymentPricing::settlement_status),
                    cost_breakdown: Some(payment_pricing::payment_cost_breakdown(&payment.journal, payment.amount_units, payment_pricing.as_ref())),
                    oracle_evidence: payment_pricing.as_ref().and_then(|pricing| pricing.oracle_evidence.clone()),
                    attempted_cost: None,
                }
            }))
        }).transpose()?;
        let terminal_projection = serde_json::to_value(&admission_metadata)
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
        let metadata = merge_metadata_objects(
            merge_metadata_objects(
                merge_metadata_objects(
                    merge_metadata_objects(
                        receipt_visible_content.metadata.clone(),
                        tool_return.raw.receipt_metadata_snapshot().cloned(),
                    ),
                    post_invocation_metadata,
                ),
                financial_metadata.clone(),
            ),
            Some(serde_json::json!({
                ADMISSION_RECEIPT_METADATA_KEY: admission_metadata
            })),
        );
        let metadata = record_terminal_finding_denial(metadata, terminal_finding_denial.as_ref());
        // The delivery-contract block is the kernel's own verdict, so it is
        // merged last and a pre-existing key from caller or hook metadata is
        // a hard error: the shallow last-write-wins merge would otherwise
        // let it forge or shadow the kernel's block.
        let metadata = if let Some(expected) = expected_output_digest.as_deref() {
            if metadata
                .as_ref()
                .and_then(|value| {
                    value.get(chio_core::receipt::metadata::DELIVERY_CONTRACT_METADATA_KEY)
                })
                .is_some()
            {
                return Err(KernelError::DurableAdmission(
                    "receipt metadata already carries a delivery_contract block".to_owned(),
                ));
            }
            let block = chio_core::receipt::metadata::DeliveryContract {
                schema: chio_core::receipt::metadata::DELIVERY_CONTRACT_SCHEMA.to_owned(),
                expected_digest: expected.to_owned(),
                observed_digest: receipt_visible_content.content_hash.clone(),
                result: if delivery_evaluation.digest_mismatched {
                    chio_core::receipt::metadata::DeliveryResult::Mismatched
                } else {
                    chio_core::receipt::metadata::DeliveryResult::Matched
                },
            };
            block.validate().map_err(|error| {
                KernelError::DurableAdmission(format!(
                    "delivery contract metadata is invalid: {error}"
                ))
            })?;
            merge_metadata_objects(
                metadata,
                Some(
                    serde_json::json!({ chio_core::receipt::metadata::DELIVERY_CONTRACT_METADATA_KEY: block }),
                ),
            )
        } else {
            metadata
        };
        // The finding overlay is likewise kernel-owned and forge-checked;
        // it is present exactly when the grant carried the verified
        // purchase marker.
        let metadata = if let Some(binding) = purchase.as_ref() {
            if metadata
                .as_ref()
                .and_then(|value| {
                    value.get(chio_core::receipt::metadata::FINDING_DELIVERY_METADATA_KEY)
                })
                .is_some()
            {
                return Err(KernelError::DurableAdmission(
                    "receipt metadata already carries a finding_delivery block".to_owned(),
                ));
            }
            let block = delivery_contract::finding_delivery_block(binding, &delivery_evaluation);
            merge_metadata_objects(
                metadata,
                Some(
                    serde_json::json!({ chio_core::receipt::metadata::FINDING_DELIVERY_METADATA_KEY: block }),
                ),
            )
        } else {
            metadata
        };
        let metadata = if let Some(binding) = recovery.as_ref() {
            if metadata
                .as_ref()
                .and_then(|value| {
                    value.get(chio_core::receipt::metadata::FINDING_RECOVERY_METADATA_KEY)
                })
                .is_some()
            {
                return Err(KernelError::DurableAdmission(
                    "receipt metadata already carries a finding_recovery block".to_owned(),
                ));
            }
            let block = delivery_contract::finding_recovery_block(binding);
            merge_metadata_objects(
                metadata,
                Some(serde_json::json!({
                    chio_core::receipt::metadata::FINDING_RECOVERY_METADATA_KEY: block
                })),
            )
        } else {
            metadata
        };
        let action =
            ToolCallAction::from_parameters(request.arguments.clone()).map_err(|error| {
                KernelError::ReceiptSigningFailed(format!("failed to hash parameters: {error}"))
            })?;
        let metadata = RefusalReceiptMetadata::new(metadata, IdentityDisposition::Terminal)
            .into_signed_metadata(admission.operation.binding().request_namespace_digest());
        let persisted_binding = admission.operation.binding().to_persisted();
        let authenticated_tenant_id = persisted_binding.authenticated_tenant_id.as_str();
        let receipt_tenant_id = (authenticated_tenant_id != LOCAL_SYSTEM_TENANT_ID)
            .then(|| authenticated_tenant_id.to_owned());
        drop(mutation_guard);
        runtime.fresh_terminal_authority(admission, &original)?;
        let receipt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let evidence = TerminalEvidence {
                snapshot,
                verified,
                original: &original,
                admission,
                request,
                returned: tool_return,
                context: &context,
                lease: &lease,
                outcome: &terminal_outcome,
                evaluation: &terminal_evaluation,
                resolved: &receipt_content,
                decision: &terminal_decision,
                delivered_value: matches!(output, ToolCallOutput::Value(_)),
                incomplete: incomplete_reason.as_deref(),
                grant_index: matched_grant_index,
                journal: payment_terminal.as_ref().map(|payment| &payment.journal),
                financial: financial_metadata
                    .as_ref()
                    .and_then(|value| value.get("financial")),
                projection: &terminal_projection,
            };
            let body = self.prepare_receipt_body(
                ReceiptParams {
                    request_id: Some(&request.request_id),
                    capability_id: verified.id(),
                    subject: Some(verified.subject()),
                    tool_name: &request.tool_name,
                    server_id: &request.server_id,
                    decision: terminal_decision.clone(),
                    action,
                    content_hash: receipt_visible_content.content_hash,
                    canonical_content: Vec::new(),
                    metadata,
                    timestamp,
                    trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                    tenant_id: receipt_tenant_id,
                },
                frozen.key_id(),
                Some(verified),
            )?;
            if !body.evidence.iter().eq(tool_return
                .raw
                .pre_invocation_guard_output()
                .evidence
                .iter()
                .chain(&post_invocation_evidence))
            {
                return Err(DurableAdmissionRuntime::authority_mismatch());
            }
            evidence.sign(
                self,
                runtime,
                body,
                receipt_visible_content.canonical_content,
            )
        }))
        .map_err(|_| {
            KernelError::ReceiptSigningFailed("receipt signing callback panicked".into())
        })??;
        let fresh = runtime.fresh_terminal_authority(admission, &original)?;
        let mutation_guard = runtime.lock_mutations()?;
        // A callback cannot extend custody. Check the exact physical operation
        // and original claim at freshly sampled time, without renewing it.
        let signing_completed_at = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.store.revalidate_recovery_claim(
                &admission.operation,
                lease.untrusted_claim(),
                signing_completed_at,
                &runtime.fence,
            )
        }))
        .map_err(|_| {
            KernelError::DurableAdmission("receipt lease readback callback panicked".into())
        })?
        .map_err(durable_store_error)?;
        if receipt.subject != Some(verified.subject()) {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let receipt = if delivery_denied {
            VerifiedAdmissionReceipt::from_kernel_verified_denied_after_delivery(
                receipt,
                &fresh,
                &terminal_decision,
                &request.server_id,
                &request.tool_name,
                &receipt_visible_digest,
                &admission.operation,
                &context,
            )
        } else {
            VerifiedAdmissionReceipt::from_kernel_verified_terminal(
                receipt,
                &fresh,
                &terminal_decision,
                &admission.operation,
                &context,
                &tool_outcome,
            )
        }
        .map_err(super::recovery::failure::operation_error)?;
        let payment_evidence = payment_terminal
            .as_ref()
            .map(|payment| {
                PaymentTerminalEvidence::from_source_verified(
                    &admission.operation,
                    &context,
                    &receipt,
                    AdmissionIdentifier::try_new(
                        "payment_participant_id",
                        admission.operation_id().to_owned(),
                    )?,
                    admission_digest("payment_source_authority_digest", &runtime.fence)?,
                    AdmissionIdentifier::try_new(
                        "payment_source_record_id",
                        format!("payment:{}", admission.operation_id()),
                    )?,
                    admission_digest("payment_source_record_digest", &payment.journal)?,
                    trusted_now_unix_ms,
                    terminal_outcome.outcome_id().clone(),
                    terminal_outcome.version(),
                    projected_terminal_state,
                )
                .map_err(KernelError::from)
            })
            .transpose()?;
        let observer_work = if admission
            .operation
            .binding()
            .participant_requirements()
            .observation_attempt_zero
        {
            Some(ObservationAttemptZero::from_verified(
                &admission.operation,
                &context,
                &receipt,
                terminal_outcome.outcome_id().clone(),
                terminal_outcome.version(),
                projected_terminal_state,
            )?)
        } else {
            None
        };
        let channel_prepared = if admission
            .operation
            .binding()
            .participant_requirements()
            .channel
        {
            Some(
                crate::admission_operation::prepare_channel_terminal_projection(
                    runtime.channel_terminal_authority.as_deref(),
                    &admission.operation,
                    &context,
                    &receipt,
                    &tool_outcome,
                    &receipt_signer,
                    &fresh,
                )
                .map_err(|error| KernelError::DurableAdmission(error.to_string()))?,
            )
        } else {
            None
        };
        let projected_receipt = receipt.receipt().clone();
        let (terminal, expected_terminal_state, expected_digest) = if let Some(denial) =
            delivery_evaluation.denial.as_ref()
        {
            // A delivery denial terminates as a persisted signed Deny
            // whose hold was released and whose capture is zero. The
            // payment evidence binds the released journal and the
            // observation attempt binds the release settlement, so the
            // terminal carries the same participant proof a completed
            // capture carries. Channel terminals do not apply: the
            // pre-dispatch gate admits only a reversible-hold tool
            // dispatch for a digest-constrained request.
            let projection =
                crate::admission_operation::AdmissionTerminalProjection::DeniedAfterDelivery {
                    context,
                    reason: denial.reason,
                    evidence: Box::new(
                        crate::admission_operation::AdmissionReceiptOrIncident::Receipt(Box::new(
                            receipt,
                        )),
                    ),
                    payment_evidence: payment_evidence.map(Box::new),
                    observer_work: observer_work.map(Box::new),
                };
            let digest = projection
                .projection_digest()
                .map_err(super::recovery::failure::operation_error)?;
            let terminal = runtime
                .store
                .commit_admission_projection(&projection)
                .map_err(terminal_receipt_error)?;
            (
                terminal,
                AdmissionOperationState::DeniedAfterDelivery,
                digest,
            )
        } else {
            let projection =
                AdmissionTerminalProjection::Completed(Box::new(AdmissionCompletedProjection {
                    context,
                    receipt,
                    tool_outcome: Some(tool_outcome),
                    payment_evidence,
                    authorization: None,
                    eligibility: None,
                    observer_work,
                    obligation: channel_prepared
                        .as_ref()
                        .and_then(|prepared| prepared.obligation().cloned()),
                    channel_terminal: channel_prepared
                        .as_ref()
                        .map(|prepared| prepared.channel().clone()),
                }));
            let digest = projection
                .projection_digest()
                .map_err(super::recovery::failure::operation_error)?;
            let terminal = if let Some(prepared) = channel_prepared.as_ref() {
                let authority = runtime
                    .channel_terminal_authority
                    .as_deref()
                    .ok_or_else(|| {
                        KernelError::DurableAdmission(
                            "qualified channel terminal authority disappeared".to_owned(),
                        )
                    })?;
                crate::admission_operation::commit_prepared_channel_terminal_projection(
                    authority,
                    &admission.operation,
                    &lease,
                    &projection,
                    &runtime.store.admission_projection_capabilities(),
                    prepared,
                    &receipt_signer,
                    &fresh,
                    &runtime.fence,
                    trusted_now_unix_ms,
                )
                .map_err(|error| KernelError::DurableAdmission(error.to_string()))?
            } else {
                runtime
                    .store
                    .commit_admission_projection(&projection)
                    .map_err(terminal_receipt_error)?
            };
            (terminal, AdmissionOperationState::Completed, digest)
        };
        if terminal.operation_id != *admission.operation.binding().operation_id()
            || terminal.state != expected_terminal_state
            || !matches!(
                &terminal.replay,
                AdmissionTerminalReplay::Receipt { receipt_id, projection_digest }
                    if receipt_id.as_str() == projected_receipt.id.as_str()
                        && projection_digest == &expected_digest
            )
        {
            return Err(KernelError::DurableAdmission(
                "terminal projection did not reach the expected terminal state".to_owned(),
            ));
        }
        self.reach_durable_finalization_cutpoint(DurableFinalizationCutpoint::TerminalProjected);
        let completed = runtime
            .store
            .load_by_operation_id(admission.operation.binding().operation_id())
            .map_err(durable_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "completed admission operation disappeared".to_owned(),
                )
            })?;
        fresh
            .require_binding(completed.binding(), AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        if completed.state() != expected_terminal_state
            || completed.binding() != admission.operation.binding()
            || completed.terminal_replay() != Some(&terminal.replay)
        {
            return Err(KernelError::DurableAdmission(
                "completed admission operation changed during readback".to_owned(),
            ));
        }
        crate::receipt_store::verify_retained_terminal_receipt(
            runtime.store.as_ref(),
            &completed,
            &runtime.fence,
            &projected_receipt,
        )
        .map_err(terminal_receipt_error)?;
        admission.operation = completed;
        drop(mutation_guard);
        runtime.fresh_terminal_authority(admission, &original)?;
        self.materialize_durable_admission_receipt(&projected_receipt)?;
        self.mirror_durable_admission_receipt(&projected_receipt)?;
        if let Some(binding) = recovery.as_ref() {
            let verifier = self.finding_recovery_verifier.as_ref().ok_or_else(|| {
                KernelError::DurableAdmission(
                    "finding recovery verifier disappeared during terminalization".to_owned(),
                )
            })?;
            verifier
                .record_recovery_receipt(
                    binding,
                    &projected_receipt.id,
                    projected_receipt.timestamp,
                )
                .map_err(|error| {
                    KernelError::DurableAdmission(format!(
                        "finding recovery lineage could not be recorded: {error}"
                    ))
                })?;
        }
        if let Some(denial) = self.revalidate_terminal_publication(
            TerminalPublicationInput {
                request,
                matched_grant_index,
                purchase: purchase.as_ref(),
                recovery: recovery.as_ref(),
                recovery_status: recovery_status.as_ref(),
            },
            &mut delivery_evaluation,
        )? {
            warn!(request_id = %request.request_id, reason = %redacted!(&denial), "current finding authority withheld terminal output");
        }
        if request.federated_origin_kernel_id.is_some() {
            let fresh = runtime.fresh_terminal_authority(admission, &original)?;
            self.apply_federation_cosign_for_admitted_request(
                FederationAuthority::durable(
                    admission.operation.binding(),
                    &original,
                    AdmissionAuthorityUse::Fresh,
                    &fresh,
                )?,
                request,
                &projected_receipt,
            )?;
        }
        self.append_terminal_memory_write(
            admission,
            &original,
            verified,
            request,
            &projected_receipt,
        )?;
        self.require_caller_output_release(tool_return, request)?;
        let (verdict, reason, terminal_state, execution_nonce) =
            if let Some(denial) = delivery_evaluation.denial.as_ref() {
                (
                    Verdict::Deny,
                    Some(denial.message.to_owned()),
                    OperationTerminalState::Completed,
                    None,
                )
            } else {
                match incomplete_reason {
                    Some(reason) => (
                        Verdict::Deny,
                        Some(reason.clone()),
                        OperationTerminalState::Incomplete { reason },
                        None,
                    ),
                    None => (
                        Verdict::Allow,
                        None,
                        OperationTerminalState::Completed,
                        if tool_return.origin == DurableReturnOrigin::Retained
                            || tool_return.caller_report_digest().is_some()
                        {
                            None
                        } else {
                            runtime.fresh_terminal_authority(admission, &original)?;
                            self.mint_execution_nonce_for_allow(
                                snapshot,
                                request,
                                &request.capability,
                                &projected_receipt,
                            )?
                        },
                    ),
                }
            };
        runtime.fresh_terminal_authority(admission, &original)?;
        self.require_caller_output_release(tool_return, request)?;
        Ok(ToolCallResponse {
            request_id: request.request_id.clone(),
            verdict,
            // A denied delivery returns no payload. An actual digest mismatch
            // exposes only the deterministic redaction binding; another
            // delivery denial may retain the already-committed matched digest.
            output: delivery_evaluation.denial.is_none().then_some(output),
            reason,
            terminal_state,
            receipt: projected_receipt,
            execution_nonce,
            denial_code: delivery_evaluation
                .denial
                .as_ref()
                .map(delivery_contract::DeliveryDenial::client_code),
        })
    }
}

fn terminal_receipt_error(error: crate::receipt_store::ReceiptStoreError) -> KernelError {
    match error {
        crate::receipt_store::ReceiptStoreError::OutputWithheld => KernelError::OutputWithheld,
        error => KernelError::ReceiptPersistence(error),
    }
}

#[cfg(test)]
#[path = "terminal_tests.rs"]
mod tests;

/// The session anchor block a retained receipt was signed with, re-encoded
/// from its strict decode so a malformed block fails the replay.
fn retained_session_anchor_metadata(
    metadata: Option<&serde_json::Value>,
) -> Result<Option<serde_json::Value>, KernelError> {
    use chio_core::receipt::metadata::{ReceiptSessionAnchorV1, SESSION_ANCHOR_METADATA_KEY};
    ReceiptSessionAnchorV1::from_receipt_metadata(metadata)
        .and_then(|block| block.map(|block| block.to_metadata_value()).transpose())
        .map(|block| block.map(|block| serde_json::json!({ SESSION_ANCHOR_METADATA_KEY: block })))
        .map_err(|error| {
            KernelError::DurableAdmission(format!(
                "retained receipt session anchor block is malformed: {error}"
            ))
        })
}
