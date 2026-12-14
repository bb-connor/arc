use super::*;
use crate::admission_operation::AdmissionOperationV1;
use crate::budget_store::BudgetReverseHoldDecision;
use crate::kernel::admission_coordinator::DurableRefusalResponse;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::dispatch::PreDispatchMonetaryUnwindFailure;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::kernel::responses::{PreflightNonceSource, ReservedHoldStamp, ResponseAuthority};
use chio_kernel_core::VerifiedCapability;

pub(in crate::kernel) fn require_durable_finding_recovery(
    recovery: Option<&crate::finding_recovery::VerifiedFindingRecovery>,
) -> Result<(), KernelError> {
    if recovery.is_some() {
        return Err(KernelError::DurableAdmission(
            "finding recovery requires an atomic durable admission terminal projection".into(),
        ));
    }
    Ok(())
}

impl ChioKernel {
    pub(in crate::kernel) fn prepare_changed_ordinary_recovery_status(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        matched_grant_index: usize,
        metadata: &Option<serde_json::Value>,
        validated_governed_admission: Option<&ValidatedGovernedAdmission>,
        denial: &crate::finding_denial::FindingDenial,
    ) -> Result<crate::kernel::responses::PreparedResponse, KernelError> {
        authority.require_verified(request)?;
        let refusal = Denial::new(
            ClientDenialCode::GuardDenied,
            format!(
                "finding recovery status changed before ordinary output finalization: {denial}"
            ),
        );
        tracing::warn!(request_id = %request.request_id, reason = %chio_log_redact::redacted!(refusal.detail()), "finding recovery output withheld");
        // The ordinary finalizer already scopes this call to its original guard output.
        self.prepare_deny_response_with_metadata_and_payee_binding(
            authority,
            request,
            &refusal,
            self.read_authority_time()?.get() / 1_000,
            Some(matched_grant_index),
            RefusalReceiptMetadata::new(
                crate::finding_denial::denied_metadata(metadata, denial),
                IdentityDisposition::Terminal,
            ),
            validated_governed_admission,
        )
    }

    /// Recheck finding recovery status after an ordinary call ran. Only a
    /// recovery baseline consumes the authority clock, so a clock fault cannot
    /// discard the signed outcome of a tool that already ran without one; with
    /// one, the fault withholds the output as an unavailable status.
    pub(in crate::kernel) fn revalidate_ordinary_recovery_status(
        &self,
        matched_grant_index: usize,
        request: &ToolCallRequest,
        admission: &crate::kernel::dispatch::VerifiedFindingDispatchAdmission,
    ) -> Result<(), crate::finding_denial::FindingDenial> {
        if admission.recovery.is_none() {
            return Ok(());
        }
        let now = self.read_authority_time().map_err(|error| {
            crate::finding_denial::FindingDenial::unavailable(format!(
                "completed recovery status cannot be rechecked: {error}"
            ))
        })?;
        self.revalidate_completed_recovery_status(
            matched_grant_index,
            request,
            admission.recovery_binding(),
            admission.recovery_status(),
            now.as_secs(),
        )
    }

    /// Non-durable preflight reservation has no operation-owned nonce participant.
    #[allow(
        clippy::too_many_arguments,
        reason = "Admission and evaluation entry points take the request authority beside the existing explicit parameters; regrouping them is a separate API change."
    )]
    pub(super) fn reject_preflight_reservation_for_durable_nonce(
        &self,
        request: &ToolCallRequest,
        disposition: PreflightHoldDisposition,
        admission: Option<&DurableToolAdmission>,
        now: u64,
        metadata: Option<&serde_json::Value>,
        original_signing: (&KernelAuthoritySnapshot, &VerifiedCapability),
        tenant: ReceiptTenant<'_>,
    ) -> Result<Option<ToolCallResponse>, KernelError> {
        if disposition != PreflightHoldDisposition::ReserveForCaller
            || !admission.is_some_and(DurableToolAdmission::requires_execution_nonce)
        {
            return Ok(None);
        }
        let denial = Denial::new(
            ClientDenialCode::SessionUnsupported,
            "durable execution nonces do not support reserve-for-caller authorization",
        );
        warn!(request_id = %request.request_id, reason = denial.detail(), "durable admission denied");
        if let Some(response) = self.compensate_durable_admission_after_pre_dispatch_cleanup(
            admission.map(DurableToolAdmission::operation),
            None,
            None,
            None,
            DurableRefusalResponse {
                original_signing,
                original_request: request,
                denial: &denial,
                cancelled: false,
                matched_grant_index: None,
                metadata: metadata.cloned(),
                governed_admission: None,
            },
        )? {
            return Ok(Some(response));
        }
        let authority =
            ResponseAuthority::authenticated(original_signing.0, tenant, original_signing.1);
        self.build_deny_response_with_metadata(
            authority,
            request,
            &denial,
            now,
            None,
            RefusalReceiptMetadata::new(metadata.cloned(), IdentityDisposition::Terminal),
        )
        .map(Some)
    }
}

const EXECUTION_NONCE_PREFLIGHT_RETRY_REASON: &str =
    "execution nonce preflight requires retry with presented nonce";
const EXECUTION_NONCE_AUTHORIZATION_RESERVED_REASON: &str =
    "pre-execution authorization reserved; present the minted execution nonce to the tool server";

pub(super) struct PreDispatchCleanupDeny<'a> {
    pub(super) request: &'a ToolCallRequest,
    pub(super) denial: &'a Denial,
    pub(super) timestamp: u64,
    pub(super) matched_grant_index: usize,
    pub(super) cap: &'a CapabilityToken,
    pub(super) budget_mutation: &'a PreExecutionBudgetMutation,
    pub(super) payment_authorization: Option<&'a PaymentAuthorization>,
    pub(super) durable_operation: Option<&'a AdmissionOperationV1>,
    pub(super) runtime_admission_metadata: Option<serde_json::Value>,
    pub(super) validated_governed_admission: Option<&'a ValidatedGovernedAdmission>,
    pub(super) original_signing: (&'a KernelAuthoritySnapshot, &'a VerifiedCapability),
    pub(super) tenant: ReceiptTenant<'a>,
    /// Whether THIS evaluation acquired a sibling-sum child-budget holder lease
    /// (the `admit_capability_budget` return). Only then may cleanup release
    /// one: the reference-counted release frees the shared edge only when the
    /// last holder releases, so an overlapping evaluation that still holds it
    /// keeps its share and an oversubscribing sibling stays denied.
    pub(super) budget_lease_acquired: bool,
}

pub(super) struct ExecutionNonceReservingResponse<'a> {
    pub(super) original_signing: (&'a KernelAuthoritySnapshot, &'a VerifiedCapability),
    pub(super) tenant: ReceiptTenant<'a>,
    pub(super) durable_admission: Option<&'a DurableToolAdmission>,
    pub(super) request: &'a ToolCallRequest,
    pub(super) timestamp: u64,
    pub(super) matched_grant_index: usize,
    pub(super) budget_mutation: &'a PreExecutionBudgetMutation,
    pub(super) runtime_admission_metadata: Option<serde_json::Value>,
    pub(super) reserved_payment_reference: Option<String>,
    pub(super) budget_lease_acquired: bool,
    pub(super) nonce: PreflightNonceSource,
    pub(super) validated_governed_admission: Option<&'a ValidatedGovernedAdmission>,
}

struct CleanupReleaseOutcome {
    metadata: Option<serde_json::Value>,
    confirmed: bool,
}

#[derive(Clone, Copy)]
enum PreDispatchCleanupOutcome {
    Denied,
    Cancelled,
}

/// True when a grant carries a delivery carrier constraint: a committed
/// output digest or a purchase marker.
fn grant_is_delivery_marked(grant: &chio_core::capability::scope::ToolGrant) -> bool {
    grant.constraints.iter().any(|constraint| {
        matches!(
            constraint,
            Constraint::OutputDigestSha256(_) | Constraint::RequireFindingPurchase(_)
        )
    })
}

/// Resolves the only grant that may carry a delivery for this call. The
/// selected grant is validated before durable admission, approval, guards,
/// or budget mutation, and callers restrict grant selection to the returned
/// index. Recovery applies the same rule to the recorded selection.
pub(crate) fn required_delivery_grant_index(
    matching_grants: &[MatchingGrant<'_>],
) -> Result<Option<usize>, &'static str> {
    let mut marked = matching_grants
        .iter()
        .filter(|matching| grant_is_delivery_marked(matching.grant));
    let Some(required) = marked.next() else {
        return Ok(None);
    };
    if marked.next().is_some() {
        return Err("delivery-marked grant candidates are ambiguous for this call");
    }
    if required
        .grant
        .constraints
        .iter()
        .any(|constraint| matches!(constraint, Constraint::RequireFindingPurchase(_)))
        && matching_grants.len() != 1
    {
        return Err("a purchase-marked call requires exactly one matching grant");
    }
    if let Some(reason) = delivery_commitment_denial(required.grant) {
        return Err(reason);
    }
    Ok(Some(required.index))
}

/// Checks a recorded selection against the delivery policy derived from the
/// complete matching-grant set.
pub(crate) fn delivery_marked_selection_denial(
    matching_grants: &[MatchingGrant<'_>],
    matched_grant_index: usize,
) -> Option<&'static str> {
    match required_delivery_grant_index(matching_grants) {
        Err(reason) => Some(reason),
        Ok(Some(required)) if required != matched_grant_index => {
            Some("a delivery-marked grant cannot be bypassed by sibling grant selection")
        }
        Ok(_) => None,
    }
}

/// The validity rule for the selected grant's delivery commitment,
/// enforced before any hold is placed. A grant that fixes a delivery must
/// fix exactly one committed digest in canonical form: a second digest, a
/// non-canonical value, the fixed no-output content hash, or a purchase
/// marker missing its paired digest could otherwise run the tool and then
/// sign a receipt violating the registered delivery-contract schema, or
/// strand the operation in finalization with its hold open.
pub(crate) fn delivery_commitment_denial(
    grant: &chio_core::capability::scope::ToolGrant,
) -> Option<&'static str> {
    let mut digests = grant.constraints.iter().filter_map(|constraint| {
        if let Constraint::OutputDigestSha256(digest) = constraint {
            Some(digest.as_str())
        } else {
            None
        }
    });
    let first = digests.next();
    let ambiguous = digests.next().is_some();
    let Some(digest) = first else {
        let marked = grant
            .constraints
            .iter()
            .any(|constraint| matches!(constraint, Constraint::RequireFindingPurchase(_)));
        return marked
            .then_some("a purchase-marked grant requires exactly one committed output digest");
    };
    if ambiguous {
        return Some("a grant may commit at most one output digest");
    }
    if crate::admission_operation::AdmissionDigest::try_new(
        "expected_output_digest",
        digest.to_owned(),
    )
    .is_err()
    {
        return Some("a committed output digest must be canonical lowercase sha-256 hex");
    }
    if digest == chio_core::crypto::sha256_hex(b"null") {
        return Some("a committed output digest must not be the fixed no-output content hash");
    }
    None
}

impl ChioKernel {
    pub(crate) fn compensate_durable_admission_after_pre_dispatch_cleanup(
        &self,
        operation: Option<&AdmissionOperationV1>,
        reverse: Option<&BudgetReverseHoldDecision>,
        payment_authorization: Option<&PaymentAuthorization>,
        payment_unwind: Option<&PreDispatchPaymentUnwindEvidence>,
        response: DurableRefusalResponse<'_>,
    ) -> Result<Option<ToolCallResponse>, KernelError> {
        let Some(operation) = operation else {
            return Ok(None);
        };
        // This sample is only a floor. The durable runtime refreshes it from
        // its own fenced clock and refuses without trusted time, so a failed
        // kernel sample is recorded and cannot skip the compensation.
        let trusted_floor_unix_ms = match self.read_authority_time() {
            Ok(time) => time.get(),
            Err(error) => {
                warn!(
                    operation_id = operation.binding().operation_id().as_str(),
                    reason = %redacted!(&error),
                    audit_fault = "compensation_kernel_clock_unavailable",
                    "kernel clock sample failed; compensation takes trusted time from the durable runtime"
                );
                0
            }
        };
        self.compensate_durable_admission_before_dispatch(
            operation,
            serde_json::json!({
                "authority": "kernel-confirmed-pre-dispatch-cleanup",
                "budget_hold_id": reverse.and_then(|decision| decision.hold_id.as_deref()),
                "budget_event_id": reverse
                    .and_then(|decision| decision.metadata.event_id.as_deref()),
                "payment_authorization_id": payment_authorization
                    .map(|authorization| authorization.authorization_id.as_str())
            }),
            trusted_floor_unix_ms,
            payment_unwind,
            response,
        )
        .map(Some)
    }

    pub(in crate::kernel) fn with_pre_invocation_guard_output<T>(
        &self,
        output: &crate::kernel::PreInvocationGuardOutput,
        build: impl FnOnce() -> Result<T, KernelError>,
    ) -> Result<T, KernelError> {
        let _guard_output_scope = scope_pre_invocation_guard_output(output.clone());
        build()
    }

    pub(super) fn merge_dispatch_credential_disposition_metadata(
        &self,
        metadata: Option<serde_json::Value>,
        disposition: PaymentCredentialDisposition,
    ) -> Option<serde_json::Value> {
        if disposition == PaymentCredentialDisposition::NonePresent {
            return metadata;
        }
        merge_metadata_objects(
            metadata,
            Some(serde_json::json!({
                "chio_runtime": {
                    (crate::kernel::runtime_field::PAYMENT_CREDENTIAL_DISPOSITION): disposition,
                    (crate::kernel::runtime_field::DISPATCH_CREDENTIAL_DISPOSITION): disposition,
                    (crate::kernel::runtime_field::DISPATCH_CREDENTIAL_RETENTION_OUTCOME_UNKNOWN):
                        disposition == PaymentCredentialDisposition::RetentionOutcomeUnknown
                }
            })),
        )
    }

    // Keep original threshold custody through cleanup. This check neither
    // grants dispatch nor requires the votes to remain live for a refusal.
    fn require_cleanup_threshold(
        &self,
        operation: Option<&AdmissionOperationV1>,
    ) -> Result<Option<crate::admission_operation::OriginalThresholdAuthority>, KernelError> {
        match operation {
            Some(operation) => self.require_refusal_threshold(operation),
            None => Ok(None),
        }
    }

    fn release_budget_lease_with_evidence(
        &self,
        cap: &CapabilityToken,
        lease_acquired: bool,
        metadata: Option<serde_json::Value>,
    ) -> CleanupReleaseOutcome {
        if !lease_acquired {
            return CleanupReleaseOutcome {
                metadata,
                confirmed: true,
            };
        }
        match self.release_admitted_capability_budget(cap) {
            Ok(()) => CleanupReleaseOutcome {
                metadata,
                confirmed: true,
            },
            Err(error) => {
                warn!(
                    capability_id = %cap.id,
                    reason = %redacted!(&error),
                    "admitted capability budget lease release could not be confirmed"
                );
                CleanupReleaseOutcome {
                    metadata: merge_metadata_objects(
                        metadata,
                        Some(serde_json::json!({
                            "budget_authority": {
                                "lease_release_unconfirmed": true,
                                "lease_retained": true,
                                "lease_capability_id": cap.id
                            }
                        })),
                    ),
                    confirmed: false,
                }
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub(super) fn build_capture_replay_deny_response(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: usize,
        cap: &CapabilityToken,
        budget_mutation: &PreExecutionBudgetMutation,
        runtime_admission_metadata: Option<serde_json::Value>,
        budget_lease_acquired: bool,
        validated_governed_admission: Option<&ValidatedGovernedAdmission>,
    ) -> Result<ToolCallResponse, KernelError> {
        authority.require_verified(request)?;
        let (runtime_metadata, _) = self
            .release_runtime_admission_reservations_for_pre_dispatch_denial(
                None,
                runtime_admission_metadata,
            );
        let runtime_metadata = self
            .release_budget_lease_with_evidence(cap, budget_lease_acquired, runtime_metadata)
            .metadata;
        let metadata = match budget_mutation.charge_result() {
            Some(charge) => self.merge_budget_receipt_metadata(
                runtime_metadata,
                self.budget_execution_receipt_metadata(charge, None, None),
            ),
            None => runtime_metadata,
        };
        self.build_deny_response_with_metadata_and_payee_binding(
            authority,
            request,
            denial,
            timestamp,
            Some(matched_grant_index),
            RefusalReceiptMetadata::new(metadata, IdentityDisposition::Terminal),
            validated_governed_admission,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub(super) fn build_definite_payment_denial_after_capture(
        &self,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        cap: &CapabilityToken,
        budget_mutation: &PreExecutionBudgetMutation,
        durable_operation: Option<&AdmissionOperationV1>,
        runtime_admission_metadata: Option<serde_json::Value>,
        budget_lease_acquired: bool,
        validated_governed_admission: Option<&ValidatedGovernedAdmission>,
        original_signing: (&KernelAuthoritySnapshot, &VerifiedCapability),
        tenant: ReceiptTenant<'_>,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority =
            ResponseAuthority::authenticated(original_signing.0, tenant, original_signing.1);
        let _threshold = self.require_cleanup_threshold(durable_operation)?;
        let (runtime_metadata, runtime_release_confirmed) = self
            .release_runtime_admission_reservations_for_pre_dispatch_denial(
                durable_operation,
                runtime_admission_metadata,
            );
        let lease_release =
            self.release_budget_lease_with_evidence(cap, budget_lease_acquired, runtime_metadata);
        let runtime_metadata = lease_release.metadata;
        let charge = budget_mutation.charge_result().ok_or_else(|| {
            KernelError::Internal(
                "captured payment denial is missing its monetary budget hold".to_string(),
            )
        })?;
        let cancellation = match self.cancel_captured_monetary_before_dispatch(&cap.id, charge) {
            Ok(cancellation) => cancellation,
            Err(error) => {
                if durable_operation.is_some() {
                    return Err(error);
                }
                let internal_reason = error.to_string();
                warn!(
                    request_id = %request.request_id,
                    reason = %redacted!(&internal_reason),
                    "captured budget cancellation could not be confirmed"
                );
                return self.build_deny_response_with_metadata_and_payee_binding(
                    authority,
                    request,
                    &Denial::new(
                        denial.code(),
                        "captured budget cancellation could not be confirmed",
                    ),
                    timestamp,
                    Some(charge.grant_index),
                    RefusalReceiptMetadata::new(
                        self.ambiguous_cancellation_receipt_metadata(charge, runtime_metadata),
                        IdentityDisposition::Retained,
                    ),
                    validated_governed_admission,
                );
            }
        };
        let metadata = self.merge_budget_receipt_metadata(
            runtime_metadata,
            self.budget_execution_receipt_metadata(
                charge,
                Some(("cancelled_before_dispatch", &cancellation)),
                None,
            ),
        );
        if durable_operation.is_some() && (!runtime_release_confirmed || !lease_release.confirmed) {
            return Err(KernelError::DurableAdmission(
                "pre-dispatch reservation release could not be confirmed".into(),
            ));
        }
        if runtime_release_confirmed && lease_release.confirmed && durable_operation.is_some() {
            if let Some(response) = self.compensate_durable_admission_after_pre_dispatch_cleanup(
                durable_operation,
                Some(&cancellation),
                None,
                None,
                DurableRefusalResponse {
                    original_signing,
                    original_request: request,
                    denial,
                    cancelled: false,
                    matched_grant_index: Some(charge.grant_index),
                    metadata: merge_metadata_objects(
                        Self::pre_execution_financial_metadata(
                            charge,
                            cancellation.committed_cost_units_after,
                            cap,
                        )?,
                        metadata.clone(),
                    ),
                    governed_admission: validated_governed_admission,
                },
            )? {
                return Ok(response);
            }
        }
        self.build_pre_execution_monetary_deny_response_with_metadata_and_payee_binding(
            authority,
            request,
            denial,
            timestamp,
            charge,
            cancellation.committed_cost_units_after,
            cap,
            RefusalReceiptMetadata::new(metadata, IdentityDisposition::Terminal),
            validated_governed_admission,
        )
    }

    pub(super) fn build_pre_dispatch_cleanup_deny_response(
        &self,
        cleanup: PreDispatchCleanupDeny<'_>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.build_pre_dispatch_cleanup_deny_response_with_credentials(
            cleanup,
            PaymentCredentialDisposition::NonePresent,
        )
    }

    pub(super) fn build_pre_dispatch_cleanup_deny_response_with_credentials(
        &self,
        cleanup: PreDispatchCleanupDeny<'_>,
        credential_disposition: PaymentCredentialDisposition,
    ) -> Result<ToolCallResponse, KernelError> {
        self.build_pre_dispatch_cleanup_response(
            cleanup,
            credential_disposition,
            PreDispatchCleanupOutcome::Denied,
        )
    }

    /// Preserve the host cancellation decision through the shared cleanup owner.
    pub(super) fn build_session_dispatch_refusal_response(
        &self,
        cleanup: PreDispatchCleanupDeny<'_>,
        cancelled: bool,
    ) -> Result<ToolCallResponse, KernelError> {
        let credential_disposition = if cleanup.payment_authorization.is_some() {
            PaymentCredentialDisposition::RetainedAfterAuthorization
        } else {
            PaymentCredentialDisposition::NonePresent
        };
        self.build_pre_dispatch_cleanup_response(
            cleanup,
            credential_disposition,
            if cancelled {
                PreDispatchCleanupOutcome::Cancelled
            } else {
                PreDispatchCleanupOutcome::Denied
            },
        )
    }

    fn build_pre_dispatch_cleanup_response(
        &self,
        cleanup: PreDispatchCleanupDeny<'_>,
        credential_disposition: PaymentCredentialDisposition,
        outcome: PreDispatchCleanupOutcome,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority = ResponseAuthority::authenticated(
            cleanup.original_signing.0,
            cleanup.tenant,
            cleanup.original_signing.1,
        );
        let runtime_admission_metadata = self.merge_dispatch_credential_disposition_metadata(
            cleanup.runtime_admission_metadata,
            credential_disposition,
        );
        let _threshold = self.require_cleanup_threshold(cleanup.durable_operation)?;
        let (runtime_admission_metadata, runtime_release_confirmed) = self
            .release_runtime_admission_reservations_for_pre_dispatch_denial(
                cleanup.durable_operation,
                runtime_admission_metadata,
            );
        let lease_release = self.release_budget_lease_with_evidence(
            cleanup.cap,
            cleanup.budget_lease_acquired,
            runtime_admission_metadata,
        );
        let runtime_admission_metadata = lease_release.metadata;
        let cleanup_custody = cleanup
            .budget_mutation
            .durable_hold_result()
            .map(|charge| charge.cleanup_custody);
        let custody_check = cleanup
            .budget_mutation
            .durable_hold_result()
            .map(crate::kernel::validation::ensure_fresh_budget_cleanup_custody)
            .transpose();
        let original_saga = cleanup.durable_operation.filter(|operation| {
            cleanup_custody == Some(crate::budget_store::BudgetHoldCleanupCustody::Unknown)
                && matches!(outcome, PreDispatchCleanupOutcome::Cancelled)
                && runtime_release_confirmed
                && lease_release.confirmed
                && cleanup.payment_authorization.is_none()
                && matches!(cleanup.budget_mutation,
                    PreExecutionBudgetMutation::InvocationHold(charge)
                        if charge.invocation_capture.is_none()
                            && operation.binding().request_id().as_str()
                                == cleanup.request.request_id
                            && operation.binding().capability_id().as_str() == cleanup.cap.id
                            && operation.budget_hold_id().is_some_and(|hold|
                                hold.as_str() == charge.budget_hold_id))
        });
        let reverse_result = match custody_check {
            Err(_) if original_saga.is_some() => Ok((None, None)),
            Err(error) => Err(PreDispatchMonetaryUnwindFailure::from(error)),
            Ok(_) => match cleanup.payment_authorization {
                Some(payment_authorization) => self
                    .unwind_pre_dispatch_monetary_invocation_with_evidence(
                        cleanup.request,
                        cleanup.cap,
                        cleanup.budget_mutation.charge_result(),
                        Some(payment_authorization),
                        cleanup.durable_operation,
                        credential_disposition,
                    ),
                None => self
                    .reverse_pre_execution_budget_mutation(cleanup.cap, cleanup.budget_mutation)
                    .map(|reverse| (reverse, None))
                    .map_err(PreDispatchMonetaryUnwindFailure::from),
            },
        };
        let (reverse, unwind_evidence) = match reverse_result {
            Ok(result) => result,
            Err(failure) => {
                warn!(
                    request_id = %cleanup.request.request_id,
                    reason = %redacted!(&failure.error),
                    "pre-dispatch cleanup could not be confirmed"
                );
                if cleanup.durable_operation.is_some() {
                    return Err(*failure.error);
                }
                let metadata = match cleanup.budget_mutation.durable_hold_result() {
                    Some(charge) if charge.invocation_capture.is_some() => self
                        .captured_admission_retained_receipt_metadata(
                            charge,
                            runtime_admission_metadata,
                        ),
                    Some(charge) => self.merge_budget_receipt_metadata(
                        runtime_admission_metadata,
                        self.budget_execution_receipt_metadata(charge, None, None),
                    ),
                    None => runtime_admission_metadata,
                };
                let metadata = merge_metadata_objects(
                    metadata,
                    Some(serde_json::json!({
                        "budget_authority": {
                            "pre_dispatch_cleanup_unconfirmed": true,
                            "cleanup_custody": cleanup_custody,
                            "cleanup_retains_prior_hold": cleanup_custody.is_some_and(|custody|
                                custody != crate::budget_store::BudgetHoldCleanupCustody::Fresh),
                            "admission_release_unconfirmed": true,
                            "admission_may_be_retained": true,
                            "cleanup_mutation_kind": match cleanup.budget_mutation {
                                PreExecutionBudgetMutation::Charge(_) => "charge",
                                PreExecutionBudgetMutation::Invocation { .. }
                                | PreExecutionBudgetMutation::InvocationHold(_) => "invocation",
                                PreExecutionBudgetMutation::None => "none",
                            },
                            "cleanup_capability_id": cleanup.cap.id,
                            "cleanup_grant_index": cleanup.matched_grant_index,
                            "cleanup_hold_id": cleanup.budget_mutation.durable_hold_result()
                                .map(|charge| charge.budget_hold_id.as_str()),
                            "cleanup_attempt_event_id": cleanup.budget_mutation.durable_hold_result()
                                .map(BudgetChargeResult::reverse_event_id),
                            "cleanup_attempt_event_id_available": cleanup.budget_mutation
                                .durable_hold_result().is_some()
                        }
                    })),
                );
                let metadata = match failure.evidence {
                    Some(evidence) => merge_metadata_objects(
                        metadata,
                        Some(serde_json::json!({
                            "chio_runtime": {
                                (crate::kernel::runtime_field::PRE_DISPATCH_PAYMENT_UNWIND): evidence
                            }
                        })),
                    ),
                    None => match cleanup.payment_authorization {
                        Some(authorization) => merge_metadata_objects(
                            metadata,
                            Some(serde_json::json!({
                                "financial": {
                                    "payment_reference": authorization.authorization_id,
                                    "payment_authorization_may_be_retained": true,
                                    "payment_unwind_unconfirmed": true,
                                    "payment_unwind_attempt_reference": Self::payment_operation_reference(
                                        cleanup.request,
                                        cleanup.durable_operation,
                                    )
                                }
                            })),
                        ),
                        None => metadata,
                    },
                };
                return self.build_pre_dispatch_outcome_response(
                    authority,
                    outcome,
                    cleanup.request,
                    &Denial::new(
                        cleanup.denial.code(),
                        format!(
                            "{}; pre-dispatch cleanup could not be confirmed: {}",
                            cleanup.denial.detail(),
                            failure.error
                        ),
                    ),
                    cleanup.timestamp,
                    Some(cleanup.matched_grant_index),
                    RefusalReceiptMetadata::new(metadata, IdentityDisposition::Terminal),
                    cleanup.validated_governed_admission,
                );
            }
        };
        let runtime_admission_metadata = match unwind_evidence {
            Some(ref evidence) => merge_metadata_objects(
                runtime_admission_metadata,
                Some(serde_json::json!({
                    "chio_runtime": {
                        (crate::kernel::runtime_field::PRE_DISPATCH_PAYMENT_UNWIND): evidence
                    }
                })),
            ),
            None => runtime_admission_metadata,
        };
        if cleanup.durable_operation.is_some()
            && (!runtime_release_confirmed || !lease_release.confirmed)
        {
            return Err(KernelError::DurableAdmission(
                "pre-dispatch reservation release could not be confirmed".into(),
            ));
        }
        let identity_disposition = if cleanup.durable_operation.is_some()
            || cleanup.budget_mutation.durable_hold_result().is_some()
            || cleanup.payment_authorization.is_some()
            || credential_disposition != PaymentCredentialDisposition::NonePresent
            || !runtime_release_confirmed
            || !lease_release.confirmed
        {
            IdentityDisposition::Terminal
        } else {
            IdentityDisposition::Reusable
        };

        let (matched_grant_index, metadata) = if let (Some(charge), Some(reverse)) =
            (cleanup.budget_mutation.charge_result(), reverse.as_ref())
        {
            let metadata = self.merge_budget_receipt_metadata(
                runtime_admission_metadata,
                self.budget_execution_receipt_metadata(charge, Some(("reversed", reverse)), None),
            );
            (
                charge.grant_index,
                merge_metadata_objects(
                    Self::pre_execution_financial_metadata(
                        charge,
                        reverse.committed_cost_units_after,
                        cleanup.cap,
                    )?,
                    metadata,
                ),
            )
        } else {
            (cleanup.matched_grant_index, runtime_admission_metadata)
        };
        if runtime_release_confirmed && lease_release.confirmed {
            if let Some(response) = self.compensate_durable_admission_after_pre_dispatch_cleanup(
                cleanup.durable_operation,
                reverse.as_ref(),
                cleanup.payment_authorization,
                unwind_evidence.as_ref(),
                DurableRefusalResponse {
                    original_signing: cleanup.original_signing,
                    original_request: cleanup.request,
                    denial: cleanup.denial,
                    cancelled: matches!(outcome, PreDispatchCleanupOutcome::Cancelled),
                    matched_grant_index: Some(matched_grant_index),
                    metadata: metadata.clone(),
                    governed_admission: cleanup.validated_governed_admission,
                },
            )? {
                return Ok(response);
            }
        }
        if matches!(outcome, PreDispatchCleanupOutcome::Denied) {
            if let (Some(charge), Some(reverse)) =
                (cleanup.budget_mutation.charge_result(), reverse.as_ref())
            {
                return self
                    .build_pre_execution_monetary_deny_response_with_metadata_and_payee_binding(
                        authority,
                        cleanup.request,
                        cleanup.denial,
                        cleanup.timestamp,
                        charge,
                        reverse.committed_cost_units_after,
                        cleanup.cap,
                        RefusalReceiptMetadata::new(metadata, identity_disposition),
                        cleanup.validated_governed_admission,
                    );
            }
        }
        self.build_pre_dispatch_outcome_response(
            authority,
            outcome,
            cleanup.request,
            cleanup.denial,
            cleanup.timestamp,
            Some(matched_grant_index),
            RefusalReceiptMetadata::new(metadata, identity_disposition),
            cleanup.validated_governed_admission,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "The outcome builders share the explicit refusal receipt parameters."
    )]
    fn build_pre_dispatch_outcome_response(
        &self,
        authority: ResponseAuthority<'_>,
        outcome: PreDispatchCleanupOutcome,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        metadata: RefusalReceiptMetadata,
        validated_governed_admission: Option<&ValidatedGovernedAdmission>,
    ) -> Result<ToolCallResponse, KernelError> {
        match outcome {
            PreDispatchCleanupOutcome::Denied => self
                .build_deny_response_with_metadata_and_payee_binding(
                    authority,
                    request,
                    denial,
                    timestamp,
                    matched_grant_index,
                    metadata,
                    validated_governed_admission,
                ),
            PreDispatchCleanupOutcome::Cancelled => self
                .build_cancelled_response_with_metadata_and_payee_binding(
                    authority,
                    request,
                    denial,
                    timestamp,
                    matched_grant_index,
                    metadata,
                    validated_governed_admission,
                ),
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub(super) fn build_execution_nonce_preflight_allow_response_after_cleanup(
        &self,
        request: &ToolCallRequest,
        timestamp: u64,
        matched_grant_index: usize,
        cap: &CapabilityToken,
        budget_mutation: &PreExecutionBudgetMutation,
        durable_admission: Option<&mut DurableToolAdmission>,
        runtime_admission_metadata: Option<serde_json::Value>,
        budget_lease_acquired: bool,
        validated_governed_admission: Option<&ValidatedGovernedAdmission>,
        original_signing: (&KernelAuthoritySnapshot, &VerifiedCapability),
        tenant: ReceiptTenant<'_>,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority =
            ResponseAuthority::authenticated(original_signing.0, tenant, original_signing.1);
        let operation = durable_admission
            .as_deref()
            .map(DurableToolAdmission::operation);
        let _threshold = self.require_cleanup_threshold(operation)?;
        let (runtime_admission_metadata, runtime_release_confirmed) = self
            .release_runtime_admission_reservations_for_pre_dispatch_denial(
                operation,
                runtime_admission_metadata,
            );
        // Release this evaluation's sibling-sum child-budget lease only when it
        // acquired one; the reference-counted release frees the shared edge
        // only when the last holder releases (see `admit_capability_budget`).
        let lease_release = self.release_budget_lease_with_evidence(
            cap,
            budget_lease_acquired,
            runtime_admission_metadata,
        );
        let runtime_admission_metadata = lease_release.metadata;
        let reverse = match self.reverse_pre_execution_budget_mutation(cap, budget_mutation) {
            Ok(reverse) => reverse,
            Err(error) => {
                warn!(
                    request_id = %request.request_id,
                    reason = %redacted!(&error),
                    "execution nonce preflight cleanup could not be confirmed"
                );
                if durable_admission.is_some() {
                    return Err(error);
                }
                let budget_metadata = budget_mutation
                    .durable_hold_result()
                    .map(|charge| self.budget_execution_receipt_metadata(charge, None, None));
                let metadata = merge_metadata_objects(
                    merge_metadata_objects(runtime_admission_metadata, budget_metadata),
                    Some(serde_json::json!({
                        "execution_nonce": {
                            "stage": "preflight",
                            "tool_dispatched": false,
                            "cleanup_unconfirmed": true
                        },
                        "budget_authority": {
                            "admission_release_unconfirmed": true,
                            "admission_may_be_retained": true,
                            "cleanup_mutation_kind": match budget_mutation {
                                PreExecutionBudgetMutation::Charge(_) => "charge",
                                PreExecutionBudgetMutation::Invocation { .. }
                                | PreExecutionBudgetMutation::InvocationHold(_) => "invocation",
                                PreExecutionBudgetMutation::None => "none",
                            },
                            "cleanup_capability_id": cap.id,
                            "cleanup_grant_index": matched_grant_index,
                            "cleanup_hold_id": budget_mutation.durable_hold_result()
                                .map(|charge| charge.budget_hold_id.as_str()),
                            "cleanup_attempt_event_id": budget_mutation.durable_hold_result()
                                .map(BudgetChargeResult::reverse_event_id),
                            "cleanup_attempt_event_id_available": budget_mutation
                                .durable_hold_result().is_some()
                        }
                    })),
                );
                return self.build_deny_response_with_metadata_and_payee_binding(
                    authority,
                    request,
                    &Denial::new(
                        ClientDenialCode::KernelUnavailable,
                        "execution nonce preflight cleanup could not be confirmed",
                    ),
                    timestamp,
                    Some(matched_grant_index),
                    RefusalReceiptMetadata::new(metadata, IdentityDisposition::Terminal),
                    validated_governed_admission,
                );
            }
        };
        let budget_metadata = match (budget_mutation.durable_hold_result(), reverse.as_ref()) {
            (Some(charge), Some(reverse)) => Some(self.budget_execution_receipt_metadata(
                charge,
                Some(("reversed", reverse)),
                None,
            )),
            _ => None,
        };
        let preflight_metadata = Some(serde_json::json!({
            "execution_nonce": {
                "stage": "preflight",
                "tool_dispatched": false
            }
        }));
        let metadata = merge_metadata_objects(
            merge_metadata_objects(runtime_admission_metadata, budget_metadata),
            preflight_metadata,
        );

        if !runtime_release_confirmed || !lease_release.confirmed {
            if durable_admission.is_some() {
                return Err(KernelError::DurableAdmission(
                    "execution nonce preflight cleanup could not be confirmed".into(),
                ));
            }
            return self.build_deny_response_with_metadata_and_payee_binding(
                authority,
                request,
                &Denial::new(
                    ClientDenialCode::KernelUnavailable,
                    "execution nonce preflight cleanup could not be confirmed",
                ),
                timestamp,
                Some(matched_grant_index),
                RefusalReceiptMetadata::new(metadata, IdentityDisposition::Terminal),
                validated_governed_admission,
            );
        }

        // A durable nonce operation stays Prepared: cleanup reversed its internal
        // preflight hold, and issuance retains the nonce the execution request
        // must present. Every other durable operation is compensated here.
        let nonce = match durable_admission {
            Some(admission) if admission.requires_execution_nonce() => {
                match self.issue_durable_execution_nonce(
                    original_signing.0,
                    admission,
                    self.read_authority_time()?.get(),
                ) {
                    Ok(signed) => PreflightNonceSource::Durable(signed),
                    Err(error) => {
                        if !error.durable_commit_outcome_is_unknown() {
                            return Err(error);
                        }

                        let denial = Denial::from_error(&error);
                        warn!(
                            request_id = %request.request_id,
                            reason = %redacted!(denial.detail()),
                            "durable execution nonce issuance denied"
                        );
                        return self.build_deny_response_with_metadata_and_payee_binding(
                            authority,
                            request,
                            &denial,
                            timestamp,
                            Some(matched_grant_index),
                            RefusalReceiptMetadata::new(metadata, IdentityDisposition::Retained),
                            validated_governed_admission,
                        );
                    }
                }
            }
            durable_admission => {
                if let Some(response) = self
                    .compensate_durable_admission_after_pre_dispatch_cleanup(
                        durable_admission.map(|admission| admission.operation()),
                        reverse.as_ref(),
                        None,
                        None,
                        DurableRefusalResponse {
                            original_signing,
                            original_request: request,
                            denial: &Denial::new(
                                ClientDenialCode::Denied,
                                EXECUTION_NONCE_PREFLIGHT_RETRY_REASON,
                            ),
                            cancelled: false,
                            matched_grant_index: Some(matched_grant_index),
                            metadata: metadata.clone(),
                            governed_admission: validated_governed_admission,
                        },
                    )?
                {
                    return Ok(response);
                }
                PreflightNonceSource::Mint
            }
        };

        self.build_execution_nonce_preflight_allow_response_with_metadata(
            original_signing,
            request,
            timestamp,
            Some(matched_grant_index),
            metadata,
            EXECUTION_NONCE_PREFLIGHT_RETRY_REASON,
            None,
            nonce,
            validated_governed_admission,
        )
    }

    pub(super) fn build_execution_nonce_authorization_reserving_response(
        &self,
        reserving: ExecutionNonceReservingResponse<'_>,
    ) -> Result<ToolCallResponse, KernelError> {
        let ExecutionNonceReservingResponse {
            original_signing,
            tenant,
            durable_admission,
            request,
            timestamp,
            matched_grant_index,
            budget_mutation,
            runtime_admission_metadata,
            reserved_payment_reference,
            budget_lease_acquired,
            nonce,
            validated_governed_admission,
        } = reserving;
        let authority =
            ResponseAuthority::authenticated(original_signing.0, tenant, original_signing.1);
        let (runtime_admission_metadata, runtime_release_confirmed) = if let Some(admission) =
            durable_admission
        {
            // A caller's Ready reservation retains its original operation
            // custody. It is not a pre-dispatch denial or nonce preflight.
            // Validate physical episodes before acknowledging retention.
            if admission.state()
                != crate::admission_operation::AdmissionOperationState::ReadyToDispatch
                || !matches!(&nonce, PreflightNonceSource::Durable(value) if admission.issued_nonce() == Some(value.as_ref()))
            {
                return Err(KernelError::DurableAdmission(
                    "caller reservation response lost its original nonce owner".into(),
                ));
            }
            self.read_caller_participant_custody(
                admission,
                matched_grant_index,
                self.read_authority_time()?.get(),
            )?;
            (runtime_admission_metadata, true)
        } else {
            self.release_runtime_admission_reservations_for_pre_dispatch_denial(
                None,
                runtime_admission_metadata,
            )
        };
        if !runtime_release_confirmed {
            return self.build_deny_response_with_metadata_and_payee_binding(
                authority,
                request,
                &Denial::new(
                    ClientDenialCode::KernelUnavailable,
                    "execution nonce authorization cleanup could not be confirmed",
                ),
                timestamp,
                Some(matched_grant_index),
                RefusalReceiptMetadata::new(
                    runtime_admission_metadata,
                    IdentityDisposition::Terminal,
                ),
                validated_governed_admission,
            );
        }

        if matches!(budget_mutation, PreExecutionBudgetMutation::None) && budget_lease_acquired {
            let _threshold = self.require_cleanup_threshold(
                durable_admission.map(DurableToolAdmission::operation),
            )?;
            self.release_admitted_capability_budget(&request.capability)
                .map_err(KernelError::DelegationInvalid)?;
        }

        let budget_metadata = budget_mutation
            .durable_hold_result()
            .map(|charge| self.budget_execution_receipt_metadata(charge, None, None));
        let metadata = merge_metadata_objects(
            merge_metadata_objects(runtime_admission_metadata, budget_metadata),
            Some(serde_json::json!({
                "execution_nonce": {
                    "stage": "authorization",
                    "tool_dispatched": false,
                    "hold_disposition": "reserved"
                }
            })),
        );

        // A retained nonce belongs to a durable operation whose reservation the
        // admission authority governs; only a minted nonce stamps a standalone hold.
        let reserved_hold = match (&nonce, budget_mutation) {
            (PreflightNonceSource::Durable(_), _) => None,
            (PreflightNonceSource::Mint, PreExecutionBudgetMutation::Charge(charge)) => {
                Some(ReservedHoldStamp::Monetary {
                    charge,
                    payment_reference: reserved_payment_reference,
                })
            }
            (PreflightNonceSource::Mint, PreExecutionBudgetMutation::InvocationHold(charge)) => {
                Some(ReservedHoldStamp::Monetary {
                    charge,
                    payment_reference: reserved_payment_reference,
                })
            }
            (
                PreflightNonceSource::Mint,
                PreExecutionBudgetMutation::Invocation { grant_index },
            ) => Some(ReservedHoldStamp::Invocation {
                hold_id: format!(
                    "budget-hold:{}:{}:{}",
                    request.request_id, request.capability.id, grant_index
                ),
                grant_index: *grant_index,
            }),
            (PreflightNonceSource::Mint, PreExecutionBudgetMutation::None) => None,
        };

        self.build_execution_nonce_preflight_allow_response_with_metadata(
            original_signing,
            request,
            timestamp,
            Some(matched_grant_index),
            metadata,
            EXECUTION_NONCE_AUTHORIZATION_RESERVED_REASON,
            reserved_hold,
            nonce,
            validated_governed_admission,
        )
    }
}

#[cfg(test)]
mod delivery_candidate_tests {
    use super::*;

    fn grant(constraints: Vec<Constraint>) -> ToolGrant {
        ToolGrant {
            server_id: "server".to_owned(),
            tool_name: "tool".to_owned(),
            operations: vec![Operation::Invoke],
            constraints,
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }
    }

    fn matching(index: usize, grant: &ToolGrant) -> MatchingGrant<'_> {
        MatchingGrant {
            index,
            grant,
            specificity: (0, 0, 0),
        }
    }

    #[test]
    fn delivery_candidate_policy_is_singular_closed_and_canonical() {
        let digest = chio_core::crypto::sha256_hex(b"delivery");
        let marked = grant(vec![Constraint::OutputDigestSha256(digest.clone())]);
        let sibling = grant(Vec::new());
        assert_eq!(
            required_delivery_grant_index(&[matching(3, &marked), matching(7, &sibling)]),
            Ok(Some(3))
        );
        assert_eq!(
            delivery_marked_selection_denial(&[matching(3, &marked), matching(7, &sibling)], 7,),
            Some("a delivery-marked grant cannot be bypassed by sibling grant selection")
        );

        let second = grant(vec![Constraint::OutputDigestSha256(digest)]);
        assert_eq!(
            required_delivery_grant_index(&[matching(3, &marked), matching(7, &second)]),
            Err("delivery-marked grant candidates are ambiguous for this call")
        );

        let malformed = grant(vec![Constraint::OutputDigestSha256("zz".to_owned())]);
        assert_eq!(
            required_delivery_grant_index(&[matching(3, &malformed)]),
            Err("a committed output digest must be canonical lowercase sha-256 hex")
        );
    }

    #[test]
    fn purchase_marked_delivery_requires_one_matching_grant() {
        let purchase = grant(vec![
            Constraint::OutputDigestSha256(chio_core::crypto::sha256_hex(b"delivery")),
            Constraint::RequireFindingPurchase(Box::new(
                chio_core::capability::scope::FindingPurchaseMarkerV1 {
                    finding_id: "finding-1".to_owned(),
                    listing_id: "listing-1".to_owned(),
                    settlement:
                        chio_core::capability::scope::FindingSettlementSelector::LocalReversibleHold,
                },
            )),
        ]);
        let sibling = grant(Vec::new());
        assert_eq!(
            required_delivery_grant_index(&[matching(1, &purchase), matching(2, &sibling)]),
            Err("a purchase-marked call requires exactly one matching grant")
        );
        assert_eq!(
            required_delivery_grant_index(&[matching(1, &purchase)]),
            Ok(Some(1))
        );
    }
}

#[cfg(test)]
#[path = "replayed_cancellation_tests.rs"]
mod replayed_cancellation_tests;
