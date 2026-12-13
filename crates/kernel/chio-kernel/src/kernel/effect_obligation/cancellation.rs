//! A cancellation is owned by one ordinary dispatch. Before dispatch the
//! kernel validates the entire template. The queued record retains public
//! evidence only. Recovery selects the installed slots once, after time and
//! any ambiguous write have been resolved.

pub(super) mod live;
pub(in crate::kernel) use live::ReturnAttempt;

use std::sync::Arc;

use arc_swap::ArcSwap;
use chio_core_types::crypto::AuthorityRole;
use chio_core_types::receipt::metadata::BUDGET_AUTHORITY_METADATA_KEY;
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use chio_kernel_core::{
    MatchedGrant, NativeCancellationAdmission, NativeCancellationBinding,
    NativeCancellationPayment, ReceiptSigningError,
};
use serde_json::Value;

use super::{
    DischargeBinding, PostEffectInputs, PostEffectPreparation, PreparedFaultReceipt,
    RecoveryBinding,
};
use crate::kernel::authorities::{FrozenSignerIdentityV1, KernelAuthoritySnapshot};
use crate::kernel::{ChioKernel, PreExecutionBudgetMutation};
use crate::payment::{PaymentAuthorization, PaymentAuthorizationState};
use crate::{ChioReceipt, ChioReceiptBody, KernelError};

/// The projection installed by the kernel cannot be constructed by a caller
/// holding a receipt body or even a verified capability alone.
pub(in crate::kernel) struct FaultAttempt<'a> {
    admission: &'a NativeCancellationAdmission,
}

impl<'a> FaultAttempt<'a> {
    pub(in crate::kernel) fn project(
        self,
    ) -> Result<&'a NativeCancellationAdmission, ReceiptSigningError> {
        Ok(self.admission)
    }
}

/// The full charge metadata needed by payee verification is not available at
/// dispatch. Preserve the observed payment state separately from that input.
pub(super) fn payment_metadata(authorization: &PaymentAuthorization) -> Value {
    match authorization.state {
        PaymentAuthorizationState::Held => serde_json::json!({
            "financial": {
                "payment_reference": authorization.authorization_id,
                "payment_authorization_retained": true
            }
        }),
        PaymentAuthorizationState::PrepaidFinal => {
            let original = crate::payment::ReceiptSettlement::from_authorization(authorization);
            serde_json::json!({
                "financial": {
                    "payment_reference": original.payment_reference,
                    "settlement_status": original.settlement_status
                }
            })
        }
    }
}

struct OriginalEconomics {
    // Invocation-only holds have no financial block. Preserve their original
    // kind and reservation as well as the payment state and public projection.
    mutation: String,
    budget: Option<Value>,
    payment: Option<(String, PaymentAuthorizationState)>,
}

impl OriginalEconomics {
    fn mutation_digest(budget: &PreExecutionBudgetMutation) -> Result<String, KernelError> {
        let kind = match budget {
            PreExecutionBudgetMutation::None => "none",
            PreExecutionBudgetMutation::Invocation { .. } => "invocation",
            PreExecutionBudgetMutation::InvocationHold(_) => "invocation_hold",
            PreExecutionBudgetMutation::Charge(_) => "charge",
        };
        let hold = budget.durable_hold_result().map(|charge| {
            (
                charge.grant_index,
                &charge.budget_hold_id,
                charge.cleanup_custody,
                charge
                    .authorize_metadata
                    .authority
                    .as_ref()
                    .map(|authority| {
                        (
                            &authority.authority_id,
                            &authority.lease_id,
                            authority.lease_epoch,
                        )
                    }),
                &charge.authorize_metadata.event_id,
                charge.authorize_metadata.budget_commit_index,
                charge.cost_charged,
                &charge.currency,
                charge.budget_total,
                charge.new_committed_cost_units,
            )
        });
        let invocation = match budget {
            PreExecutionBudgetMutation::Invocation { grant_index } => Some(*grant_index),
            _ => None,
        };
        chio_core::canonical_json_bytes(&(kind, invocation, hold))
            .map(|bytes| chio_core::crypto::sha256_hex(&bytes))
            .map_err(|_| RecoveryBinding::mismatch())
    }

    fn capture(
        kernel: &ChioKernel,
        budget: &PreExecutionBudgetMutation,
        payment: Option<&PaymentAuthorization>,
    ) -> Result<Self, KernelError> {
        let mutation = Self::mutation_digest(budget)?;
        let budget = budget
            .charge_result()
            .map(|charge| {
                // Project only the existing hold. No terminal event or new
                // mediated spend is authenticated by a dispatch cancellation.
                kernel
                    .budget_execution_receipt_metadata(charge, None, None)
                    .get(BUDGET_AUTHORITY_METADATA_KEY)
                    .cloned()
                    .ok_or_else(RecoveryBinding::mismatch)
            })
            .transpose()?;
        let payment = payment
            .map(|payment| {
                if payment.authorization_id.is_empty() {
                    return Err(RecoveryBinding::mismatch());
                }
                Ok((payment.authorization_id.clone(), payment.state))
            })
            .transpose()?;
        Ok(Self {
            mutation,
            budget,
            payment,
        })
    }

    fn payment(&self) -> Option<NativeCancellationPayment<'_>> {
        self.payment.as_ref().map(|(id, state)| match state {
            PaymentAuthorizationState::Held => NativeCancellationPayment::Held(id),
            PaymentAuthorizationState::PrepaidFinal => NativeCancellationPayment::PrepaidFinal(id),
        })
    }

    fn digest(&self) -> Result<chio_core::Hash, KernelError> {
        chio_core::canonical_json_bytes(&(&self.mutation, &self.budget, &self.payment))
            .map(|bytes| chio_core::sha256(&bytes))
            .map_err(|_| RecoveryBinding::mismatch())
    }
}

pub(super) struct Reservation {
    frozen: FrozenSignerIdentityV1,
    admission: NativeCancellationAdmission,
    holds: chio_core::Hash,
    live: Option<live::ReturnSeal>,
    evaluation_id: String,
    started_at_ms: u64,
}

fn select_grant<'v>(
    request: &crate::ToolCallRequest,
    verified: &'v chio_kernel_core::VerifiedCapability,
    grant_index: usize,
) -> Result<MatchedGrant<'v>, KernelError> {
    let mismatch = RecoveryBinding::mismatch;
    let cap = &request.capability;
    // Reproduce the pure native match, including model constraints.
    // Never select the first grant in place of the one already chosen.
    let selected = crate::resolve_required_matching_grants(
        cap,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )
    .map_err(|_| mismatch())?
    .into_iter()
    .find(|candidate| candidate.index == grant_index)
    .ok_or_else(mismatch)?;
    let raw = cap.scope.grants.get(selected.index).ok_or_else(mismatch)?;
    if !std::ptr::eq(raw, selected.grant) {
        return Err(mismatch());
    }
    Ok(MatchedGrant {
        grant: verified
            .scope()
            .grants
            .get(selected.index)
            .ok_or_else(mismatch)?,
        index: selected.index,
        specificity: selected.specificity,
    })
}

impl Reservation {
    pub(super) fn prepare(
        kernel: &ChioKernel,
        input: &PostEffectPreparation<'_>,
        binding: &DischargeBinding,
        tenant_id: Option<&str>,
        governed_request: Option<&Value>,
        template: &ChioReceiptBody,
    ) -> Result<Self, KernelError> {
        let mismatch = RecoveryBinding::mismatch;
        let request = input.request;
        let cap = &request.capability;
        if input.admission.is_some()
            || binding.operation_id.is_some()
            || !input.verified.matches_verified_token_body(cap)
            || input
                .security_context
                .is_some_and(|context| Some(context.as_v1().tenant_id().as_str()) != tenant_id)
        {
            return Err(mismatch());
        }
        crate::check_subject_binding(cap, &request.agent_id)?;
        kernel.validate_security_invocation_context_binding(
            request,
            input.security_context,
            input.session_id,
            input.snapshot,
        )?;
        let slots = input.snapshot.authorities();
        let role = AuthorityRole::Receipt;
        let frozen = slots.freeze(role).map_err(|_| mismatch())?;
        let pin = frozen.original_receipt_key(slots).ok_or_else(mismatch)?;
        if !input.snapshot.matches_active_key(role, pin) {
            return Err(mismatch());
        }

        let matched = select_grant(request, input.verified, binding.grant_index)?;
        let holds = OriginalEconomics::capture(kernel, input.budget, input.payment)?;
        let admission = NativeCancellationAdmission::from_native_match(
            NativeCancellationBinding {
                verified: input.verified,
                signer: pin.id(),
                request_id: &request.request_id,
                tenant_id,
                namespace: &binding.namespace,
                evaluation_id: &binding.evaluation_id,
                policy_hash: &binding.policy_hash,
                server_id: &request.server_id,
                tool_name: &request.tool_name,
                arguments: &request.arguments,
                grant_index: binding.grant_index,
                security_binding: cap.security_binding().map_err(|_| mismatch())?,
                payment: holds.payment(),
                budget_authority: holds.budget.as_ref(),
                governed_request,
                started_at_ms: input.evaluation_started_at,
            },
            matched,
            template,
        )
        .map_err(|_| mismatch())?;
        Ok(Self {
            frozen,
            admission,
            holds: holds.digest()?,
            live: Some(live::ReturnSeal::capture(
                input.metadata,
                input.evidence,
                governed_request,
                template,
            )?),
            evaluation_id: binding.evaluation_id.clone(),
            started_at_ms: input.evaluation_started_at,
        })
    }
}

// Only the dispatch owner can move a reservation into the fault queue.
// A hand-built recovery binding remains verification-only.
impl PostEffectInputs<'_> {
    pub(super) fn arm_cancellation(&mut self, kernel: &ChioKernel) -> Result<(), KernelError> {
        let mismatch = RecoveryBinding::mismatch;
        if let Some(admission) = self.admission.as_ref() {
            // This effect belongs to the already committed durable operation.
            // It must not acquire an ordinary cancellation slot.
            if self.return_context.is_none()
                || self.prepared.binding.operation_id.as_deref() != Some(admission.operation_id())
                || self.prepared.cancellation.is_some()
                || self.prepared.original.cancellation.is_some()
            {
                return Err(mismatch());
            }
            return Ok(());
        }
        self.original_binding()?;
        let reserved = self.prepared.cancellation.as_ref().ok_or_else(mismatch)?;
        if self.prepared.original.cancellation.is_some()
            || OriginalEconomics::capture(kernel, &self.budget, self.payment.as_ref())?.digest()?
                != reserved.holds
        {
            return Err(mismatch());
        }
        let reserved = self.prepared.cancellation.take().ok_or_else(mismatch)?;
        self.prepared.original.cancellation = Some(ArmedCancellation {
            reserved,
            failure: None,
        });
        Ok(())
    }
}

pub(super) struct ArmedCancellation {
    reserved: Reservation,
    failure: Option<Failure>,
}

struct Failure {
    step: &'static str,
    code: String,
    prior: Option<String>,
    observed_at: Option<u64>,
}

impl ArmedCancellation {
    // Capture these facts from the failure and the authoritative clock,
    // separately from the otherwise mutable receipt template.
    pub(super) fn observe_failure(
        &mut self,
        step: &'static str,
        code: &str,
        prior: Option<&str>,
        observed_at: Option<u64>,
    ) {
        self.failure = Some(Failure {
            step,
            code: code.to_owned(),
            prior: prior.map(str::to_owned),
            observed_at,
        });
    }

    fn matches_fault(&self, fault: &PreparedFaultReceipt) -> bool {
        let Some(observed) = fault
            .body
            .metadata
            .as_ref()
            .and_then(|v| v.get("chio_runtime"))
            .and_then(|v| v.get(crate::kernel::runtime_field::POST_EFFECT_FAULT))
        else {
            return false;
        };
        let Some(failure) = &self.failure else {
            return fault.body.timestamp == 0
                && observed.get("step").and_then(Value::as_str) == Some("drop")
                && observed.get("observed_at").is_none();
        };
        observed.get("step").and_then(Value::as_str) == Some(failure.step)
            && observed.get("code").and_then(Value::as_str) == Some(failure.code.as_str())
            && observed.get("original_receipt_id").and_then(Value::as_str)
                == failure.prior.as_deref()
            && observed.get("observed_at").and_then(Value::as_u64) == failure.observed_at
            && fault.body.timestamp == failure.observed_at.unwrap_or_default() / 1_000
    }
}

/// Share the kernel's single publication point. No generation or previous
/// signer is cached by the worker. A reload affects the next recovery attempt.
pub(super) struct CancellationAuthorities(Arc<ArcSwap<KernelAuthoritySnapshot>>);

impl CancellationAuthorities {
    pub(super) fn new(current: &Arc<ArcSwap<KernelAuthoritySnapshot>>) -> Self {
        Self(Arc::clone(current))
    }

    pub(super) fn same_source(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn sign_child(
        &self,
        pending: &mut super::PendingChildReceipt,
        now_ms: u64,
    ) -> Result<(), KernelError> {
        let current = self.0.load_full();
        pending.sign_reserved(&current, now_ms)
    }

    pub(super) fn sign(
        &self,
        original: &RecoveryBinding,
        fault: &PreparedFaultReceipt,
        now_ms: u64,
    ) -> Result<ChioReceipt, KernelError> {
        let armed = original
            .cancellation
            .as_ref()
            .ok_or_else(RecoveryBinding::mismatch)?;
        if !armed.matches_fault(fault)
            || now_ms < armed.reserved.started_at_ms
            || armed
                .failure
                .as_ref()
                .and_then(|failure| failure.observed_at)
                .is_some_and(|observed| now_ms < observed)
        {
            return Err(RecoveryBinding::mismatch());
        }
        let current = self.0.load_full();
        let slots = current.authorities();
        let frozen = &armed.reserved.frozen;
        if frozen.role() != AuthorityRole::Receipt
            || slots.require_frozen(frozen).is_err()
            || !frozen.original_receipt_key(slots).is_some_and(|pin| {
                pin.id() == original.key().id()
                    && pin.as_bytes() == original.key().as_bytes()
                    && current.matches_active_key(AuthorityRole::Receipt, pin)
            })
        {
            return Err(KernelError::OperationConflict {
                operation_id: armed.reserved.evaluation_id.clone(),
            });
        }
        let mut body = fault.body.clone();
        body.timestamp = now_ms / 1_000;
        let signer = slots
            .cancellation_receipt()
            .map_err(|_| RecoveryBinding::mismatch())?;
        signer
            .sign_with_handle(
                FaultAttempt {
                    admission: &armed.reserved.admission,
                },
                body,
                ReceiptSigningHandle::from_content_preimage(fault.canonical_content.clone()),
            )
            .map_err(|error| {
                KernelError::ReceiptSigningFailed(format!("post-effect cancellation: {error:?}"))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget_store::{
        BudgetAuthorityProfile, BudgetCommitMetadata, BudgetEventAuthority, BudgetGuaranteeLevel,
        BudgetHoldCleanupCustody, BudgetMeteringProfile,
    };
    use crate::kernel::BudgetChargeResult;

    #[test]
    fn invocation_hold_binds_cleanup_custody_and_full_lease_even_without_a_charge() {
        let authority = BudgetEventAuthority {
            authority_id: "budget".into(),
            lease_id: "lease".into(),
            lease_epoch: 7,
        };
        let digest = |custody, authority| {
            let mutation = PreExecutionBudgetMutation::InvocationHold(BudgetChargeResult {
                cleanup_custody: custody,
                grant_index: 1,
                cost_charged: 0,
                currency: "USD".into(),
                budget_total: None,
                new_committed_cost_units: 0,
                budget_hold_id: "invocation-only".into(),
                authorize_metadata: BudgetCommitMetadata {
                    authority,
                    guarantee_level: BudgetGuaranteeLevel::SingleNodeAtomic,
                    budget_profile: BudgetAuthorityProfile::AuthoritativeHoldEvent,
                    metering_profile: BudgetMeteringProfile::MaxCostPreauthorizeThenReconcileActual,
                    budget_commit_index: Some(11),
                    event_id: Some("authorize".into()),
                    recorded_at_unix_seconds: Some(29),
                },
                invocation_capture: None,
            });
            assert!(mutation.charge_result().is_none());
            OriginalEconomics::mutation_digest(&mutation).expect("hold digest")
        };
        let fresh = BudgetHoldCleanupCustody::Fresh;
        let expected = digest(fresh, Some(authority.clone()));
        assert_eq!(expected, digest(fresh, Some(authority.clone())));
        for custody in [
            BudgetHoldCleanupCustody::Replayed,
            BudgetHoldCleanupCustody::Unknown,
        ] {
            assert_ne!(expected, digest(custody, Some(authority.clone())));
        }
        assert_ne!(expected, digest(fresh, None));
        for replacement in [
            BudgetEventAuthority {
                authority_id: "other".into(),
                ..authority.clone()
            },
            BudgetEventAuthority {
                lease_id: "another".into(),
                ..authority.clone()
            },
            BudgetEventAuthority {
                lease_epoch: 8,
                ..authority
            },
        ] {
            assert_ne!(expected, digest(fresh, Some(replacement)));
        }
    }
}
