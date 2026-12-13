//! A durable terminal consumes the original host selection, never an Allow
//! permit, replay row, caller-supplied key, or proposed receipt as authority.

use super::*;
use crate::admission_operation::AdmissionRecoveryLease;
use crate::kernel::authorities::KernelAuthorities;
use crate::kernel::signing_task::signing_error;
use crate::payment::{
    PaymentJournalRecord, PaymentJournalState, PaymentRailMode, PaymentSettleAction,
};
use chio_core_types::receipt::body::ChioReceiptBody;
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use chio_kernel_core::{
    DurableTerminalBinding, MatchedGrant, ReceiptOperation, ReceiptSigningError,
};
use serde_json::Value;

#[path = "signing_custody.rs"]
mod custody;

// No Clone, deserializer or public constructor. The Receipt slot accepts
// only this type and consumes the body and its checked preimage together.
pub(in crate::kernel) struct DurableTerminalAttempt<'a> {
    owner: &'a KernelAuthorities,
    binding: DurableTerminalBinding<'a>,
}

impl<'a> DurableTerminalAttempt<'a> {
    pub(in crate::kernel) fn belongs_to(&self, owner: &KernelAuthorities) -> bool {
        std::ptr::eq(self.owner, owner)
    }

    pub(in crate::kernel) fn project(
        self,
    ) -> Result<DurableTerminalBinding<'a>, ReceiptSigningError> {
        Ok(self.binding)
    }
}

/// These are independent inputs of the finalizer, fixed before body assembly.
/// Reuse the exact records on both sides of the unlocked signing callback.
pub(super) struct TerminalEvidence<'a> {
    pub(super) snapshot: &'a KernelAuthoritySnapshot,
    pub(super) verified: &'a VerifiedCapability,
    pub(super) original: &'a OriginalAdmissionAuthority,
    pub(super) admission: &'a DurableToolAdmission,
    pub(super) request: &'a ToolCallRequest,
    pub(super) returned: &'a DurableToolReturn,
    pub(super) context: &'a AdmissionProjectionContext,
    pub(super) lease: &'a AdmissionRecoveryLease,
    pub(super) outcome: &'a ToolOutcomeRecordV1,
    pub(super) evaluation: &'a PostReturnEvaluationRecordV1,
    pub(super) resolved: &'a ReceiptContent,
    pub(super) decision: &'a Decision,
    pub(super) delivered_value: bool,
    pub(super) incomplete: Option<&'a str>,
    pub(super) grant_index: usize,
    pub(super) journal: Option<&'a PaymentJournalRecord>,
    pub(super) financial: Option<&'a Value>,
    pub(super) projection: &'a Value,
}

fn mismatch() -> KernelError {
    DurableAdmissionRuntime::authority_mismatch()
}

impl DurableAdmissionRuntime {
    // The operation authority pins both public keys. Only the independently
    // enrolled full verification can provide the signer and original grant.
    pub(super) fn fresh_terminal_enrollment(
        &self,
        admission: &DurableToolAdmission,
        original: &OriginalAdmissionAuthority,
    ) -> Result<OriginalToolRecovery, KernelError> {
        let binding = admission.operation.binding();
        original
            .require_binding(binding, AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.original_tool_recoveries
                .resolve(binding, AdmissionAuthorityUse::Fresh)
        }))
        .map_err(|_| Self::authority_mismatch())?
        .map_err(durable_store_error)
    }
}

impl<'a> TerminalEvidence<'a> {
    fn selected(&self) -> Result<MatchedGrant<'a>, KernelError> {
        let request = self.request;
        let retained = self
            .admission
            .original_retained_request()
            .ok_or_else(mismatch)?;
        let selected = resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )?
        .into_iter()
        .find(|candidate| {
            candidate.index == self.grant_index && self.admission.permits_matching_grant(candidate)
        })
        .ok_or_else(mismatch)?;
        let grant = self
            .verified
            .scope()
            .grants
            .get(selected.index)
            .ok_or_else(mismatch)?;
        if !self
            .verified
            .matches_verified_token_body(&request.capability)
            || request
                .capability
                .scope
                .grants
                .get(selected.index)
                .is_none_or(|raw| !std::ptr::eq(raw, selected.grant))
            || retained.retained_matching_grant(selected.index).is_none()
            || self
                .returned
                .raw
                .matched_grant_index()
                .map_err(tool_outcome_error)?
                != selected.index
            || self
                .admission
                .operation
                .budget_hold_id()
                .is_none_or(|hold| hold.as_str() != self.admission.budget_hold_id(selected.index))
        {
            return Err(mismatch());
        }
        Ok(MatchedGrant {
            index: selected.index,
            grant,
            specificity: selected.specificity,
        })
    }

    fn require_decision(&self, selected: MatchedGrant<'_>) -> Result<(), KernelError> {
        use chio_core::capability::scope::Constraint;

        let mut expected = None;
        for constraint in &selected.grant.constraints {
            match constraint {
                Constraint::OutputDigestSha256(value) => {
                    if expected.replace(value.as_str()).is_some() {
                        return Err(mismatch());
                    }
                }
                // Only the ordinary delivery contract is handled here. A
                // mutable finding status requires its own original evidence.
                Constraint::RequireFindingPurchase(_) | Constraint::RequireFindingRecovery(_) => {
                    return Err(mismatch())
                }
                _ => {}
            }
        }
        let actual = sha256_hex(&self.resolved.canonical_content);
        let ResolvedToolOutcomeV1::Resolved {
            post_guard_decision_digest,
            resolved_output,
            resolved_output_size_bytes,
            settlement_disposition,
            ..
        } = self.outcome.disposition()
        else {
            return Err(mismatch());
        };
        if actual != self.resolved.content_hash
            || resolved_output.digest().as_str() != actual
            || usize::try_from(*resolved_output_size_bytes).ok()
                != Some(self.resolved.canonical_content.len())
        {
            return Err(mismatch());
        }
        let contract = delivery_contract::evaluate_delivery(
            expected,
            &actual,
            self.delivered_value,
            &self.resolved.canonical_content,
            None,
        );
        let decision = match contract.denial {
            Some(denial) => {
                if !self.journal.is_some_and(|journal| {
                    matches!(settlement_disposition, SettlementDispositionV1::ContractualZeroCharge { currency } if currency == &journal.currency)
                        && journal.rail_mode == PaymentRailMode::ReversibleHold
                        && journal.release_authority.as_ref().is_some_and(|release| {
                            release.kind == crate::payment::PaymentReleaseAuthorityKind::ContractualZeroCharge
                                && release.operation_id == self.admission.operation_id()
                        })
                        && journal.settle_action == Some(PaymentSettleAction::Release)
                        && journal.settle_amount_units.is_none()
                }) {
                    return Err(mismatch());
                }
                Decision::Deny {
                    guard: denial.guard.into(),
                    reason: denial.message.into(),
                }
            }
            None => match self.incomplete {
                Some(reason) if !self.delivered_value => Decision::Incomplete {
                    reason: reason.into(),
                },
                None => Decision::Allow,
                _ => return Err(mismatch()),
            },
        };
        require_recorded_decision(
            &actual,
            &decision,
            self.decision,
            post_guard_decision_digest,
        )
    }

    pub(super) fn sign(
        self,
        kernel: &ChioKernel,
        runtime: &DurableAdmissionRuntime,
        body: ChioReceiptBody,
        visible: Vec<u8>,
    ) -> Result<ChioReceipt, KernelError> {
        let binding = self.admission.operation.binding();
        let selected = self.selected()?;
        self.require_decision(selected)?;
        let persisted = binding.to_persisted();
        let tenant = persisted.authenticated_tenant_id.as_str();
        let tenant = (tenant != LOCAL_SYSTEM_TENANT_ID).then_some(tenant);
        let namespace = kernel.receipt_namespace_for_tenant(
            self.snapshot,
            tenant.map_or(ReceiptTenant::LocalSystem, ReceiptTenant::Authenticated),
        )?;
        let metadata = body.metadata.as_ref().ok_or_else(mismatch)?;
        let retained_metadata = self
            .returned
            .raw
            .receipt_metadata_snapshot()
            .ok_or_else(mismatch)?;
        if namespace.digest() != binding.request_namespace_digest()
            || body.action.parameter_hash != binding.action_parameter_hash().as_str()
            || metadata.get("financial") != self.financial
            || metadata.get("budget_authority").is_some()
            || metadata.get("governed_transaction").is_some()
            || (matches!(self.decision, Decision::Deny { .. }) && metadata.get("stream").is_some())
            || metadata.get("caller_delivery") != retained_metadata.get("caller_delivery")
            || metadata.get("attribution") != retained_metadata.get("attribution")
            || metadata
                .pointer("/chio_runtime/identity_disposition")
                .and_then(Value::as_str)
                != Some("terminal")
        {
            return Err(mismatch());
        }
        let owner = self.snapshot.authorities();
        let attempt = DurableTerminalAttempt {
            owner,
            binding: DurableTerminalBinding {
                verified: self.verified,
                selected,
                agent_id: &self.request.agent_id,
                operation: ReceiptOperation {
                    request_id: binding.request_id().as_str(),
                    tenant_id: tenant,
                    operation_id: Some(binding.operation_id().as_str()),
                    signer: self.original.receipt_key().id(),
                },
                namespace: namespace.digest().as_str(),
                policy_hash: binding.policy_hash().as_str(),
                server_id: &self.request.server_id,
                tool_name: &self.request.tool_name,
                arguments: &self.request.arguments,
                projection: self.projection,
                decision: self.decision,
                resolved: &self.resolved.canonical_content,
                delivered_value: self.delivered_value,
                body,
                visible: ReceiptSigningHandle::from_content_preimage(visible),
            },
        };
        self.recheck(kernel, runtime)?;
        let receipt = owner
            .sign_durable_terminal(attempt)
            .map_err(signing_error)?;
        self.recheck(kernel, runtime)?;
        Ok(receipt)
    }
}

fn require_recorded_decision(
    resolved_digest: &str,
    evaluated: &Decision,
    expected: &Decision,
    recorded: &AdmissionDigest,
) -> Result<(), KernelError> {
    let digest = admission_digest(
        "post_guard_decision_digest",
        &KernelOutputGuardDecision {
            schema: "chio.kernel-output-guard-decision.post-return.v1",
            resolved_output_digest: resolved_digest,
            decision: evaluated,
        },
    )?;
    if evaluated != expected || &digest != recorded {
        return Err(mismatch());
    }
    Ok(())
}

#[cfg(test)]
#[path = "signing_tests.rs"]
mod tests;
