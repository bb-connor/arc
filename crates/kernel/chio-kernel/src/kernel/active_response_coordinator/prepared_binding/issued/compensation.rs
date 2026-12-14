//! The exact cancellation transaction is the sole source of this attempt.
//! A retained tombstone can only corroborate its effect.
use super::*;
use crate::kernel::authorities::{publication::OriginalUsePermit, KernelAuthorities};
use crate::kernel::signing_task::signing_error;
use chio_core_types::crypto::PublicKey;
use chio_kernel_core::receipts::GovernedCompensationBinding;
use chio_kernel_core::{ReceiptOperation, ReceiptSigningError};

pub(in crate::kernel) struct GovernedCompensationAttempt<'a> {
    owner: &'a KernelAuthorities,
    binding: GovernedCompensationBinding<'a>,
}

impl<'a> GovernedCompensationAttempt<'a> {
    pub(in crate::kernel) fn belongs_to(&self, owner: &KernelAuthorities) -> bool {
        std::ptr::eq(self.owner, owner)
    }

    pub(in crate::kernel) fn project(
        self,
    ) -> Result<GovernedCompensationBinding<'a>, ReceiptSigningError> {
        Ok(self.binding)
    }
}

pub(in crate::kernel) struct IssuedGovernedCompensation<'a> {
    pub(in crate::kernel) origin: GovernedTerminalOrigin<'a>,
    pub(in crate::kernel) current: &'a AdmissionOperation,
    pub(in crate::kernel) pending: AdmissionOperation,
    pub(in crate::kernel) terminal: AdmissionOperation,
    pub(in crate::kernel) receipt: ChioReceipt,
    _in_use: OriginalUsePermit,
}

impl FreshActiveResponsePreparation {
    pub(super) fn finish_cancellation(
        &self,
        cancelled: &ApprovalReservation,
        key: &PublicKey,
        in_use: OriginalUsePermit,
        reason: &str,
    ) -> Result<(), KernelError> {
        let selection = &self.selection;
        let kernel = selection.kernel.as_ref();
        let request = selection.request.as_ref();
        let operator = selection.verified.operator.as_ref();
        let operation = &self.reserved;
        let origin = selection.terminal_origin(operation, cancelled)?;
        let approval = &origin.action;
        let tenant = request.response_plan().tenant_id.as_str();
        let intent = request
            .authorization()
            .governed_intent()
            .as_active_response_plan()
            .ok_or_else(|| active_response_internal("missing governed cancellation intent"))?;
        let draft = kernel.prepare_governed_compensation(
            operation,
            operator,
            tenant,
            reason,
            key,
            approval.action_id(),
        )?;
        let check_original = || {
            selection.require_owner(kernel, request)?;
            selection
                .original_threshold()
                .require_live_installation(&kernel.authority_snapshot())?;
            selection.check_state(operation, cancelled, ReplayReservationState::Cancelled)
        };
        check_original()?;
        let owner = selection.original.authorities();
        let attempt = GovernedCompensationAttempt {
            owner,
            binding: GovernedCompensationBinding {
                verified: operator,
                operator_token: request.authorization().operator_capability(),
                operation: ReceiptOperation {
                    request_id: operation.request_id(),
                    operation_id: Some(operation.operation_id()),
                    tenant_id: Some(tenant),
                    signer: key.id(),
                },
                ordered_effects: intent.ordered_effects(),
                coordinator_authority_id: operation.coordinator_authority_id(),
                request_binding_hash: operation.request_binding_hash(),
                policy_hash: operation.policy_hash(),
                authorization_capability_hash: operation.authorization_capability_hash(),
                terminal_version: draft.terminal.version(),
                reason,
                executor_key: selection.execution.executor_authority().subject(),
                receipt_key: key,
                approval_action_id: approval.action_id(),
                body: draft.body,
                visible: draft.visible,
            },
        };
        let receipt = owner
            .sign_governed_compensation(attempt)
            .map_err(signing_error)?;
        check_original()?;
        kernel.publish_governed_compensation(IssuedGovernedCompensation {
            origin,
            current: operation,
            pending: draft.pending,
            terminal: draft.terminal,
            receipt,
            _in_use: in_use,
        })
    }
}
