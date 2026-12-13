//! Issue only in the frame that still owns the classified commit and that
//! observed a fresh executor acknowledgement. Durable proof is read-only.
use super::*;
use crate::kernel::authorities::{
    publication::{acquire_original_use, OriginalUsePermit},
    KernelAuthorities,
};
use crate::kernel::signing_task::signing_error;
use chio_core_types::crypto::{AuthorityRole, PublicKey};
use chio_kernel_core::receipts::GovernedTerminalBinding;
use chio_kernel_core::{ReceiptOperation, ReceiptSigningError};

/// Neither a replay row nor a borrowed proof can mint this one-use attempt.
pub(in crate::kernel) struct GovernedTerminalAttempt<'a> {
    owner: &'a KernelAuthorities,
    binding: GovernedTerminalBinding<'a>,
}

impl<'a> GovernedTerminalAttempt<'a> {
    pub(in crate::kernel) fn belongs_to(&self, owner: &KernelAuthorities) -> bool {
        std::ptr::eq(self.owner, owner)
    }

    pub(in crate::kernel) fn project(
        self,
    ) -> Result<GovernedTerminalBinding<'a>, ReceiptSigningError> {
        Ok(self.binding)
    }
}

/// The outbox consumes the exact signed pair while the installation remains
/// pinned. The private permit also prevents manufacture outside this module.
pub(in crate::kernel) struct IssuedGovernedTerminal<'a> {
    pub(in crate::kernel) original: &'a KernelAuthoritySnapshot,
    pub(in crate::kernel) current: &'a AdmissionOperation,
    pub(in crate::kernel) executor_receipt: &'a ChioReceipt,
    pub(in crate::kernel) receipt: ChioReceipt,
    _in_use: OriginalUsePermit,
}

fn original_key(snapshot: &KernelAuthoritySnapshot) -> Result<&PublicKey, KernelError> {
    let owner = snapshot.authorities();
    let key = owner
        .freeze(AuthorityRole::Receipt)
        .map_err(|_| changed())?
        .original_receipt_key(owner)
        .filter(|key| snapshot.matches_active_key(AuthorityRole::Receipt, key))
        .ok_or_else(changed)?;
    Ok(key)
}

impl FreshActiveResponseCommit<'_> {
    /// The caller holds the installed executor's dispatch gate. Acquire
    /// before any work and keep the original-use permit through publication.
    pub(in crate::kernel::active_response_coordinator::prepared_binding) fn execute_and_finalize(
        self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, KernelError> {
        let selection = &self.selection;
        selection.require_owner(kernel, request)?;
        let original = selection.original.as_ref();
        let in_use = acquire_original_use(original).ok_or_else(changed)?;
        selection
            .original_threshold()
            .require_live_installation(&kernel.authority_snapshot())?;
        let key = original_key(original)?;
        let execution = &selection.execution;
        let executor = execution.executor_authority();
        kernel.validate_active_response_executor_enrollment(original, executor)?;
        kernel.validate_live_active_response_executor_roles(executor)?;
        kernel.validate_active_response_executor_roster(
            executor,
            &selection.verified.threshold_requirement,
        )?;
        kernel.ensure_receipt_persistence_ready()?;
        let installed = kernel
            .active_response_executor
            .as_ref()
            .ok_or_else(changed)?;
        let permit = ActiveResponseDispatchPermit {
            operation: self.committed.clone(),
            recovery: false,
        };
        // Run all waiting checks before the final live window check. An
        // existing executor record is not a fresh positive acknowledgement.
        selection.check_state(
            &permit.operation,
            &self.applied,
            ReplayReservationState::Committed,
        )?;
        selection.recheck_live(None)?;
        let evidence = installed
            .authority
            .execute_fresh_governed_active_response(execution)
            .map_err(executor_error::map_executor_dispatch_error)?;
        // Once the executor reported completion no later fault is proof
        // of a pre-dispatch rejection. Keep the same operation for recovery.
        self.finish_fresh_execution(&permit, &evidence, key, in_use)
            .map_err(|error| {
                active_response_internal(format!(
                    "governed execution completed but receipt publication is unresolved: {error}"
                ))
            })?;
        Ok(evidence)
    }

    fn finish_fresh_execution(
        &self,
        permit: &ActiveResponseDispatchPermit,
        evidence: &ActiveResponseExecutionEvidence,
        key: &PublicKey,
        in_use: OriginalUsePermit,
    ) -> Result<(), KernelError> {
        let selection = &self.selection;
        let kernel = selection.kernel;
        let request = selection.request;
        let original = selection.original.as_ref();
        let execution = &selection.execution;
        let operator = &selection.verified.operator;
        let tenant = request.response_plan().tenant_id.as_str();
        let intent = request
            .authorization()
            .governed_intent()
            .as_active_response_plan()
            .ok_or_else(changed)?;
        let executor_receipt = evidence.completion_receipt();
        let draft = kernel.prepare_governed_terminal(
            &self.committed,
            executor_receipt,
            operator,
            tenant,
            key,
        )?;
        // Preparation reads the journal and the clock. Corroborate the exact
        // classified history again after these callbacks, never re-authorize
        // a new effect using the current time.
        let proof = self.prove_terminal(kernel, request, permit, execution, evidence)?;
        let owner = original.authorities();
        let terminal = &draft.terminal;
        let attempt = GovernedTerminalAttempt {
            owner,
            binding: GovernedTerminalBinding {
                verified: &proof.commit.selection.verified.operator,
                operator_token: request.authorization().operator_capability(),
                operation: ReceiptOperation {
                    request_id: self.committed.request_id(),
                    operation_id: Some(self.committed.operation_id()),
                    tenant_id: Some(tenant),
                    signer: key.id(),
                },
                ordered_effects: intent.ordered_effects(),
                request_binding_hash: self.committed.request_binding_hash(),
                policy_hash: self.committed.policy_hash(),
                terminal_version: terminal.version(),
                executor_key: execution.executor_authority().subject(),
                executor_receipt: proof.completion.completion_receipt(),
                body: draft.body,
                visible: draft.visible,
            },
        };
        let receipt = owner
            .sign_governed_terminal(attempt)
            .map_err(signing_error)?;
        // A signing callback can outlive its lease. Do not stage the reply
        // unless the same dispatch and approval still own this operation.
        let checked = self.prove_terminal(kernel, request, permit, execution, evidence)?;
        kernel.publish_governed_terminal(IssuedGovernedTerminal {
            original,
            current: &checked.commit.committed,
            executor_receipt: checked.completion.completion_receipt(),
            receipt,
            _in_use: in_use,
        })
    }
}
