//! The executor is independently installed to attest its completion receipts.
//! Its identity in an operator capability does not enroll a Subject signer.

use super::{
    active_response_policy_denied, ActiveResponseExecutorAuthorityIdentity, ChioKernel,
    KernelAuthoritySnapshot, KernelError, PublicKey,
};
use chio_core::capability::threshold_approval::ThresholdApprovalRequirement;
use chio_core_types::crypto::{AuthorityRole, RoleKeyResolver};

impl ChioKernel {
    /// Both installation paths must finish these checks before draining or
    /// recovering durable state, advancing the floor or publishing a candidate.
    pub(in crate::kernel) fn preflight_active_response_executor(
        &self,
        identity: &ActiveResponseExecutorAuthorityIdentity,
        threshold_policy_authorities: &[PublicKey],
    ) -> Result<(), KernelError> {
        self.validate_active_response_executor_enrollment(&self.authority_snapshot(), identity)?;
        self.validate_active_response_executor_policy(identity, threshold_policy_authorities)?;
        if identity.generation() <= self.active_response_executor_generation_floor {
            return Err(KernelError::Internal(
                "active-response executor authority generation must increase on replacement"
                    .to_string(),
            ));
        }
        if let Some(installed) = self.active_response_executor.as_ref() {
            let operation_store = self.admission_operation_store.as_ref().ok_or_else(|| {
                KernelError::Internal(
                    "active-response executor rotation requires the durable operation store"
                        .to_string(),
                )
            })?;
            let incomplete = operation_store
                .count_unresolved_by_authority(
                    crate::security_admission_operation::AdmissionOperationKind::GovernedActiveResponse,
                    installed.identity.authority_id(),
                )
                .map_err(|error| {
                    KernelError::Internal(format!(
                        "active-response executor rotation audit failed: {error}"
                    ))
                })?;
            if incomplete != 0 {
                return Err(KernelError::Internal(format!(
                    "active-response executor rotation would strand {incomplete} incomplete admission operations"
                )));
            }
        }
        Ok(())
    }

    /// Check the original or proposed snapshot supplied by the caller. Neither
    /// current policy nor an extra snapshot read may replace a historical pin.
    pub(in crate::kernel) fn validate_active_response_executor_enrollment(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        executor: &ActiveResponseExecutorAuthorityIdentity,
    ) -> Result<(), KernelError> {
        let key = executor.subject();
        let expected =
            ActiveResponseExecutorAuthorityIdentity::derive_id(key.id(), executor.generation())
                .map_err(|error| active_response_policy_denied(error.to_string()))?;
        if executor.authority_id() != expected {
            return Err(active_response_policy_denied(
                "executor authority ID does not match its key and generation",
            ));
        }
        check_receipt_role(snapshot, key)
    }

    /// The coordinator supplies the actual policy roster, including eligible
    /// keys beyond the quorum. Do not resolve it again or inspect token keys.
    pub(in crate::kernel) fn validate_active_response_executor_roster(
        &self,
        executor: &ActiveResponseExecutorAuthorityIdentity,
        roster: &ThresholdApprovalRequirement,
    ) -> Result<(), KernelError> {
        reject_other_signers(
            executor.subject(),
            roster
                .eligible_approvers
                .iter()
                .map(|member| &member.public_key),
        )
    }

    /// Additional live vetoes are independent of the snapshot. A replacement
    /// publication must check the proposed policy keys in place of the old set.
    pub(in crate::kernel) fn validate_live_active_response_executor_roles(
        &self,
        executor: &ActiveResponseExecutorAuthorityIdentity,
    ) -> Result<(), KernelError> {
        self.validate_active_response_executor_policy(
            executor,
            &self.threshold_approval_policy_authorities,
        )
    }

    fn validate_active_response_executor_policy(
        &self,
        executor: &ActiveResponseExecutorAuthorityIdentity,
        threshold_policy_authorities: &[PublicKey],
    ) -> Result<(), KernelError> {
        let other_signers = self
            .governed_approvers
            .iter()
            .chain(threshold_policy_authorities)
            .chain(&self.active_response_submission_authority);
        #[cfg(feature = "finding-market")]
        let other_signers = other_signers.chain(&self.finding_pool_allocation_authority);
        reject_other_signers(executor.subject(), other_signers)
    }
}

/// The operator names the executor. The submitter actually signed a distinct
/// ActiveResponse statement, authenticated before these bindings were built.
pub(super) fn check_plan_keys(
    executor: &PublicKey,
    operator_subject: &PublicKey,
    submitter: &PublicKey,
) -> Result<(), KernelError> {
    if executor.id() != operator_subject.id() || executor.as_bytes() != operator_subject.as_bytes()
    {
        return Err(active_response_policy_denied(
            "operator capability subject does not match the configured active-response executor",
        ));
    }
    reject_other_signers(executor, std::iter::once(submitter))
}

fn check_receipt_role(keys: &dyn RoleKeyResolver, executor: &PublicKey) -> Result<(), KernelError> {
    let id = executor.id();
    for role in AuthorityRole::ALL {
        if keys.resolve(role, &id).is_some_and(|pin| {
            role != AuthorityRole::Receipt
                || pin.id() != id
                || pin.as_bytes() != executor.as_bytes()
        }) {
            return Err(active_response_policy_denied(
                "executor receipt key conflicts with the selected role pins",
            ));
        }
    }
    Ok(())
}

fn reject_other_signers<'a>(
    executor: &PublicKey,
    mut signers: impl Iterator<Item = &'a PublicKey>,
) -> Result<(), KernelError> {
    let id = executor.id();
    if signers.any(|key| key.id() == id || key.as_bytes() == executor.as_bytes()) {
        return Err(active_response_policy_denied(
            "executor receipt key is already assigned to another signing role",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
