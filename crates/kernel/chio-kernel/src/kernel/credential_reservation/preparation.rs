//! Read-only credential validation before any replay reservation is attempted.
//! A prepared value borrows its kernel and immutable request. It is not
//! serializable, durable custody, or an external execution authorization.

use super::*;
use crate::admission_operation::dpop_claim::DpopReplayCredentialV1;
use crate::admission_operation::governed_approval_claim::GovernedApprovalCredentialV1;
use crate::kernel::authorities::KernelAuthoritySnapshot;

pub(super) struct CredentialPreparationInput<'request> {
    /// Refresh advances the trusted time while retaining this exact selection.
    pub(super) snapshot: &'request KernelAuthoritySnapshot,
    pub(super) request: &'request ToolCallRequest,
    pub(super) cap: &'request CapabilityToken,
    pub(super) dpop_required: bool,
    pub(super) now: u64,
    pub(super) execution_nonce_credential: ExecutionNonceCredential,
    pub(super) require_governed_approval: bool,
}

/// Validated inputs for one consuming reservation attempt. Dropping this value
/// cannot release or consume a credential because preparation owns no marker.
pub(crate) struct PreparedDispatchCredentials<'kernel, 'request> {
    pub(super) kernel: &'kernel ChioKernel,
    pub(super) input: CredentialPreparationInput<'request>,
    pub(super) dpop_credential: Option<DpopReplayCredentialV1>,
    pub(super) execution_nonce: Option<crate::execution_nonce::ValidatedExecutionNonce<'request>>,
    pub(super) durable_nonce_presented: bool,
    pub(super) approval_intent_hash: Option<String>,
    verified_approval: Option<GovernedApprovalCredentialV1>,
}

impl<'kernel> PreparedDispatchCredentials<'kernel, '_> {
    /// Recheck the same immutable artifacts before the first mutation. The
    /// reservation remains on the originating kernel; no replacement request,
    /// capability, store, or authority can be supplied by the consumer.
    #[cfg(test)]
    pub(crate) fn reserve(self) -> Result<DispatchCredentialReservation<'kernel>, KernelError> {
        let refreshed = self.refresh()?;
        if (refreshed.approval_intent_hash.is_some()
            && refreshed.kernel.governed_approval_authority.is_some())
            || refreshed.dpop_credential.is_some()
        {
            return Err(KernelError::DurableAdmission(
                "operation-owned credentials require their exact admission episode".into(),
            ));
        }
        refreshed.reserve_checked(None, None)
    }

    pub(crate) fn refresh(self) -> Result<Self, KernelError> {
        let refreshed = self
            .kernel
            .prepare_credentials(CredentialPreparationInput {
                now: self
                    .kernel
                    .trusted_now_millis()?
                    .as_secs()
                    .max(self.input.now),
                ..self.input
            })?;
        Ok(refreshed)
    }

    pub(crate) fn validate_origin(
        &self,
        kernel: &ChioKernel,
        retained: &crate::admission_operation::RetainedToolAdmissionRequestV1,
    ) -> Result<(), KernelError> {
        if !std::ptr::eq(self.kernel, kernel) {
            return Err(KernelError::DurableAdmission(
                "prepared credentials belong to a different kernel".into(),
            ));
        }
        kernel.validate_original_authority_profile(retained)?;
        retained
            .validate_request_material(self.input.request)
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))
    }

    pub(crate) fn approval_credential(
        &self,
    ) -> Result<Option<GovernedApprovalCredentialV1>, KernelError> {
        if self
            .verified_approval
            .as_ref()
            .map(|credential| credential.intent_hash.as_str())
            != self.approval_intent_hash.as_deref()
            || self.verified_approval.is_some() != self.input.request.approval_token.is_some()
        {
            return Err(KernelError::DurableAdmission(
                "prepared approval credential mismatch".into(),
            ));
        }
        Ok(self.verified_approval.clone())
    }

    pub(crate) fn dpop_credential(&self) -> Option<&DpopReplayCredentialV1> {
        self.dpop_credential.as_ref()
    }

    /// Exclusive deadline of the original, verified artifacts. This is a
    /// restriction on dispatch, not a replacement for live reservation custody.
    pub(crate) fn valid_until_unix_ms(
        &self,
        nonce_binding: Option<&super::native_dispatch::VerifiedBoundExecutionNonceTime>,
    ) -> Result<u64, KernelError> {
        let invalid = |reason: &str| KernelError::DurableAdmission(reason.to_owned());
        let millis = |seconds: u64| {
            seconds
                .checked_mul(1000)
                .ok_or_else(|| invalid("credential deadline overflow"))
        };
        let mut deadline = millis(self.input.cap.expires_at)?;
        if let Some(approval) = self.approval_credential()? {
            deadline = deadline.min(millis(approval.expires_at_unix_secs)?);
        }
        for approval in &self.input.request.approval_tokens {
            deadline = deadline.min(millis(approval.expires_at)?);
        }
        if let Some(proposal) = self.input.request.threshold_approval_proposal.as_ref() {
            deadline = deadline.min(millis(proposal.body.proposal_deadline)?);
        }
        if let Some(dpop) = self.dpop_credential() {
            let exclusive = dpop
                .valid_through_unix_secs()
                .map_err(|error| invalid(&error.to_string()))?
                .checked_add(1)
                .ok_or_else(|| invalid("DPoP deadline overflow"))?;
            deadline = deadline.min(millis(exclusive)?);
        } else if self.input.dpop_required {
            return Err(invalid(
                "dispatch deadline requires operation-owned DPoP custody",
            ));
        }
        if let Some(nonce) = &self.input.request.execution_nonce {
            if let Some(binding) = nonce_binding {
                if !self.durable_nonce_presented || !binding.matches_nonce(nonce) {
                    return Err(invalid(
                        "nonce deadline cannot use another operation's binding",
                    ));
                }
                deadline = deadline.min(binding.approval_valid_until_unix_ms());
            } else {
                let seconds = u64::try_from(nonce.expires_at())
                    .map_err(|_| invalid("execution nonce deadline is invalid"))?;
                deadline = deadline.min(millis(seconds)?);
            }
        } else if nonce_binding.is_some() {
            return Err(invalid(
                "nonce binding cannot replace a missing presentation",
            ));
        }
        if let Some(grant) = &self.input.request.declassification_grant {
            // The grant expiry only shortens the deadline. The flow resolver
            // authenticates the issuer before any release is consumed.
            deadline = deadline.min(millis(grant.body().expires_at_unix_seconds())?);
        }
        Ok(deadline)
    }
}

impl ChioKernel {
    pub(crate) fn prepare_dispatch_credentials<'kernel, 'request>(
        &'kernel self,
        snapshot: &'request KernelAuthoritySnapshot,
        request: &'request ToolCallRequest,
        cap: &'request CapabilityToken,
        dpop_required: bool,
        now: u64,
        durable_execution_nonce: bool,
    ) -> Result<PreparedDispatchCredentials<'kernel, 'request>, KernelError> {
        self.prepare_credentials(CredentialPreparationInput {
            snapshot,
            request,
            cap,
            dpop_required,
            now,
            execution_nonce_credential: ExecutionNonceCredential::for_dispatch(
                durable_execution_nonce,
            ),
            require_governed_approval: false,
        })
    }

    pub(super) fn prepare_credentials<'kernel, 'request>(
        &'kernel self,
        input: CredentialPreparationInput<'request>,
    ) -> Result<PreparedDispatchCredentials<'kernel, 'request>, KernelError> {
        let CredentialPreparationInput {
            snapshot,
            request,
            cap,
            dpop_required,
            now,
            execution_nonce_credential,
            require_governed_approval,
        } = input;
        let dpop_credential = if dpop_required {
            self.operation_owned_dpop_authority()
                .ok_or(crate::dpop::DpopError::MissingAuthority)?;
            let proof = request
                .dpop_proof
                .as_ref()
                .ok_or(crate::dpop::DpopError::MissingProof)?;
            Some(DpopReplayCredentialV1::from_verified(
                self.verify_operation_owned_dpop(
                    snapshot,
                    proof,
                    cap,
                    &request.server_id,
                    &request.tool_name,
                    &request.arguments,
                )?,
            ))
        } else {
            None
        };

        let execution_nonce = match execution_nonce_credential {
            ExecutionNonceCredential::ReplayStore => {
                self.validate_execution_nonce_non_consuming(snapshot, request, cap, now)?
            }
            ExecutionNonceCredential::DurableParticipant
            | ExecutionNonceCredential::NotPresented => None,
        };
        let durable_nonce_presented = execution_nonce_credential
            == ExecutionNonceCredential::DurableParticipant
            && request.execution_nonce.is_some();
        let validated = self
            .validate_governed_approval_for_dispatch_non_consuming(snapshot, request, cap, now)?;
        let (approval_intent_hash, verified_approval) =
            match (validated, request.approval_token.as_ref()) {
                (Some((intent_hash, approver, keys)), Some(token)) => {
                    // Preserve the credential checked under this exact roster and
                    // snapshot. Later custody checks must not select a new key.
                    let credential =
                        GovernedApprovalCredentialV1::from_token(token, &approver, &keys)
                            .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
                    (Some(intent_hash), Some(credential))
                }
                (None, None) => (None, None),
                _ => {
                    return Err(KernelError::DurableAdmission(
                        "approval validation did not match the submitted token".into(),
                    ))
                }
            };
        if require_governed_approval && approval_intent_hash.is_none() {
            return Err(KernelError::GovernedTransactionDenied(
                "strict reserve-for-caller payment authorization requires a governed approval token"
                    .to_string(),
            ));
        }
        if approval_intent_hash.is_some() && self.governed_approval_authority.is_some() {
            self.verify_configured_governed_approval_authority()?;
        } else if approval_intent_hash.is_some() && self.approval_replay_store.is_none() {
            return Err(KernelError::GovernedTransactionDenied(
                "approval replay store not configured; denying as fail-closed".to_string(),
            ));
        }

        Ok(PreparedDispatchCredentials {
            kernel: self,
            input,
            dpop_credential,
            execution_nonce,
            durable_nonce_presented,
            approval_intent_hash,
            verified_approval,
        })
    }
}
