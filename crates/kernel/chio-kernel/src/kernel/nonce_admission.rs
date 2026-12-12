//! Kernel nonce configuration, validation and replay-store mediation.

use super::*;
use crate::kernel::authorities::KernelAuthoritySnapshot;

impl ChioKernel {
    /// Install an execution-nonce config and replay store.
    ///
    /// Once installed, every `Verdict::Allow` carries a short-lived signed
    /// nonce on `ToolCallResponse::execution_nonce`. Tool servers re-present
    /// that nonce via `ToolCallRequest::execution_nonce` and the kernel's
    /// `verify_presented_execution_nonce` helper (or directly via the
    /// free-standing `verify_execution_nonce` function) before executing.
    ///
    /// Set `config.require_nonce = true` to put the kernel into strict mode:
    /// any call that reaches `require_presented_execution_nonce` without a
    /// nonce is denied. When `require_nonce == false` the feature is opt-in
    /// per tool server.
    pub fn set_execution_nonce_store(
        &mut self,
        config: crate::execution_nonce::ExecutionNonceConfig,
        store: Box<dyn crate::execution_nonce::ExecutionNonceStore>,
    ) {
        self.execution_nonce_config = Some(config);
        self.execution_nonce_store = Some(store);
    }

    /// Returns `true` when execution-nonce strict mode is active.
    ///
    /// Strict mode requires every presented tool call to carry a fresh,
    /// valid, single-use nonce. When `false` the kernel is either not
    /// minting nonces at all (no config installed) or is in opt-in mode
    /// where tool servers can verify presented nonces but non-nonce calls
    /// are not outright rejected.
    #[must_use]
    pub fn execution_nonce_required(&self) -> bool {
        self.execution_nonce_config
            .as_ref()
            .is_some_and(|cfg| cfg.require_nonce)
    }

    /// Mint a signed execution nonce for an allow verdict.
    ///
    /// Returns `Ok(None)` when no config is installed (nonces disabled) or
    /// when this request already presented a nonce for execution. Otherwise
    /// returns `Ok(Some(nonce))` once configured. The nonce binding is
    /// derived from the capability subject, capability ID, target server/tool,
    /// and the canonical parameter hash embedded in the just-signed allow
    /// receipt so the verify-time check is always comparing apples to apples.
    pub(crate) fn mint_execution_nonce_for_allow(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        receipt: &ChioReceipt,
    ) -> Result<Option<Box<crate::execution_nonce::SignedExecutionNonce>>, KernelError> {
        self.mint_execution_nonce_for_allow_reserving(snapshot, request, cap, receipt, None)
    }

    pub(crate) fn mint_execution_nonce_for_allow_reserving(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        receipt: &ChioReceipt,
        reserved_hold_id: Option<&str>,
    ) -> Result<Option<Box<crate::execution_nonce::SignedExecutionNonce>>, KernelError> {
        if request.execution_nonce.is_some() {
            return Ok(None);
        }
        let Some(config) = self.execution_nonce_config.as_ref() else {
            return Ok(None);
        };
        let now = i64::try_from(self.trusted_now_millis()?.as_secs())
            .map_err(|_| chio_security_types::clock::ClockError::Overflow)?;
        let binding = crate::execution_nonce::NonceBinding {
            subject_id: cap.subject.to_hex(),
            request_id: request.request_id.clone(),
            capability_id: cap.id.clone(),
            tool_server: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            parameter_hash: receipt.action.parameter_hash.clone(),
        };
        let reserving_request_id = reserved_hold_id.map(|_| request.request_id.clone());
        let signed = self.sign_execution_nonce(
            snapshot,
            binding,
            reserved_hold_id.map(str::to_string),
            reserving_request_id,
            config,
            now,
        )?;
        Ok(Some(Box::new(signed)))
    }

    /// Sign with the Dispatch authority selected at request admission.
    pub(crate) fn sign_execution_nonce(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        binding: crate::execution_nonce::NonceBinding,
        reserved_hold_id: Option<String>,
        reserving_request_id: Option<String>,
        config: &crate::execution_nonce::ExecutionNonceConfig,
        now: i64,
    ) -> Result<crate::execution_nonce::SignedExecutionNonce, KernelError> {
        crate::execution_nonce::mint_execution_nonce_with_reservation(
            snapshot,
            binding,
            reserved_hold_id,
            reserving_request_id,
            config,
            now,
        )
    }

    /// Verify a caller-presented execution nonce against the
    /// expected binding, consuming it in the replay store on success.
    ///
    /// This standalone call selects the kernel's Dispatch authority once.
    /// Verification rejects stale, misbound, tampered or replayed nonces
    /// and fails if the replay store is unavailable.
    pub fn verify_presented_execution_nonce(
        &self,
        presented: &crate::execution_nonce::SignedExecutionNonce,
        expected: &crate::execution_nonce::NonceBinding,
    ) -> Result<(), crate::execution_nonce::ExecutionNonceError> {
        let snapshot = crate::kernel::authorities::publication::select_request(&self.authorities);
        self.verify_presented_execution_nonce_with_snapshot(&snapshot, presented, expected)
    }

    /// Verify within an existing request using its admission snapshot.
    pub(crate) fn verify_presented_execution_nonce_with_snapshot(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        presented: &crate::execution_nonce::SignedExecutionNonce,
        expected: &crate::execution_nonce::NonceBinding,
    ) -> Result<(), crate::execution_nonce::ExecutionNonceError> {
        let store = self.execution_nonce_store.as_deref().ok_or_else(|| {
            crate::execution_nonce::ExecutionNonceError::Store(Box::new(
                KernelError::InvalidConstraint(
                    "execution nonce store is not installed".to_string(),
                ),
            ))
        })?;
        let now = i64::try_from(
            self.trusted_now_millis()
                .map_err(crate::execution_nonce::ExecutionNonceError::from_store)?
                .as_secs(),
        )
        .map_err(|_| {
            crate::execution_nonce::ExecutionNonceError::Clock(
                chio_security_types::clock::ClockError::Overflow,
            )
        })?;
        crate::execution_nonce::verify_execution_nonce(presented, snapshot, expected, now, store)
    }

    /// Standalone dispatch gate using the kernel's selected Dispatch authority.
    ///
    /// Denies fail-closed when strict mode is configured and the request
    /// lacks a nonce. When strict mode is disabled, nonce presentation follows the configured
    /// tool-server policy. Any presented nonce is still
    /// verified and consumed so opt-in callers cannot bypass binding,
    /// expiry, signature, or replay checks.
    ///
    /// Returns `Ok(())` when:
    /// * no nonce is required and none was presented, OR
    /// * a nonce is presented, signed by this kernel, correctly bound,
    ///   non-expired, and has not been consumed.
    ///
    /// Returns `Err(KernelError::ExecutionNonce(...))` fail-closed otherwise.
    pub fn require_presented_execution_nonce(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
    ) -> Result<(), KernelError> {
        let snapshot = crate::kernel::authorities::publication::select_request(&self.authorities);
        self.reserve_presented_execution_nonce(&snapshot, request, cap)
    }

    pub(crate) fn validate_required_execution_nonce(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
    ) -> Result<(), KernelError> {
        self.validate_execution_nonce_non_consuming(
            snapshot,
            request,
            cap,
            self.trusted_now_millis()?.as_secs(),
        )
        .map(|_| ())
    }

    /// Strict-mode gate that knows which profile owns the presented nonce. A
    /// durable nonce operation bound its nonce to the retained issuance before
    /// any mutation, so only that verification counts; the standalone validator
    /// judges every other request.
    pub(crate) fn validate_required_execution_nonce_for_admission(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        durable_admission: Option<&DurableToolAdmission>,
    ) -> Result<(), KernelError> {
        match durable_admission {
            Some(admission) if admission.requires_execution_nonce() => {
                if request.execution_nonce.is_none() || admission.issued_execution_nonce().is_none()
                {
                    return Err(KernelError::Internal(
                        "execution nonce required but not bound to its durable issuance"
                            .to_string(),
                    ));
                }
                Ok(())
            }
            _ => self.validate_required_execution_nonce(snapshot, request, cap),
        }
    }

    pub(crate) fn reserve_presented_execution_nonce(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
    ) -> Result<(), KernelError> {
        let Some(validated) = self.validate_execution_nonce_non_consuming(
            snapshot,
            request,
            cap,
            self.trusted_now_millis()?.as_secs(),
        )?
        else {
            return Ok(());
        };
        let store = self.execution_nonce_store.as_deref().ok_or_else(|| {
            KernelError::Internal("execution nonce store is not installed".to_string())
        })?;
        let now = i64::try_from(self.trusted_now_millis()?.as_secs())
            .map_err(|_| chio_security_types::clock::ClockError::Overflow)?;
        crate::execution_nonce::reserve_execution_nonce(&validated, store, now)
            .map_err(KernelError::from)
    }

    /// Strict-mode nonce issuance gate.
    ///
    /// In strict mode, a request that reaches evaluation without a presented
    /// nonce is an authorization preflight. It may receive a freshly signed
    /// nonce, but it must not execute the target tool. Actual execution
    /// presents that nonce on a later request and consumes it immediately
    /// before dispatch.
    #[must_use]
    pub(crate) fn execution_nonce_preflight_required(&self, request: &ToolCallRequest) -> bool {
        self.execution_nonce_required() && request.execution_nonce.is_none()
    }

    pub(crate) fn validate_execution_nonce_non_consuming<'a>(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        request: &'a ToolCallRequest,
        cap: &CapabilityToken,
        now: u64,
    ) -> Result<Option<crate::execution_nonce::ValidatedExecutionNonce<'a>>, KernelError> {
        let presented = request.execution_nonce.as_ref();
        if !self.execution_nonce_required() && presented.is_none() {
            return Ok(None);
        }
        let presented = presented.ok_or(KernelError::ExecutionNonce(
            crate::execution_nonce::ExecutionNonceError::Missing,
        ))?;
        let _store = self.execution_nonce_store.as_deref().ok_or_else(|| {
            KernelError::Internal("execution nonce store is not installed".to_string())
        })?;
        let parameter_hash = ToolCallAction::from_parameters(request.arguments.clone())
            .map_err(|error| {
                KernelError::ReceiptSigningFailed(format!("failed to hash parameters: {error}"))
            })?
            .parameter_hash;
        let expected = crate::execution_nonce::NonceBinding {
            subject_id: cap.subject.to_hex(),
            capability_id: cap.id.clone(),
            tool_server: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            request_id: request.request_id.clone(),
            parameter_hash,
        };
        crate::execution_nonce::validate_execution_nonce(
            presented,
            snapshot,
            &expected,
            i64::try_from(now).map_err(|_| chio_security_types::clock::ClockError::Overflow)?,
        )
        .map(Some)
        .map_err(KernelError::from)
    }
}
