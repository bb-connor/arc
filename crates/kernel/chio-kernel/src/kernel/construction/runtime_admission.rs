//! Runtime admission policy and verifier configuration.

use super::{Arc, ChioKernel, Duration, Instant, KernelError, RuntimeAdmissionHook};

impl ChioKernel {
    /// Install a product-specific runtime admission hook. The hook runs after
    /// core authorization checks and guards, but before tool dispatch.
    pub fn set_runtime_admission_hook(&mut self, hook: Arc<dyn RuntimeAdmissionHook>) {
        self.runtime_admission_hook = Some(hook);
    }

    /// Require verified swarm authority for every tool call on this kernel.
    ///
    /// This is a monotonic deployment policy, not a caller-controlled request
    /// option. Missing context, a missing hook, or a hook without swarm support
    /// denies dispatch. Install a swarm-verifying runtime hook before serving.
    /// Replacing the hook cannot disable this requirement.
    pub fn require_swarm_admission(&mut self) {
        self.swarm_admission_required = true;
    }

    /// Whether this kernel requires swarm admission for every tool call.
    #[must_use]
    pub fn swarm_admission_required(&self) -> bool {
        self.swarm_admission_required
    }

    /// Set the maximum pre-dispatch wait for runtime-admission readiness.
    /// Values must be whole milliseconds, nonzero, and fit the monotonic clock.
    pub fn set_runtime_admission_readiness_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<(), KernelError> {
        let timeout_ms = u64::try_from(timeout.as_millis()).map_err(|_| {
            KernelError::InvalidConstraint(
                "runtime admission readiness timeout exceeds u64 milliseconds".to_string(),
            )
        })?;
        if timeout_ms == 0 {
            return Err(KernelError::InvalidConstraint(
                "runtime admission readiness timeout must be at least one millisecond".to_string(),
            ));
        }
        let aligned_timeout = Duration::from_millis(timeout_ms);
        if aligned_timeout != timeout {
            return Err(KernelError::InvalidConstraint(
                "runtime admission readiness timeout must use whole milliseconds".to_string(),
            ));
        }
        if Instant::now().checked_add(aligned_timeout).is_none() {
            return Err(KernelError::InvalidConstraint(
                "runtime admission readiness timeout exceeds the monotonic clock range".to_string(),
            ));
        }
        self.runtime_admission_readiness_timeout = aligned_timeout;
        Ok(())
    }

    /// Install the sole trusted parser and verifier for opaque supplemental
    /// authorization artifacts.
    pub fn set_supplemental_quota_verifier(
        &mut self,
        verifier: Arc<dyn crate::supplemental_quota::SupplementalQuotaVerifier>,
        binding: crate::supplemental_quota::SupplementalQuotaVerifierBinding,
    ) -> Result<(), crate::supplemental_quota::SupplementalQuotaError> {
        if self
            .supplemental_admission_participant
            .as_ref()
            .is_some_and(|participant| !participant.binding.matches_verifier(&binding))
        {
            return Err(
                crate::supplemental_quota::SupplementalQuotaError::ContextMismatch(
                    "supplemental participant verifier selection",
                ),
            );
        }
        self.supplemental_quota_verifier = Some(
            crate::supplemental_quota::SupplementalQuotaVerifierRuntime::new(verifier, binding)?,
        );
        Ok(())
    }

    /// Remove the product-specific runtime admission hook.
    pub fn clear_runtime_admission_hook(&mut self) {
        self.runtime_admission_hook = None;
    }
}
