//! Earliest exclusive deadline of the exact artifacts already verified by the
//! runtime hook. This module neither verifies signatures nor issues authority.

use super::*;
use chio_core_types::crypto::KeyId;
use chio_kernel::admission_operation::runtime_participant::RuntimeDispatchValidity;

impl<S: RuntimeAdmissionStore + Send + Sync> ChioRuntimeAdmissionHook<S> {
    pub(super) fn native_dispatch_validity(
        &self,
        now_unix_ms: u64,
        artifact_valid_until_unix_ms: u64,
    ) -> Result<RuntimeDispatchValidity, KernelError> {
        let mut until = self
            .profile
            .expires_at_unix_ms
            .min(artifact_valid_until_unix_ms);
        if let Some(trust) = &self.runtime_trust_input {
            until = until
                .min(trust.body.expires_at_unix_ms)
                .min(self.selected_key_deadline(
                    &trust.body.verifier_id,
                    &trust.body.key_id,
                    &trust.signer,
                )?);
        }
        RuntimeDispatchValidity::new(now_unix_ms, until)
            .map_err(|error| invalid(&error.to_string()))
    }

    fn selected_key_deadline(
        &self,
        verifier_id: &str,
        key_id: &str,
        signer: &KeyId,
    ) -> Result<u64, KernelError> {
        // Match exactly the key selected by the signature verifier. Unrelated
        // expired keys neither extend nor shorten the admitted artifact's life.
        self.trusted_verifier_keys
            .iter()
            .find(|key| {
                key.verifier_id == verifier_id
                    && key.key_id == key_id
                    && key.public_key.id() == *signer
            })
            .map(|key| key.valid_until_unix_ms)
            .ok_or_else(|| invalid("runtime dispatch lost its verified signing key"))
    }
}

fn invalid(message: &str) -> KernelError {
    KernelError::DurableAdmission(message.into())
}
