//! Shared current issuer resolution for full and portable admission.
use super::*;
use crate::authority::CapabilityAuthority;
use crate::kernel::authorities::{publication::select_request, KernelAuthoritySnapshot};
use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey, RoleKeyResolver};

/// A historical verification pin is not permission to admit a capability.
/// Use this same restricted view for the token, direct root and signed lineage.
struct CurrentCapabilityIssuers<'a>(&'a KernelAuthoritySnapshot);

impl RoleKeyResolver for CurrentCapabilityIssuers<'_> {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        if role != AuthorityRole::Capability {
            return None;
        }
        self.0
            .current_capability_issuer(id)
            .filter(|key| key.id() == *id)
    }
}

impl ChioKernel {
    /// Standalone membership query. This does not check issuer lifetime or
    /// authenticate a token. In-flight requests must reuse their snapshot.
    pub fn capability_issuer_is_trusted(&self, issuer: &KeyId) -> bool {
        let snapshot = select_request(&self.authorities);
        self.capability_issuer_is_trusted_in(&snapshot, issuer)
    }

    pub(crate) fn capability_issuer_is_trusted_in(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        issuer: &KeyId,
    ) -> bool {
        self.capability_key_resolver(snapshot)
            .resolve(AuthorityRole::Capability, issuer)
            .is_some()
    }

    pub(crate) fn capability_key_resolver<'s>(
        &self,
        snapshot: &'s KernelAuthoritySnapshot,
    ) -> impl RoleKeyResolver + 's {
        CurrentCapabilityIssuers(snapshot)
    }

    pub(super) fn check_capability_issuer_lifecycle(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        capability: &CapabilityToken,
        now: u64,
    ) -> Result<(), CapabilityPreAdmissionError> {
        // Local profile only. The lifecycle hook can deny a current issuer,
        // never add one. A managed profile requires its own snapshot-bound
        // lifecycle check before activation.
        let issuer = self
            .capability_key_resolver(snapshot)
            .resolve(AuthorityRole::Capability, &capability.issuer)
            .ok_or(CapabilityPreAdmissionError::Verification(
                chio_kernel_core::CapabilityError::UntrustedIssuer,
            ))?;
        self.local_capability_authority(snapshot)
            .check_issuer_lifecycle(&issuer, capability.issued_at, now)
            .map_err(CapabilityPreAdmissionError::IssuerLifecycle)
    }
}

#[cfg(test)]
#[path = "issuer_trust/tests.rs"]
mod tests;
