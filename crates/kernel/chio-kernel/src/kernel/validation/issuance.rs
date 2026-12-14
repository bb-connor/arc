//! Capability issuance and response validation share kernel authority time.

use super::{CapabilityToken, ChioKernel, ChioScope, KernelError, SecurityInvocationContext};
use crate::authority::{CapabilityAuthority, LocalCapabilityAuthority};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use chio_core::crypto::{AuthorityRole, PublicKey};
use tracing::info;

/// Select only the installed signing slot. Other current issuers may verify
/// their own tokens, but cannot satisfy a response from this local issuance.
fn selected_issuance_key(snapshot: &KernelAuthoritySnapshot) -> Result<PublicKey, KernelError> {
    let id = snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .ok_or(KernelError::UntrustedIssuer)?;
    snapshot
        .current_capability_issuer(&id)
        .filter(|key| key.id() == id)
        .ok_or(KernelError::UntrustedIssuer)
}

impl ChioKernel {
    /// The local slot has no workload source. A workload-bound provider
    /// needs an authenticated binding path before it can issue here.
    pub(super) fn unbound_local_issuer<'s>(
        &self,
        snapshot: &'s KernelAuthoritySnapshot,
    ) -> Result<(LocalCapabilityAuthority<'s>, PublicKey), KernelError> {
        let issuer = selected_issuance_key(snapshot)?;
        let authority = self.local_capability_authority(snapshot);
        if authority.workload_binding().is_some() {
            return Err(KernelError::CapabilityIssuanceDenied(
                "local capability issuance cannot satisfy a workload binding".into(),
            ));
        }
        Ok((authority, issuer))
    }

    fn issue_unbound_local_capability(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        subject: &PublicKey,
        scope: &ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        crate::ensure_capability_issuance_supported(scope)?;
        if let Some(policy) = self.capability_issuance_policy.as_ref() {
            policy.authorize(subject, scope, ttl_seconds)?;
        }
        self.capability_issuance_now()?;
        let (authority, issuer) = self.unbound_local_issuer(snapshot)?;
        let capability = authority.issue_capability(subject, scope.clone(), ttl_seconds)?;
        let now = self.capability_issuance_now()?;
        crate::validate_issued_capability_response_with_binding_at(
            &capability,
            subject,
            scope,
            ttl_seconds,
            &issuer,
            now,
            crate::authority::DEFAULT_CAPABILITY_ISSUANCE_CLOCK_SKEW_SECONDS,
            None,
        )?;
        authority.check_issuer_lifecycle(&issuer, capability.issued_at, now)?;
        Ok(capability)
    }

    /// Issue a new capability for an agent.
    ///
    /// The signing slot and response pin share the request's snapshot.
    pub fn issue_capability(
        &self,
        subject: &chio_core::PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        let snapshot = self.authority_snapshot();
        if self.capability_issuance_admission_authority.is_some() {
            return Err(KernelError::CapabilityIssuanceDenied(
                "authoritative tenant and lineage context is required for capability issuance"
                    .to_string(),
            ));
        }
        let capability =
            self.issue_unbound_local_capability(&snapshot, subject, &scope, ttl_seconds)?;

        info!(
            capability_id = %capability.id,
            subject = %subject.id().to_hex(),
            ttl = ttl_seconds,
            issuer = %capability.issuer.to_hex(),
            "issuing capability"
        );

        self.record_observed_capability_snapshot(&capability)?;

        Ok(capability)
    }

    /// Apply tenant and lineage admission to local issuance. This checks the
    /// authenticated subject and freeze state without signing tenant, session
    /// or workload evidence into the returned capability.
    pub fn issue_capability_with_security_context(
        &self,
        subject: &chio_core::PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        security_context: &SecurityInvocationContext,
    ) -> Result<CapabilityToken, KernelError> {
        let snapshot = self.authority_snapshot();
        let admission = self
            .capability_issuance_admission_authority
            .as_ref()
            .ok_or_else(|| {
                KernelError::CapabilityIssuanceDenied(
                    "capability issuance admission authority is unavailable".to_string(),
                )
            })?;
        let context = security_context.as_v1();
        if context.context_generation() == 0
            || context.principal_id().as_str() != subject.id().to_hex()
        {
            return Err(KernelError::CapabilityIssuanceDenied(
                "capability issuance context does not bind the requested subject".to_string(),
            ));
        }
        let query = chio_security_types::ports::IssuanceFreezeAdmissionQuery {
            tenant_id: context.tenant_id().clone(),
            lineage_id: context.lineage_root_id().clone(),
            operation: chio_security_types::ports::CapabilityIssuanceOperation::Issue,
            parent_capability_id: None,
        };
        admission.authorize(&query).map_err(|error| {
            KernelError::CapabilityIssuanceDenied(format!(
                "active issuance freeze rejected capability admission: {error}"
            ))
        })?;

        let capability =
            self.issue_unbound_local_capability(&snapshot, subject, &scope, ttl_seconds)?;
        admission.authorize(&query).map_err(|error| {
            KernelError::CapabilityIssuanceDenied(format!(
                "active issuance freeze changed before capability publication: {error}"
            ))
        })?;

        info!(
            capability_id = %capability.id,
            subject = %subject.id().to_hex(),
            ttl = ttl_seconds,
            issuer = %capability.issuer.to_hex(),
            tenant = %context.tenant_id().as_str(),
            lineage = %context.lineage_root_id().as_str(),
            "issuing local capability after tenant and lineage admission"
        );
        self.record_observed_capability_snapshot(&capability)?;
        Ok(capability)
    }

    pub(super) fn validate_delegation_issuance_freeze(
        &self,
        capability: &CapabilityToken,
        parent_capability_id: &str,
        ancestors: &[chio_core::receipt::evidence::CapabilitySnapshot],
    ) -> Result<(), KernelError> {
        use chio_security_types::ports::{
            CapabilityIssuanceOperation, IssuanceFreezeAdmissionQuery, LineageId, RecordId,
            TenantId,
        };
        let denied = |error| {
            KernelError::CapabilityIssuanceDenied(format!(
                "invalid delegated capability security binding: {error}"
            ))
        };
        let binding = capability
            .security_binding()
            .map_err(|error| KernelError::CapabilityIssuanceDenied(error.to_string()))?;
        self.validate_delegation_ancestor_binding(binding.as_ref(), ancestors)?;
        let Some(binding) = binding else {
            if self.capability_issuance_admission_authority.is_some() {
                return Err(KernelError::CapabilityIssuanceDenied(
                    "signed tenant and lineage binding is required for delegation admission".into(),
                ));
            }
            return Ok(());
        };
        let authority = self
            .capability_issuance_admission_authority
            .as_ref()
            .ok_or_else(|| {
                KernelError::CapabilityIssuanceDenied(
                    "delegated capability issuance admission authority is unavailable".into(),
                )
            })?;
        let query = IssuanceFreezeAdmissionQuery {
            tenant_id: TenantId::new(binding.tenant_id).map_err(denied)?,
            lineage_id: LineageId::new(binding.lineage_id).map_err(denied)?,
            operation: CapabilityIssuanceOperation::Delegate,
            parent_capability_id: Some(RecordId::new(parent_capability_id).map_err(denied)?),
        };
        authority.authorize(&query).map_err(|error| {
            KernelError::CapabilityIssuanceDenied(format!(
                "active issuance freeze rejected delegated capability admission: {error}"
            ))
        })
    }

    fn validate_delegation_ancestor_binding(
        &self,
        binding: Option<&chio_core::capability::caveat::CapabilitySecurityBinding>,
        ancestors: &[chio_core::receipt::evidence::CapabilitySnapshot],
    ) -> Result<(), KernelError> {
        let evidence_required =
            binding.is_some() || self.capability_issuance_admission_authority.is_some();
        for ancestor in ancestors.iter().rev() {
            let Some(token) = ancestor.signed_capability.as_ref() else {
                if evidence_required {
                    return Err(KernelError::CapabilityIssuanceDenied(format!(
                        "delegation ancestor {} has no signed tenant and lineage evidence",
                        ancestor.capability_id
                    )));
                }
                continue;
            };
            let Some(ancestor_binding) = token
                .security_binding()
                .map_err(|error| KernelError::CapabilityIssuanceDenied(error.to_string()))?
            else {
                continue;
            };
            match binding {
                Some(binding)
                    if binding.tenant_id == ancestor_binding.tenant_id
                        && binding.lineage_id == ancestor_binding.lineage_id => {}
                Some(_) => {
                    return Err(KernelError::CapabilityIssuanceDenied(format!(
                        "delegated capability tenant and lineage binding differs from ancestor {}",
                        ancestor.capability_id
                    )));
                }
                None => {
                    return Err(KernelError::CapabilityIssuanceDenied(format!(
                        "delegated capability omits the tenant and lineage binding of ancestor {}",
                        ancestor.capability_id
                    )));
                }
            }
        }
        Ok(())
    }

    fn capability_issuance_now(&self) -> Result<u64, KernelError> {
        self.read_authority_time()
            .map(|time| time.as_secs())
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::{selected_issuance_key, AuthorityRole, KernelAuthoritySnapshot};
    use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
    use chio_core::crypto::{KeySet, Keypair, RoleKeyResolver, Signer};
    use std::{collections::BTreeMap, sync::Arc};

    #[test]
    fn local_issuance_pin_excludes_other_current_and_retired_issuers(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let peer = Keypair::from_seed(&[17; 32]).public_key();
        let issuers = KeySet::from_untrusted_keys([peer.clone()])?;
        let first = KernelAuthoritySnapshot::new(
            Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
                [18; 32],
            ))?),
            &BTreeMap::new(),
            &issuers,
        )?;
        let selected = selected_issuance_key(&first)?;
        assert_eq!(selected, first.authorities().capability().public_key()?);
        assert_eq!(
            first.current_capability_issuer(&peer.id()).as_ref(),
            Some(&peer)
        );
        assert_ne!(selected, peer);

        let history = BTreeMap::from([(
            AuthorityRole::Capability,
            KeySet::from_untrusted_keys([selected.clone()])?,
        )]);
        let next = first.next(
            Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
                [19; 32],
            ))?),
            &history,
            &issuers,
        )?;
        assert_eq!(
            next.resolve(AuthorityRole::Capability, &selected.id())
                .as_ref(),
            Some(&selected)
        );
        assert_eq!(next.current_capability_issuer(&selected.id()), None);
        let replacement = selected_issuance_key(&next)?;
        assert_eq!(replacement, next.authorities().capability().public_key()?);
        assert_ne!(replacement, peer);
        assert_ne!(replacement, selected);
        assert_eq!(selected_issuance_key(&first)?, selected);
        Ok(())
    }
}
