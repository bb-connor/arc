//! Receipt identity uses the same authenticated namespace as replay admission.

use super::*;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use chio_core_types::crypto::AuthorityRole;

// The store owns durable replay identity across signer rotation. Without a
// store, only the original request's selected Receipt slot names the kernel.
fn coordinator_authority(
    snapshot: &KernelAuthoritySnapshot,
    store_uuid: Option<&str>,
) -> Result<AdmissionIdentifier, KernelError> {
    let authority = match store_uuid {
        Some(uuid) => uuid.to_owned(),
        None => {
            let receipt = snapshot
                .authorities()
                .freeze(AuthorityRole::Receipt)
                .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
            format!("kernel:{}", receipt.key_id().to_hex())
        }
    };
    Ok(AdmissionIdentifier::try_new(
        "coordinator_authority_id",
        authority,
    )?)
}

fn authenticated_namespace(
    authority: AdmissionIdentifier,
    authenticated_tenant: Option<&str>,
) -> Result<AuthenticatedRequestNamespace, KernelError> {
    let tenant = authenticated_tenant.ok_or_else(|| {
        KernelError::DurableAdmission("authenticated receipt tenant is missing".into())
    })?;
    AuthenticatedRequestNamespace::from_authentication_context(authority, tenant)
        .map_err(Into::into)
}

impl ChioKernel {
    pub(in crate::kernel) fn require_unoccupied_receipt_identity(
        &self,
        request_id: &str,
        namespace: &AuthenticatedRequestNamespace,
    ) -> Result<(), KernelError> {
        let Some(runtime) = self.durable_admission_runtime.as_ref() else {
            return Ok(());
        };
        let key = crate::admission_operation::AdmissionReplayKey {
            request_namespace_digest: namespace.digest().clone(),
            request_id: AdmissionIdentifier::try_new("request_id", request_id)?,
        };
        let _mutation_guard = runtime.lock_mutations()?;
        if let Some(operation) = runtime
            .store
            .load_by_replay_key(&key)
            .map_err(durable_store_error)?
        {
            if self.is_emergency_stopped()
                && matches!(
                    operation.state(),
                    AdmissionOperationState::Finalizing | AdmissionOperationState::Completed
                )
            {
                return Err(KernelError::OutputWithheld);
            }
            return Err(KernelError::DurableAdmission(
                "request identity is already owned by a durable operation".into(),
            ));
        }
        Ok(())
    }

    fn receipt_namespace_authority(
        &self,
        snapshot: &KernelAuthoritySnapshot,
    ) -> Result<AdmissionIdentifier, KernelError> {
        coordinator_authority(
            snapshot,
            self.durable_admission_runtime
                .as_ref()
                .map(|runtime| runtime.fence.store_uuid.as_str()),
        )
    }

    /// Supply the original authenticated tenant. Missing evidence never
    /// selects local-system, including when a session lookup failed.
    pub(in crate::kernel) fn authenticated_receipt_namespace(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        authenticated_tenant: Option<&str>,
    ) -> Result<AuthenticatedRequestNamespace, KernelError> {
        authenticated_namespace(
            self.receipt_namespace_authority(snapshot)?,
            authenticated_tenant,
        )
    }

    /// Only for an explicitly established local-system operation.
    pub(in crate::kernel) fn local_system_receipt_namespace(
        &self,
        snapshot: &KernelAuthoritySnapshot,
    ) -> Result<AuthenticatedRequestNamespace, KernelError> {
        AuthenticatedRequestNamespace::for_local_system(self.receipt_namespace_authority(snapshot)?)
            .map_err(Into::into)
    }

    pub(in crate::kernel) fn receipt_request_namespace_digest(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        authenticated_tenant: Option<&str>,
    ) -> Result<String, KernelError> {
        Ok(self
            .authenticated_receipt_namespace(snapshot, authenticated_tenant)?
            .digest()
            .as_str()
            .to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        authenticated_namespace, coordinator_authority, AuthenticatedRequestNamespace, KernelError,
    };
    use crate::admission_operation::AdmissionIdentifier;
    use crate::kernel::authorities::{KernelAuthorities, KernelAuthoritySnapshot, LocalRootSeed};
    use chio_core_types::crypto::{AuthorityRole, KeySet};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn authenticated_namespace_requires_a_distinct_valid_tenant() -> TestResult {
        let authority = AdmissionIdentifier::try_new("coordinator_authority_id", "store")?;
        let tenant = |id| authenticated_namespace(authority.clone(), id);
        assert!(
            matches!(tenant(None), Err(KernelError::DurableAdmission(reason))
            if reason == "authenticated receipt tenant is missing")
        );
        assert!(tenant(Some(crate::admission_operation::LOCAL_SYSTEM_TENANT_ID)).is_err());
        let a = tenant(Some("tenant-a"))?;
        let b = tenant(Some("tenant-b"))?;
        let local = AuthenticatedRequestNamespace::for_local_system(authority)?;
        assert_ne!(a.digest(), b.digest());
        assert_ne!(a.digest(), local.digest());
        assert_ne!(b.digest(), local.digest());
        Ok(())
    }

    #[test]
    fn only_local_namespace_authority_rotates_with_the_receipt_key() -> TestResult {
        let slots =
            |seed| KernelAuthorities::derive_local(&LocalRootSeed::new([seed; 32])).map(Arc::new);
        let first = KernelAuthoritySnapshot::new(slots(1)?, &BTreeMap::new(), &KeySet::default())?;
        let next = first.next(slots(2)?, &BTreeMap::new(), &KeySet::default())?;
        let store = "54ab2d90-7216-443a-b6f3-60c3960aa9ef";
        let durable = AdmissionIdentifier::try_new("coordinator_authority_id", store)?;
        for snapshot in [&first, &next] {
            let id = snapshot
                .authorities()
                .key_id(AuthorityRole::Receipt)
                .ok_or("missing Receipt")?;
            assert_eq!(
                coordinator_authority(snapshot, None)?.as_str(),
                format!("kernel:{}", id.to_hex())
            );
            assert_eq!(coordinator_authority(snapshot, Some(store))?, durable);
            assert!(coordinator_authority(snapshot, Some("")).is_err());
        }
        assert_ne!(
            coordinator_authority(&first, None)?,
            coordinator_authority(&next, None)?
        );
        Ok(())
    }
}
