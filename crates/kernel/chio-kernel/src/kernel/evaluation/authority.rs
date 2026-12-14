//! The entry point takes one authority snapshot. Only an authenticated session
//! supplies a tenant; a session or reservation can corroborate it, never select it.

use std::sync::Arc;

use crate::admission_operation::{
    BoundedAdmissionText, LOCAL_SYSTEM_TENANT_ID, MAX_ADMISSION_TENANT_BYTES,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::kernel::{extract_tenant_id_from_auth_context, ChioKernel, KernelError};
use crate::SessionId;

#[derive(Clone, Copy)]
pub(in crate::kernel) struct EvaluationAuthority<'a> {
    pub(in crate::kernel) snapshot: &'a Arc<KernelAuthoritySnapshot>,
    pub(in crate::kernel) tenant: ReceiptTenant<'a>,
}

impl<'a> EvaluationAuthority<'a> {
    /// A call without an authenticated session is a local system call.
    pub(in crate::kernel) fn local(snapshot: &'a Arc<KernelAuthoritySnapshot>) -> Self {
        Self {
            snapshot,
            tenant: ReceiptTenant::LocalSystem,
        }
    }

    /// Only an authenticated session supplies this tenant. Refuse the reserved
    /// local-system sentinel and any malformed ID.
    pub(in crate::kernel) fn authenticated(
        snapshot: &'a Arc<KernelAuthoritySnapshot>,
        tenant: &'a str,
    ) -> Result<Self, KernelError> {
        if tenant == LOCAL_SYSTEM_TENANT_ID {
            return Err(
                crate::admission_operation::AdmissionOperationError::ReservedLocalSystemTenant
                    .into(),
            );
        }
        BoundedAdmissionText::<MAX_ADMISSION_TENANT_BYTES>::try_new(
            "authenticated_tenant_id",
            tenant,
        )?;
        Ok(Self {
            snapshot,
            tenant: ReceiptTenant::Authenticated(tenant),
        })
    }

    pub(in crate::kernel) fn check_tenant(
        self,
        observed: Option<String>,
    ) -> Result<Option<String>, KernelError> {
        match (self.tenant, observed.as_deref()) {
            (ReceiptTenant::LocalSystem, None) => Ok(None),
            (ReceiptTenant::Authenticated(expected), Some(actual))
                if expected == actual && expected != LOCAL_SYSTEM_TENANT_ID =>
            {
                BoundedAdmissionText::<MAX_ADMISSION_TENANT_BYTES>::try_new(
                    "authenticated_tenant_id",
                    expected,
                )?;
                Ok(observed)
            }
            _ => Err(KernelError::DurableAdmission(
                "evaluation tenant does not match the selected authority".into(),
            )),
        }
    }

    pub(in crate::kernel) fn checked_session_tenant(
        self,
        kernel: &ChioKernel,
        session: Option<&SessionId>,
    ) -> Result<Option<String>, KernelError> {
        let observed = match session {
            Some(id) => kernel.with_session(id, |session| {
                Ok(extract_tenant_id_from_auth_context(&session.auth_context()))
            })?,
            None => None,
        };
        let tenant = self.check_tenant(observed)?;
        kernel.receipt_namespace_for_tenant(self.snapshot.as_ref(), self.tenant)?;
        Ok(tenant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
    use crate::kernel::{
        KernelConfig, DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
    };
    use chio_core_types::session::{OAuthBearerFederatedClaims, OAuthBearerSessionAuthInput};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn kernel() -> TestResult<ChioKernel> {
        let roles = KernelAuthorities::derive_local(&LocalRootSeed::new([61; 32]))?;
        Ok(ChioKernel::new_with_clock(
            KernelConfig {
                authorities: Arc::new(roles),
                verify_only_keys: Default::default(),
                capability_issuers: Default::default(),
                capability_trust_roots: Default::default(),
                max_delegation_depth: 5,
                policy_hash: chio_core::sha256_hex(b"evaluation-tenant-test"),
                allow_sampling: false,
                allow_sampling_tool_use: false,
                allow_elicitation: false,
                max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
                max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
                require_web3_evidence: false,
                allow_ephemeral_receipt_log: true,
                allow_ephemeral_revocation_store: true,
                checkpoint_batch_size: 0,
                retention_config: None,
                memory_budget: crate::MemoryBudgetConfig::defaults(),
                deadlines: crate::HotPathDeadlineConfig::default(),
            },
            chio_test_support::clock::clock(),
        )?)
    }

    #[test]
    fn exact_match_still_requires_a_valid_authenticated_tenant() -> TestResult {
        let kernel = kernel()?;
        let snapshot = kernel.authority_snapshot();
        let check = |id: &str| {
            EvaluationAuthority {
                snapshot: &snapshot,
                tenant: ReceiptTenant::Authenticated(id),
            }
            .check_tenant(Some(id.to_owned()))
        };
        let limit = "x".repeat(MAX_ADMISSION_TENANT_BYTES);
        assert_eq!(check(&limit)?.as_deref(), Some(limit.as_str()));
        for invalid in [
            "",
            " tenant",
            "tenant ",
            "a\nb",
            LOCAL_SYSTEM_TENANT_ID,
            &format!("{limit}x"),
        ] {
            assert!(matches!(
                check(invalid),
                Err(KernelError::DurableAdmission(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn absent_and_unknown_sessions_are_distinct_for_both_selections() -> TestResult {
        let kernel = kernel()?;
        let snapshot = kernel.authority_snapshot();
        let local = EvaluationAuthority {
            snapshot: &snapshot,
            tenant: ReceiptTenant::LocalSystem,
        };
        let authenticated = EvaluationAuthority {
            tenant: ReceiptTenant::Authenticated("tenant-a"),
            ..local
        };
        assert_eq!(local.checked_session_tenant(&kernel, None)?, None);
        assert!(authenticated.checked_session_tenant(&kernel, None).is_err());
        assert!(local
            .check_tenant(Some(LOCAL_SYSTEM_TENANT_ID.into()))
            .is_err());
        let missing = SessionId::new("missing-evaluation-session");
        for authority in [local, authenticated] {
            assert!(matches!(
                authority.checked_session_tenant(&kernel, Some(&missing)),
                Err(KernelError::UnknownSession(id)) if id == missing
            ));
        }
        Ok(())
    }

    #[test]
    fn session_claim_must_match_the_preselected_tenant() -> TestResult {
        let kernel = kernel()?;
        let snapshot = kernel.authority_snapshot();
        let selected = EvaluationAuthority {
            snapshot: &snapshot,
            tenant: ReceiptTenant::Authenticated("tenant-a"),
        };
        let agent = chio_core::Keypair::generate();
        let id = kernel.open_session(agent.public_key().id().to_hex(), Vec::new())?;
        assert!(selected.checked_session_tenant(&kernel, Some(&id)).is_err());
        let auth = crate::SessionAuthContext::streamable_http_oauth_bearer_with_claims(
            OAuthBearerSessionAuthInput {
                principal: None,
                issuer: None,
                subject: None,
                audience: None,
                scopes: Vec::new(),
                federated_claims: OAuthBearerFederatedClaims {
                    tenant_id: Some("tenant-a".into()),
                    ..Default::default()
                },
                enterprise_identity: None,
                token_fingerprint: None,
                origin: None,
            },
        );
        kernel.set_session_auth_context(&id, auth)?;
        assert_eq!(
            selected
                .checked_session_tenant(&kernel, Some(&id))?
                .as_deref(),
            Some("tenant-a")
        );
        for tenant in [
            ReceiptTenant::Authenticated("Tenant-a"),
            ReceiptTenant::LocalSystem,
        ] {
            let other = EvaluationAuthority { tenant, ..selected };
            assert!(matches!(
                other.checked_session_tenant(&kernel, Some(&id)),
                Err(KernelError::DurableAdmission(_))
            ));
        }
        Ok(())
    }
}
