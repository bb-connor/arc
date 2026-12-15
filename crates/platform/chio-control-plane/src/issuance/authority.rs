use chio_security_types::clock::Clock;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_core::capability::scope::ChioScope;
use chio_core::crypto::PublicKey;
use chio_kernel::receipt_store::ReceiptTrustSource;
use chio_kernel::{ChioKernel, KernelError};
use chio_store_sqlite::SqliteReceiptStore;

use crate::policy::{ReputationIssuancePolicy, RuntimeAssuranceIssuancePolicy};
use crate::CliError;

use super::reputation::{
    enforce_reputation_policy, trust_error, GatedIssuance, ReputationInspectionContext,
};
use super::scope::{enforce_runtime_assurance_credential, enforce_runtime_assurance_policy};

/// Install the reputation and runtime-assurance issuance gates on `kernel`.
/// The kernel's Capability role signer stays the only issuer. With neither
/// policy configured nothing is installed. A configured reputation policy
/// needs the receipt database and its independent Receipt enrollment.
pub fn configure_capability_issuance_policy(
    kernel: &mut ChioKernel,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(policy) = capability_issuance_policy(
        kernel.authority_clock(),
        issuance_policy,
        runtime_assurance_policy,
        receipt_db_path,
        receipt_trust,
        budget_db_path,
    )? {
        kernel.set_capability_issuance_policy(policy);
    }
    Ok(())
}

/// The one issuance policy for every Capability issuer: the kernel's gate
/// and the trust service's authority host both consult this, built once
/// from configuration. `None` when no policy is configured.
pub(crate) fn capability_issuance_policy(
    clock: Arc<dyn Clock>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
) -> Result<Option<Arc<dyn chio_kernel::CapabilityIssuancePolicy>>, CliError> {
    Ok(CapabilityIssuanceGate::new(
        clock,
        issuance_policy,
        runtime_assurance_policy,
        receipt_db_path,
        receipt_trust,
        budget_db_path,
    )?
    .map(|gate| {
        let gate: Arc<dyn chio_kernel::CapabilityIssuancePolicy> = Arc::new(gate);
        gate
    }))
}

/// The receipt history a reputation policy reads, under its own enrollment.
struct ReputationGate {
    policy: ReputationIssuancePolicy,
    receipt_db_path: PathBuf,
    receipt_trust: ReceiptTrustSource,
    budget_db_path: Option<PathBuf>,
}

/// Fail-closed issuance gate consulted by the kernel before it signs.
pub(crate) struct CapabilityIssuanceGate {
    clock: Arc<dyn Clock>,
    reputation: Option<ReputationGate>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
}

impl CapabilityIssuanceGate {
    pub(crate) fn new(
        clock: Arc<dyn Clock>,
        issuance_policy: Option<ReputationIssuancePolicy>,
        runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
        receipt_db_path: Option<&Path>,
        receipt_trust: Option<&ReceiptTrustSource>,
        budget_db_path: Option<&Path>,
    ) -> Result<Option<Self>, CliError> {
        let reputation = match issuance_policy {
            None => None,
            Some(policy) => {
                let (Some(receipt_db_path), Some(receipt_trust)) = (receipt_db_path, receipt_trust)
                else {
                    return Err(CliError::cli_other_error(
                        "a reputation issuance policy requires the receipt database and its Receipt enrollment",
                    ));
                };
                Some(ReputationGate {
                    policy,
                    receipt_db_path: receipt_db_path.to_path_buf(),
                    receipt_trust: receipt_trust.clone(),
                    budget_db_path: budget_db_path.map(Path::to_path_buf),
                })
            }
        };
        if reputation.is_none() && runtime_assurance_policy.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            clock,
            reputation,
            runtime_assurance_policy,
        }))
    }

    /// Deny unless every configured policy admits `subject`, `scope` and
    /// `ttl_seconds`. A policy that cannot be evaluated denies.
    pub(crate) fn authorize(
        &self,
        subject: &PublicKey,
        scope: &ChioScope,
        ttl_seconds: u64,
    ) -> Result<(), KernelError> {
        if let Some(gate) = &self.reputation {
            self.authorize_reputation(
                gate,
                subject,
                GatedIssuance::Capability { scope, ttl_seconds },
            )?;
        }
        if let Some(policy) = &self.runtime_assurance_policy {
            // The kernel issues without attestation evidence, so the request
            // must fit the ceiling of the tier that admits unattested runtimes.
            enforce_runtime_assurance_policy(scope, ttl_seconds, policy, None)?;
        }
        Ok(())
    }

    /// Deny unless every configured policy admits a reputation credential for
    /// `subject` valid for `validity_seconds`. The credential grants no scope:
    /// each gate resolves the subject's tier and holds the validity to that
    /// tier's lifetime ceiling. A policy that cannot be evaluated denies.
    pub(crate) fn authorize_reputation_credential(
        &self,
        subject: &PublicKey,
        validity_seconds: u64,
    ) -> Result<(), KernelError> {
        if let Some(gate) = &self.reputation {
            self.authorize_reputation(
                gate,
                subject,
                GatedIssuance::Credential { validity_seconds },
            )?;
        }
        if let Some(policy) = &self.runtime_assurance_policy {
            enforce_runtime_assurance_credential(validity_seconds, policy)?;
        }
        Ok(())
    }

    fn authorize_reputation(
        &self,
        gate: &ReputationGate,
        subject: &PublicKey,
        request: GatedIssuance<'_>,
    ) -> Result<(), KernelError> {
        let read_context = chio_kernel::ReceiptReadContext::local_operator_admin_all();
        let context = ReputationInspectionContext::new(
            self.clock.clone(),
            &gate.receipt_trust,
            &read_context,
            Some(&gate.policy),
        )?;
        let selected = Arc::clone(context.selected());
        gate.receipt_trust
            .require_current(&selected)
            .map_err(trust_error)?;
        let store = SqliteReceiptStore::open_with_clock(
            &gate.receipt_db_path,
            self.clock.clone(),
            gate.receipt_trust.clone(),
        )
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
        store
            .require_current_receipt_trust(&selected)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
        enforce_reputation_policy(
            subject,
            request,
            &gate.policy,
            Some(&store),
            gate.budget_db_path.as_deref(),
            context,
        )?;
        gate.receipt_trust
            .require_current(&selected)
            .map_err(trust_error)
    }
}

impl chio_kernel::CapabilityIssuancePolicy for CapabilityIssuanceGate {
    fn authorize(
        &self,
        subject: &PublicKey,
        scope: &ChioScope,
        ttl_seconds: u64,
    ) -> Result<(), KernelError> {
        CapabilityIssuanceGate::authorize(self, subject, scope, ttl_seconds)
    }

    fn authorize_reputation_credential(
        &self,
        subject: &PublicKey,
        validity_seconds: u64,
    ) -> Result<(), KernelError> {
        CapabilityIssuanceGate::authorize_reputation_credential(self, subject, validity_seconds)
    }
}
