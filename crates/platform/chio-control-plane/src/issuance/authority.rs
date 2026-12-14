use chio_security_types::clock::{Clock, SystemClock};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_core::capability::{
    runtime_attestation::RuntimeAttestationEvidence, scope::ChioScope, token::CapabilityToken,
};
use chio_core::crypto::PublicKey;
use chio_kernel::receipt_store::{ReceiptTrustError, ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::{
    ensure_capability_issuance_supported, validate_issued_capability_response, CapabilityAuthority,
    KernelError,
};
use chio_store_sqlite::SqliteReceiptStore;

use crate::policy::{ReputationIssuancePolicy, RuntimeAssuranceIssuancePolicy};

use super::attestation::verify_runtime_attestation_for_issuance;
use super::reputation::{enforce_reputation_policy, trust_error, ReputationInspectionContext};
use super::scope::enforce_runtime_assurance_policy;

/// An issuing host must provide its independent Receipt enrollment whenever
/// it consults reputation or records lineage. A host doing neither can omit it.
pub fn wrap_capability_authority(
    inner: Box<dyn CapabilityAuthority>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
) -> Box<dyn CapabilityAuthority> {
    wrap_capability_authority_with_clock(
        inner,
        issuance_policy,
        runtime_assurance_policy,
        receipt_db_path,
        receipt_trust,
        budget_db_path,
        Arc::new(SystemClock),
    )
}

/// Wrap a service authority without introducing another time owner.
pub fn wrap_capability_authority_with_clock(
    inner: Box<dyn CapabilityAuthority>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
    clock: Arc<dyn Clock>,
) -> Box<dyn CapabilityAuthority> {
    wrap_capability_authority_with_lineage_mode(
        inner,
        issuance_policy,
        runtime_assurance_policy,
        receipt_db_path,
        receipt_trust,
        budget_db_path,
        true,
        clock,
    )
}

pub(crate) fn wrap_capability_authority_with_deferred_lineage(
    inner: Box<dyn CapabilityAuthority>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
) -> Box<dyn CapabilityAuthority> {
    wrap_capability_authority_with_lineage_mode(
        inner,
        issuance_policy,
        runtime_assurance_policy,
        receipt_db_path,
        receipt_trust,
        budget_db_path,
        false,
        Arc::new(SystemClock),
    )
}

fn wrap_capability_authority_with_lineage_mode(
    inner: Box<dyn CapabilityAuthority>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
    persist_lineage_immediately: bool,
    clock: Arc<dyn Clock>,
) -> Box<dyn CapabilityAuthority> {
    Box::new(PolicyBackedCapabilityAuthority {
        clock,
        inner,
        issuance_policy,
        runtime_assurance_policy,
        receipt_trust: receipt_trust.cloned(),
        receipt_store: receipt_db_path.map(|path| IssuanceReceiptStore::Path(path.to_path_buf())),
        budget_db_path: budget_db_path.map(Path::to_path_buf),
        persist_lineage_immediately,
    })
}

/// Wrap a service authority over the service's own long-lived receipt store,
/// so issuance never opens another store or starts another writer. Issuance
/// reads time from that store's clock rather than adding another owner.
pub(crate) fn wrap_capability_authority_with_receipt_store(
    inner: Box<dyn CapabilityAuthority>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_store: Arc<SqliteReceiptStore>,
    receipt_trust: &ReceiptTrustSource,
    budget_db_path: Option<&Path>,
    persist_lineage_immediately: bool,
) -> Box<dyn CapabilityAuthority> {
    Box::new(PolicyBackedCapabilityAuthority {
        clock: receipt_store.authority_clock(),
        inner,
        issuance_policy,
        runtime_assurance_policy,
        receipt_trust: Some(receipt_trust.clone()),
        receipt_store: Some(IssuanceReceiptStore::Shared(receipt_store)),
        budget_db_path: budget_db_path.map(Path::to_path_buf),
        persist_lineage_immediately,
    })
}

/// The receipt history an issuing authority reads and records lineage into.
enum IssuanceReceiptStore {
    /// A database path opened for each use by a standalone host.
    Path(PathBuf),
    /// A store owned by a long-lived service.
    Shared(Arc<SqliteReceiptStore>),
}

/// One publication per issuance, including any lazy store open. A replacement
/// with the same keys still invalidates the earlier reputation decision.
struct SelectedReceipts<'a> {
    source: &'a ReceiptTrustSource,
    selected: Arc<TrustedKernelKeys>,
    store: Option<Arc<SqliteReceiptStore>>,
}

impl SelectedReceipts<'_> {
    fn require_current(&self) -> Result<(), KernelError> {
        self.source
            .require_current(&self.selected)
            .map_err(trust_error)?;
        if let Some(store) = &self.store {
            store
                .require_current_receipt_trust(&self.selected)
                .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
        }
        Ok(())
    }
}

struct PolicyBackedCapabilityAuthority {
    clock: Arc<dyn Clock>,
    inner: Box<dyn CapabilityAuthority>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_trust: Option<ReceiptTrustSource>,
    receipt_store: Option<IssuanceReceiptStore>,
    budget_db_path: Option<PathBuf>,
    persist_lineage_immediately: bool,
}

impl CapabilityAuthority for PolicyBackedCapabilityAuthority {
    fn authority_public_key(&self) -> Result<PublicKey, KernelError> {
        self.inner.authority_public_key()
    }

    fn trusted_public_keys(&self) -> Vec<PublicKey> {
        self.inner.trusted_public_keys()
    }

    fn check_issuer_lifecycle(
        &self,
        issuer: &PublicKey,
        issued_at: u64,
        now: u64,
    ) -> Result<(), KernelError> {
        self.inner.check_issuer_lifecycle(issuer, issued_at, now)
    }

    fn issue_capability(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        self.issue_capability_with_attestation(subject, scope, ttl_seconds, None)
    }

    fn issue_aggregate_family_root(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        max_invocations: u32,
    ) -> Result<CapabilityToken, KernelError> {
        self.issue(subject, scope, ttl_seconds, None, Some(max_invocations))
    }

    fn issue_capability_with_attestation(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        runtime_attestation: Option<RuntimeAttestationEvidence>,
    ) -> Result<CapabilityToken, KernelError> {
        self.issue(subject, scope, ttl_seconds, runtime_attestation, None)
    }
}

impl PolicyBackedCapabilityAuthority {
    fn receipt_trust(&self) -> Result<&ReceiptTrustSource, KernelError> {
        self.receipt_trust
            .as_ref()
            .ok_or_else(|| trust_error(ReceiptTrustError::TrustedKernelSetEmpty))
    }

    fn select_receipts<'a>(
        &self,
        source: &'a ReceiptTrustSource,
        selected: Arc<TrustedKernelKeys>,
    ) -> Result<SelectedReceipts<'a>, KernelError> {
        source.require_current(&selected).map_err(trust_error)?;
        let store = match &self.receipt_store {
            Some(IssuanceReceiptStore::Path(path)) => Some(
                SqliteReceiptStore::open_with_clock(path, self.clock.clone(), source.clone())
                    .map(Arc::new)
                    .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?,
            ),
            Some(IssuanceReceiptStore::Shared(store)) => Some(Arc::clone(store)),
            None => None,
        };
        let receipts = SelectedReceipts {
            source,
            selected,
            store,
        };
        receipts.require_current()?;
        Ok(receipts)
    }

    fn issue(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        runtime_attestation: Option<RuntimeAttestationEvidence>,
        aggregate_family_limit: Option<u32>,
    ) -> Result<CapabilityToken, KernelError> {
        let clock_now = self.clock.unix_millis()?.as_secs();
        let mut scope = scope;
        let now = clock_now;
        let verified_runtime_attestation = verify_runtime_attestation_for_issuance(
            runtime_attestation.as_ref(),
            self.runtime_assurance_policy.as_ref(),
            now,
        )?;

        let receipts = if let Some(policy) = &self.issuance_policy {
            let receipt_trust = self.receipt_trust()?;
            let read_context = chio_kernel::ReceiptReadContext::local_operator_admin_all();
            let context = ReputationInspectionContext::new(
                self.clock.clone(),
                receipt_trust,
                &read_context,
                Some(policy),
            )?;
            let receipts = self.select_receipts(receipt_trust, Arc::clone(context.selected()))?;
            enforce_reputation_policy(
                subject,
                &scope,
                ttl_seconds,
                policy,
                receipts.store.as_deref(),
                self.budget_db_path.as_deref(),
                context,
            )?;
            Some(receipts)
        } else {
            None
        };

        if let Some(policy) = &self.runtime_assurance_policy {
            scope = enforce_runtime_assurance_policy(
                &scope,
                ttl_seconds,
                policy,
                verified_runtime_attestation.as_ref(),
            )?;
        }

        ensure_capability_issuance_supported(&scope)?;

        // Lineage-only callers still need live enrollment. Delay opening the
        // store until all non-reputation policy checks have accepted the request.
        let receipts = match receipts {
            None if self.persist_lineage_immediately && self.receipt_store.is_some() => {
                let source = self.receipt_trust()?;
                Some(self.select_receipts(source, source.snapshot().map_err(trust_error)?)?)
            }
            other => other,
        };
        if let Some(receipts) = &receipts {
            receipts.require_current()?;
        }
        let capability = match aggregate_family_limit {
            Some(limit) => {
                let capability = self.inner.issue_aggregate_family_root(
                    subject,
                    scope.clone(),
                    ttl_seconds,
                    limit,
                )?;
                chio_kernel::authority::validate_issued_aggregate_family_root_response(
                    &capability,
                    subject,
                    &scope,
                    ttl_seconds,
                    &self.inner.authority_public_key()?,
                    limit,
                    self.clock.unix_millis()?,
                )?;
                capability
            }
            None => {
                let capability =
                    self.inner
                        .issue_capability(subject, scope.clone(), ttl_seconds)?;
                validate_issued_capability_response(
                    &capability,
                    subject,
                    &scope,
                    ttl_seconds,
                    &self.inner.authority_public_key()?,
                    self.clock.unix_millis()?,
                )?;
                capability
            }
        };

        if let Some(receipts) = receipts {
            receipts.require_current()?;
            if let (true, Some(store)) = (self.persist_lineage_immediately, &receipts.store) {
                store
                    .record_capability_snapshot(&capability, None)
                    .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
                receipts.require_current()?;
            }
        }

        Ok(capability)
    }
}
