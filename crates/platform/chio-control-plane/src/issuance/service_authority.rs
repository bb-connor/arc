//! The trust service's own policy-backed Capability authority: the issuance
//! source it selects from its authority database, gated by the same
//! reputation and runtime-assurance evaluation as the kernel gate, with
//! lineage recorded on issue.
use chio_security_types::clock::Clock;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_core::capability::{
    runtime_attestation::RuntimeAttestationEvidence, scope::ChioScope, token::CapabilityToken,
};
use chio_core::crypto::{KeyId, PublicKey};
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
use super::selection::{CapabilityIssuanceSource, IssuanceBatch};

/// An issuing host must provide its independent Receipt enrollment whenever
/// it consults reputation or records lineage. A host doing neither can omit it.
pub(crate) fn wrap_capability_authority(
    source: Arc<CapabilityIssuanceSource>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
) -> Box<dyn CapabilityAuthority> {
    let clock = source.clock();
    wrap_capability_authority_with_clock(
        source,
        issuance_policy,
        runtime_assurance_policy,
        receipt_db_path,
        receipt_trust,
        budget_db_path,
        clock,
    )
}

/// Wrap a service authority without introducing another time owner.
pub(crate) fn wrap_capability_authority_with_clock(
    source: Arc<CapabilityIssuanceSource>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
    clock: Arc<dyn Clock>,
) -> Box<dyn CapabilityAuthority> {
    wrap_capability_authority_with_history(
        source,
        issuance_policy,
        runtime_assurance_policy,
        IssuanceHistory::from_path(receipt_db_path, receipt_trust, true),
        budget_db_path,
        clock,
    )
}

pub(crate) fn wrap_capability_authority_with_deferred_lineage(
    source: Arc<CapabilityIssuanceSource>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    budget_db_path: Option<&Path>,
) -> Box<dyn CapabilityAuthority> {
    let clock = source.clock();
    wrap_capability_authority_with_history(
        source,
        issuance_policy,
        runtime_assurance_policy,
        IssuanceHistory::from_path(receipt_db_path, receipt_trust, false),
        budget_db_path,
        clock,
    )
}

fn wrap_capability_authority_with_history(
    source: Arc<CapabilityIssuanceSource>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    history: IssuanceHistory,
    budget_db_path: Option<&Path>,
    clock: Arc<dyn Clock>,
) -> Box<dyn CapabilityAuthority> {
    Box::new(PolicyBackedCapabilityAuthority {
        clock,
        source,
        issuance_policy,
        runtime_assurance_policy,
        history,
        budget_db_path: budget_db_path.map(Path::to_path_buf),
    })
}

/// Wrap a service authority over the service's own long-lived receipt store,
/// so issuance never opens another store or starts another writer. Issuance
/// reads time from that store's clock rather than adding another owner.
pub(crate) fn wrap_capability_authority_with_receipt_store(
    source: Arc<CapabilityIssuanceSource>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_store: Arc<SqliteReceiptStore>,
    receipt_trust: &ReceiptTrustSource,
    budget_db_path: Option<&Path>,
    persist_lineage_immediately: bool,
) -> Box<dyn CapabilityAuthority> {
    let clock = receipt_store.authority_clock();
    wrap_capability_authority_with_history(
        source,
        issuance_policy,
        runtime_assurance_policy,
        IssuanceHistory {
            trust: Some(receipt_trust.clone()),
            store: Some(IssuanceReceiptStore::Shared(receipt_store)),
            persist_immediately: persist_lineage_immediately,
        },
        budget_db_path,
        clock,
    )
}

/// Keep the store, its independent reader and the lineage mode together.
struct IssuanceHistory {
    trust: Option<ReceiptTrustSource>,
    store: Option<IssuanceReceiptStore>,
    persist_immediately: bool,
}

impl IssuanceHistory {
    fn from_path(
        path: Option<&Path>,
        trust: Option<&ReceiptTrustSource>,
        persist_immediately: bool,
    ) -> Self {
        Self {
            trust: trust.cloned(),
            store: path.map(|path| IssuanceReceiptStore::Path(path.to_path_buf())),
            persist_immediately,
        }
    }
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
    source: Arc<CapabilityIssuanceSource>,
    issuance_policy: Option<ReputationIssuancePolicy>,
    runtime_assurance_policy: Option<RuntimeAssuranceIssuancePolicy>,
    history: IssuanceHistory,
    budget_db_path: Option<PathBuf>,
}

impl CapabilityAuthority for PolicyBackedCapabilityAuthority {
    fn authority_key_id(&self) -> Result<KeyId, KernelError> {
        Ok(self.select_authority()?.issuer.id())
    }

    fn trusted_key_ids(&self) -> Vec<KeyId> {
        let Ok(selected) = self.select_authority() else {
            return Vec::new();
        };
        // Metadata only. A signer's advertised list cannot extend the
        // independently installed set or select a response verification key.
        let mut ids = selected.authority.trusted_key_ids();
        ids.retain(|id| selected.snapshot.current_capability_issuer(id).is_some());
        if self.require_current(&selected).is_err() {
            return Vec::new();
        }
        ids
    }

    fn check_issuer_lifecycle(
        &self,
        issuer: &PublicKey,
        issued_at: u64,
        now: u64,
    ) -> Result<(), KernelError> {
        let selected = self.select_authority()?;
        let pinned = selected
            .snapshot
            .current_capability_issuer(&issuer.id())
            .filter(|key| key.as_bytes() == issuer.as_bytes())
            .ok_or(KernelError::UntrustedIssuer)?;
        selected
            .authority
            .check_issuer_lifecycle(&pinned, issued_at, now)?;
        self.require_current(&selected)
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
    fn select_authority(&self) -> Result<IssuanceBatch, KernelError> {
        self.source.select()
    }

    fn require_current(&self, selected: &IssuanceBatch) -> Result<(), KernelError> {
        self.source.require_current(selected)
    }

    fn receipt_trust(&self) -> Result<&ReceiptTrustSource, KernelError> {
        self.history
            .trust
            .as_ref()
            .ok_or_else(|| trust_error(ReceiptTrustError::TrustedKernelSetEmpty))
    }

    fn select_receipts<'a>(
        &self,
        source: &'a ReceiptTrustSource,
        selected: Arc<TrustedKernelKeys>,
    ) -> Result<SelectedReceipts<'a>, KernelError> {
        source.require_current(&selected).map_err(trust_error)?;
        let store = match &self.history.store {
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
        let selected = self.select_authority()?;
        if selected.authority.workload_binding().is_some() {
            return Err(KernelError::CapabilityIssuanceDenied(
                "workload-bound capability issuance requires a security context".into(),
            ));
        }
        let now = self.clock.unix_millis()?.as_secs();
        let mut scope = scope;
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
            None if self.history.persist_immediately && self.history.store.is_some() => {
                let source = self.receipt_trust()?;
                Some(self.select_receipts(source, source.snapshot().map_err(trust_error)?)?)
            }
            other => other,
        };
        let issuance_scope = scope.clone();
        if let Some(receipts) = &receipts {
            receipts.require_current()?;
        }
        self.require_current(&selected)?;
        let capability = match aggregate_family_limit {
            Some(limit) => selected.authority.issue_aggregate_family_root(
                subject,
                issuance_scope,
                ttl_seconds,
                limit,
            )?,
            None => selected
                .authority
                .issue_capability(subject, issuance_scope, ttl_seconds)?,
        };
        let now = self.clock.unix_millis()?;
        match aggregate_family_limit {
            Some(limit) => chio_kernel::authority::validate_issued_aggregate_family_root_response(
                &capability,
                subject,
                &scope,
                ttl_seconds,
                &selected.issuer,
                limit,
                now,
            )?,
            None => validate_issued_capability_response(
                &capability,
                subject,
                &scope,
                ttl_seconds,
                &selected.issuer,
                now,
            )?,
        }
        selected.authority.check_issuer_lifecycle(
            &selected.issuer,
            capability.issued_at,
            now.as_secs(),
        )?;

        if let Some(receipts) = receipts {
            receipts.require_current()?;
            if let (true, Some(store)) = (self.history.persist_immediately, &receipts.store) {
                self.require_current(&selected)?;
                store
                    .record_capability_snapshot(&capability, None)
                    .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
                receipts.require_current()?;
            }
        }

        self.require_current(&selected)?;
        Ok(capability)
    }
}
