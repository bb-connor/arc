//! The trust service's clustered Capability issuer. It selects the admitted
//! authority from the authority database, asks the one configured issuance
//! policy before signing, validates the signed response and records lineage.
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
    CapabilityIssuancePolicy, KernelError,
};
use chio_store_sqlite::SqliteReceiptStore;

use super::attestation::verify_runtime_attestation_for_issuance;
use super::reputation::trust_error;
use super::selection::{CapabilityIssuanceSource, IssuanceBatch};

/// Issue from a standalone authority host under the source's issuance
/// policy. Lineage is recorded into the
/// receipt database at `receipt_db_path`, under its Receipt enrollment.
pub(crate) fn host_capability_issuer(
    source: Arc<CapabilityIssuanceSource>,
    receipt_db_path: Option<&Path>,
    receipt_trust: Option<&ReceiptTrustSource>,
    persist_lineage_immediately: bool,
) -> Box<dyn CapabilityAuthority> {
    let clock = source.clock();
    let policy = source.issuance_policy();
    Box::new(HostCapabilityIssuer {
        clock,
        source,
        policy,
        history: IssuanceHistory::from_path(
            receipt_db_path,
            receipt_trust,
            persist_lineage_immediately,
        ),
    })
}

/// Issue over the service's own long-lived receipt store, so issuance never
/// opens another store or starts another writer. Issuance reads time from
/// that store's clock rather than adding another owner.
pub(crate) fn host_capability_issuer_with_receipt_store(
    source: Arc<CapabilityIssuanceSource>,
    receipt_store: Arc<SqliteReceiptStore>,
    receipt_trust: &ReceiptTrustSource,
    persist_lineage_immediately: bool,
) -> Box<dyn CapabilityAuthority> {
    let clock = receipt_store.authority_clock();
    let policy = source.issuance_policy();
    Box::new(HostCapabilityIssuer {
        clock,
        source,
        policy,
        history: IssuanceHistory {
            trust: Some(receipt_trust.clone()),
            store: Some(IssuanceReceiptStore::Shared(receipt_store)),
            persist_immediately: persist_lineage_immediately,
        },
    })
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

/// The trust service's Capability issuer: the admitted authority selected
/// from its authority database. It evaluates no policy of its own; the one
/// configured [`chio_kernel::CapabilityIssuancePolicy`] authorizes every
/// request before it signs.
struct HostCapabilityIssuer {
    clock: Arc<dyn Clock>,
    source: Arc<CapabilityIssuanceSource>,
    policy: Option<Arc<dyn CapabilityIssuancePolicy>>,
    history: IssuanceHistory,
}

impl CapabilityAuthority for HostCapabilityIssuer {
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

impl HostCapabilityIssuer {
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
        // Submitted evidence must carry a consistent workload identity and
        // pass local verification. It grants nothing: the policy sees none.
        verify_runtime_attestation_for_issuance(
            runtime_attestation.as_ref(),
            None,
            self.clock.unix_millis()?.as_secs(),
        )?;
        ensure_capability_issuance_supported(&scope)?;
        if let Some(policy) = &self.policy {
            policy.authorize(subject, &scope, ttl_seconds)?;
        }
        // Lineage callers need live enrollment, selected after the policy
        // accepted the request.
        let receipts = if self.history.persist_immediately && self.history.store.is_some() {
            let source = self.receipt_trust()?;
            Some(self.select_receipts(source, source.snapshot().map_err(trust_error)?)?)
        } else {
            None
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
            if let Some(store) = &receipts.store {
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
