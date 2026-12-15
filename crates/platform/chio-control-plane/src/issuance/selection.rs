//! Select one independently enrolled Capability head and pin the local policy
//! for the same operation. A signer never supplies its own verification pin.
use super::SqliteAuthorityHost;
use chio_core::canonical::CanonicalBytes;
use chio_core::crypto::PublicKey;
use chio_core::receipt::lineage::{SignedExportEnvelope, SignedExportPayload};
use chio_kernel::{
    CapabilityAuthority, CapabilityIssuerLease, CapabilityIssuerView, ChioKernel,
    KernelAuthorities, KernelError,
};
use chio_security_types::clock::Clock;
use std::{num::NonZeroU64, sync::Arc};

mod sqlite;
pub use sqlite::{PreparedSqliteRotation, SqliteAuthorityRotation};

/// An owned lease from the operator's independently verified head publisher.
///
/// The lease must exclude retirement, rotation and revocation through drop,
/// including while the caller persists lineage. Its checks must never acquire
/// a database writer lock held by the caller. Polling a key ID is insufficient.
pub trait CapabilityRotationGuard: Send + Sync {
    /// Compare the exact enrolled slot allocation, the positive generation
    /// and the full active Capability key with the authenticated publication.
    ///
    /// # Errors
    /// Reject stale, retired, unavailable or differently enrolled heads.
    fn require_current(
        &self,
        slots: &KernelAuthorities,
        generation: NonZeroU64,
        issuer: &PublicKey,
    ) -> Result<(), KernelError>;
}

/// A fresh signer and its independently guarded installation. The backend
/// must enforce this generation at each use. It is dropped before the guard.
pub struct SelectedCapabilityAuthority {
    authority: Box<dyn CapabilityAuthority>,
    slots: Arc<KernelAuthorities>,
    generation: NonZeroU64,
    rotation: Box<dyn CapabilityRotationGuard>,
}

impl SelectedCapabilityAuthority {
    /// Transfer one host selection. No signer is queried until the local
    /// kernel and the independent rotation guard agree on its installation.
    ///
    /// # Errors
    /// Generation zero denotes an authority that has never been activated.
    pub fn new(
        slots: Arc<KernelAuthorities>,
        generation: u64,
        authority: Box<dyn CapabilityAuthority>,
        rotation: Box<dyn CapabilityRotationGuard>,
    ) -> Result<Self, KernelError> {
        let Some(generation) = NonZeroU64::new(generation) else {
            drop(authority);
            return Err(KernelError::UntrustedIssuer);
        };
        Ok(Self {
            authority,
            slots,
            generation,
            rotation,
        })
    }
}

/// The source retains a weak view of one publisher and the host's acquisition
/// function. Repeated operations never reuse a previous operation's signer.
pub struct CapabilityIssuanceSource {
    view: CapabilityIssuerView,
    sqlite: Option<Arc<sqlite::SqliteSource>>,
    clock: Arc<dyn Clock>,
    /// The one configured issuance policy, consulted before every signing.
    policy: Option<Arc<dyn chio_kernel::CapabilityIssuancePolicy>>,
    acquire: Box<dyn Fn() -> Result<IssuanceBatch, KernelError> + Send + Sync>,
}

/// Keep both guards alive through all use, including response validation,
/// lineage mutation and the final freshness check.
pub(super) struct IssuanceBatch {
    pub(super) authority: Box<dyn CapabilityAuthority>,
    pub(super) issuer: PublicKey,
    pub(super) snapshot: CapabilityIssuerLease,
    sqlite: Option<Arc<SqliteAuthorityHost>>,
    slots: Arc<KernelAuthorities>,
    generation: NonZeroU64,
    rotation: Box<dyn CapabilityRotationGuard>,
}

impl CapabilityIssuanceSource {
    /// The host must freshly authenticate the active head and acquire its
    /// rotation guard on each call. Do not capture a cached signing key.
    #[must_use]
    pub fn new(
        kernel: &ChioKernel,
        acquire: impl Fn() -> Result<SelectedCapabilityAuthority, KernelError> + Send + Sync + 'static,
    ) -> Self {
        let view = kernel.capability_issuer_view();
        Self {
            view: view.clone(),
            sqlite: None,
            clock: kernel.authority_clock(),
            policy: None,
            acquire: Box::new(move || {
                let selected = acquire()?;
                let snapshot = view
                    .acquire(&selected.slots)
                    .map_err(|_| KernelError::UntrustedIssuer)?;
                Ok(IssuanceBatch {
                    authority: selected.authority,
                    sqlite: None,
                    issuer: snapshot.issuer().clone(),
                    snapshot,
                    slots: selected.slots,
                    generation: selected.generation,
                    rotation: selected.rotation,
                })
            }),
        }
    }

    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    /// The Capability issuers this source's kernel publishes for
    /// verification, read at each lookup so a rotation is seen. A reputation
    /// gate verifies receipt lineage under them. It grants no signer.
    pub(crate) fn capability_issuer_keys(
        &self,
    ) -> Arc<dyn chio_core::crypto::RoleKeyResolver + Send + Sync> {
        super::authority::capability_issuer_keys(self.view.clone())
    }

    /// Pin the published Capability verification policy without selecting a
    /// signer. The lease resolves the current head plus every Capability key
    /// the lineage retains for verification after rotation. Hold it for the
    /// whole check; it is never an issuance authorization.
    ///
    /// # Errors
    /// Refuse a lost publisher, retired snapshot or missing local issuer.
    pub(crate) fn verification_keys(
        &self,
    ) -> Result<CapabilityIssuerLease, chio_kernel::KernelBuildError> {
        self.view.acquire_for_verification()
    }

    /// Validate startup state under the enrolled generation and the kernel
    /// publication. The observer never gets a signer. A successful inspection
    /// cannot be reused to authorize a later operation.
    pub(crate) fn with_current_head<T>(
        &self,
        observe: impl FnOnce(NonZeroU64, &PublicKey) -> T,
    ) -> Result<T, KernelError> {
        let batch = self.select()?;
        let result = observe(batch.generation, &batch.issuer);
        self.require_current(&batch)?;
        Ok(result)
    }

    /// Bind service admission to this operation's verified head. Admission
    /// runs under both leases, before policy evaluation or a lineage write.
    /// The wrapper must only use the supplied backend for this operation.
    #[must_use]
    pub(crate) fn with_admission(
        self: &Arc<Self>,
        admit: impl Fn(
                Box<dyn CapabilityAuthority>,
                &PublicKey,
                NonZeroU64,
                Option<&Arc<SqliteAuthorityHost>>,
            ) -> Result<Box<dyn CapabilityAuthority>, KernelError>
            + Send
            + Sync
            + 'static,
    ) -> Arc<Self> {
        let parent = Arc::clone(self);
        Arc::new(Self {
            view: self.view.clone(),
            sqlite: self.sqlite.clone(),
            clock: self.clock(),
            policy: self.policy.clone(),
            acquire: Box::new(move || {
                let mut batch = parent.select()?;
                batch.authority = admit(
                    batch.authority,
                    &batch.issuer,
                    batch.generation,
                    batch.sqlite.as_ref(),
                )?;
                Ok(batch)
            }),
        })
    }

    /// Bind the one configured issuance policy, built once at service start.
    #[must_use]
    pub(crate) fn with_issuance_policy(
        self: &Arc<Self>,
        policy: Option<Arc<dyn chio_kernel::CapabilityIssuancePolicy>>,
    ) -> Arc<Self> {
        let parent = Arc::clone(self);
        Arc::new(Self {
            view: self.view.clone(),
            sqlite: self.sqlite.clone(),
            clock: self.clock(),
            policy,
            acquire: Box::new(move || parent.select()),
        })
    }

    /// Sign a Capability-role export under this operation's enrolled head.
    /// The schema check runs inside, before any head is selected. The batch
    /// holds both publication guards through signing and the final freshness
    /// check. No signer leaves the batch.
    ///
    /// # Errors
    /// Refuse a schema that is not a Capability-role export, an unenrolled
    /// or retired head, a backend that does not sign exports, and an outcome
    /// from any key but the batch issuer.
    pub(crate) fn sign_export<T: SignedExportPayload + Clone>(
        &self,
        body: T,
    ) -> Result<SignedExportEnvelope<T>, KernelError> {
        chio_kernel::ensure_capability_export_schema(T::SCHEMA_ID)?;
        let canonical = CanonicalBytes::from_serializable(&body)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
        let batch = self.select()?;
        let outcome = batch
            .authority
            .sign_capability_export(T::SCHEMA_ID, &canonical)?;
        if outcome.public_key.as_bytes() != batch.issuer.as_bytes() {
            return Err(KernelError::UntrustedIssuer);
        }
        self.require_current(&batch)?;
        Ok(SignedExportEnvelope {
            body,
            signer: outcome.public_key.id(),
            signature: outcome.signature,
        })
    }

    /// Issue a reputation credential for `subject` under this operation's
    /// enrolled head. The issuance policy admits the subject and validity
    /// first, so a refusal selects no head and contacts no signer. The batch
    /// holds both publication guards through signing and the final freshness
    /// check, and the outcome must come from the batch issuer.
    ///
    /// # Errors
    /// Refuse a window that ends before it starts, a policy denial, an
    /// unenrolled or retired head, a backend that does not sign reputation
    /// credentials, and an outcome from any key but the batch issuer.
    pub(crate) fn issue_reputation_credential(
        &self,
        subject: &PublicKey,
        scorecard: chio_reputation::LocalReputationScorecard,
        evidence: chio_credentials::ChioCredentialEvidence,
        issued_at: u64,
        valid_until: u64,
    ) -> Result<chio_credentials::ReputationCredential, KernelError> {
        let validity_seconds = valid_until.checked_sub(issued_at).ok_or_else(|| {
            KernelError::CapabilityIssuanceDenied(
                "reputation credential validity ends before it starts".to_string(),
            )
        })?;
        if let Some(policy) = &self.policy {
            policy.authorize_reputation_credential(subject, validity_seconds)?;
        }
        let credential_error = |error: chio_credentials::CredentialError| {
            KernelError::CapabilityIssuanceFailed(error.to_string())
        };
        let batch = self.select()?;
        let (unsigned, canonical) = chio_credentials::reputation_credential_signing_body(
            &batch.issuer,
            scorecard,
            evidence,
            None,
            issued_at,
            valid_until,
        )
        .map_err(credential_error)?;
        let outcome = batch.authority.sign_reputation_credential(&canonical)?;
        if outcome.public_key.as_bytes() != batch.issuer.as_bytes() {
            return Err(KernelError::UntrustedIssuer);
        }
        self.require_current(&batch)?;
        chio_credentials::complete_reputation_credential(unsigned, issued_at, outcome)
            .map_err(credential_error)
    }

    pub(super) fn issuance_policy(&self) -> Option<Arc<dyn chio_kernel::CapabilityIssuancePolicy>> {
        self.policy.clone()
    }

    pub(super) fn select(&self) -> Result<IssuanceBatch, KernelError> {
        let batch = (self.acquire)()?;
        self.require_current(&batch)?;
        Ok(batch)
    }

    fn require_enrolled(&self, batch: &IssuanceBatch) -> Result<(), KernelError> {
        match (&self.sqlite, &batch.sqlite) {
            (None, None) => {}
            (Some(source), Some(bound)) if bound.is_bound() && source.host.same_host(bound) => {}
            _ => return Err(KernelError::UntrustedIssuer),
        }
        self.view
            .require_current(&batch.snapshot)
            .map_err(|_| KernelError::UntrustedIssuer)?;
        batch
            .rotation
            .require_current(&batch.slots, batch.generation, &batch.issuer)
    }

    pub(super) fn require_current(&self, batch: &IssuanceBatch) -> Result<(), KernelError> {
        // Do not call a backend for a retired selection. A failing or
        // reentrant backend must never be the last check on a response.
        self.require_enrolled(batch)?;
        if batch.authority.authority_key_id()? != batch.issuer.id() {
            return Err(KernelError::UntrustedIssuer);
        }
        self.require_enrolled(batch)
    }
}

#[cfg(test)]
mod tests;
