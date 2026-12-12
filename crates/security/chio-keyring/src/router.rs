use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

use chio_core_types::crypto::{verify_wrapper, SigningMessage, SigningWrapper};
use chio_core_types::{
    canonical_json_bytes, sha256, sign_wrapped_bytes, sign_wrapped_for_identity, AuthorityRole,
    CanonicalBytes, Hash, KeyId, PublicKey, RoleSigner, Signature, Signer, SigningOutcome,
};
use serde::{Deserialize, Serialize};

use crate::signing::{require_role, verify_own_custody_value};
use crate::{
    AnchorId, EventId, IndependentKeyLogServices, KeyringError, Result, SignedArtifactTimeAnchor,
    SqliteKeyLogStore,
};

pub const KEYRING_ARTIFACT_SIGNATURE_SCHEMA: &str = "chio.keyring.artifact-signature.v1";
const ARTIFACT_HASH_DOMAIN: &[u8] = b"chio.keyring.artifact-hash.v1\0";

pub(crate) fn artifact_hash(artifact: &[u8]) -> Result<Hash> {
    domain_hash(ARTIFACT_HASH_DOMAIN, artifact)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyringArtifactSignature {
    pub schema: String,
    pub artifact_hash: Hash,
    pub key_id: KeyId,
    pub signing_epoch: u64,
    pub artifact_signature: Signature,
    pub fence_signature: Signature,
}

/// Atomic router result for one returned authority artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringSigningResult {
    pub public_key: PublicKey,
    pub key_id: KeyId,
    pub signing_epoch: u64,
    pub signature: Signature,
    pub evidence: KeyringArtifactSignature,
    pub time_anchor: Option<SignedArtifactTimeAnchor>,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct ArtifactSignatureStatement<'a> {
    schema: &'static str,
    artifact_hash: Hash,
    key_id: KeyId,
    signing_epoch: u64,
    artifact_signature: &'a Signature,
}

/// What the router signs: a wrapper message forwarded through the
/// [`Signer`] boundary, or a canonical body it wraps itself.
#[derive(Clone, Copy)]
enum RouterArtifact<'a> {
    Forwarded(SigningMessage<'a>),
    Canonical {
        schema_id: &'a str,
        canonical: &'a CanonicalBytes,
    },
}

impl KeyringArtifactSignature {
    /// Signs the fence statement binding `artifact_outcome` to the active key
    /// and epoch under `chio.keyring.artifact-signature.v1`, an any-role id
    /// about the signer's own custody: `key_id` must be `active`'s own key.
    pub(crate) fn sign_fence(
        active: &dyn Signer,
        public_key: &PublicKey,
        artifact_hash: Hash,
        key_id: KeyId,
        signing_epoch: u64,
        artifact_outcome: SigningOutcome,
    ) -> Result<Self> {
        if public_key.id() != key_id || artifact_outcome.public_key != *public_key {
            return Err(KeyringError::InvalidSignature);
        }
        let artifact_signature = artifact_outcome.signature;
        let (fence_outcome, _) = sign_wrapped_for_identity(
            active,
            public_key,
            KEYRING_ARTIFACT_SIGNATURE_SCHEMA,
            &ArtifactSignatureStatement {
                schema: KEYRING_ARTIFACT_SIGNATURE_SCHEMA,
                artifact_hash,
                key_id,
                signing_epoch,
                artifact_signature: &artifact_signature,
            },
        )?;
        Ok(Self {
            schema: KEYRING_ARTIFACT_SIGNATURE_SCHEMA.to_string(),
            artifact_hash,
            key_id,
            signing_epoch,
            artifact_signature,
            fence_signature: fence_outcome.signature,
        })
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        crate::from_bounded_json(bytes)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json_bytes(self)?)
    }

    /// Verifies the fence under `public_key`, which must be the key the
    /// fence names (own custody).
    pub fn verify(&self, public_key: &PublicKey) -> Result<()> {
        if self.schema != KEYRING_ARTIFACT_SIGNATURE_SCHEMA {
            return Err(KeyringError::InvalidSignature);
        }
        verify_own_custody_value(
            public_key,
            &self.key_id,
            KEYRING_ARTIFACT_SIGNATURE_SCHEMA,
            &ArtifactSignatureStatement {
                schema: KEYRING_ARTIFACT_SIGNATURE_SCHEMA,
                artifact_hash: self.artifact_hash,
                key_id: self.key_id,
                signing_epoch: self.signing_epoch,
                artifact_signature: &self.artifact_signature,
            },
            &self.fence_signature,
        )
        .map_err(|_| KeyringError::InvalidSignature)
    }

    /// Verifies the fence and the artifact signature over `artifact`, which
    /// must be the 152 signing-wrapper bytes the router signed.
    pub fn verify_artifact_bytes(&self, public_key: &PublicKey, artifact: &[u8]) -> Result<()> {
        self.verify(public_key)?;
        let wrapper =
            SigningWrapper::from_bytes(artifact).map_err(|_| KeyringError::InvalidSignature)?;
        if domain_hash(ARTIFACT_HASH_DOMAIN, artifact)? != self.artifact_hash
            || verify_wrapper(public_key, &wrapper, &self.artifact_signature).is_err()
        {
            return Err(KeyringError::InvalidSignature);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingLease {
    event_id: EventId,
    key_id: KeyId,
    base_epoch: u64,
}

pub struct StagedPendingBackend {
    lease: PendingLease,
    backend: Option<Arc<dyn Signer>>,
    owner: Weak<RwLock<RouterState>>,
}

impl Drop for StagedPendingBackend {
    fn drop(&mut self) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        // A poisoned router remains unavailable. Only this handle's lease may
        // be released; successful activation has already consumed it.
        let Ok(mut state) = owner.write() else {
            return;
        };
        if state.pending_lease.as_ref() == Some(&self.lease) {
            state.pending_lease = None;
        }
    }
}

struct RouterState {
    active_key_id: KeyId,
    signing_epoch: u64,
    /// Signs the fence: an any-role statement about its own custody.
    active: Arc<dyn Signer>,
    /// The same key bound to the log's role: signs every routed artifact.
    active_role: RoleSigner,
    pending_lease: Option<PendingLease>,
}

pub struct KeyringSigningRouter {
    store: Arc<SqliteKeyLogStore>,
    state: Arc<RwLock<RouterState>>,
    artifact_time_signer: Option<ArtifactTimeSigner>,
}

struct ArtifactTimeSigner {
    anchor_id: AnchorId,
    signer: Arc<RoleSigner>,
}

impl KeyringSigningRouter {
    /// Returns true only when `store` is the exact durable selector store used
    /// by this router. Runtime composition uses this identity check to prevent
    /// signing through one key log while resolving trust through another.
    #[must_use]
    pub fn uses_store(&self, store: &Arc<SqliteKeyLogStore>) -> bool {
        Arc::ptr_eq(&self.store, store)
    }

    /// Enterprise routers may activate a selector only through the runtime
    /// path that carries the required migration admission guard.
    #[must_use]
    pub(crate) fn requires_enterprise_activation_guard(&self) -> bool {
        self.artifact_time_signer.is_some()
    }

    pub fn configuration_binding(&self) -> Result<Hash> {
        self.store.configuration_binding()
    }

    pub fn open(store: Arc<SqliteKeyLogStore>, active: Arc<dyn Signer>) -> Result<Self> {
        Self::open_inner(store, active, None)
    }

    /// `artifact_time_signer` must be bound to
    /// [`AuthorityRole::KeyLogTimeAnchor`] and hold the key the policy pins
    /// for `anchor_id`.
    pub fn open_enterprise(
        store: Arc<SqliteKeyLogStore>,
        active: Arc<dyn Signer>,
        anchor_id: AnchorId,
        artifact_time_signer: Arc<RoleSigner>,
    ) -> Result<Self> {
        require_role(&artifact_time_signer, AuthorityRole::KeyLogTimeAnchor)?;
        store.validate_artifact_time_signer(&anchor_id, &artifact_time_signer.public_key()?)?;
        for signature in store.load_artifact_signatures()? {
            if store
                .artifact_time_anchor(&signature.artifact_hash)?
                .is_none()
            {
                return Err(KeyringError::StateInvariant(
                    "enterprise artifact signature is missing trusted-time evidence",
                ));
            }
        }
        Self::open_inner(
            store,
            active,
            Some(ArtifactTimeSigner {
                anchor_id,
                signer: artifact_time_signer,
            }),
        )
    }

    fn open_inner(
        store: Arc<SqliteKeyLogStore>,
        active: Arc<dyn Signer>,
        artifact_time_signer: Option<ArtifactTimeSigner>,
    ) -> Result<Self> {
        let durable = store
            .load_state()?
            .ok_or(KeyringError::StateInvariant("key log is not initialized"))?;
        let selector = durable.active_signing_key()?;
        let active_public_key = active.public_key()?;
        if active_public_key != selector.public_key {
            return Err(KeyringError::StateInvariant(
                "active backend does not match durable key selector",
            ));
        }
        let active_role = RoleSigner::new(store.role(), Arc::clone(&active));
        Ok(Self {
            store,
            state: Arc::new(RwLock::new(RouterState {
                active_key_id: active_public_key.id(),
                signing_epoch: durable.signing_epoch(),
                active,
                active_role,
                pending_lease: None,
            })),
            artifact_time_signer,
        })
    }

    pub fn stage_pending(
        &self,
        event_id: EventId,
        backend: Arc<dyn Signer>,
    ) -> Result<StagedPendingBackend> {
        let mut router = self.write_state()?;
        if router.pending_lease.is_some() {
            return Err(KeyringError::StateInvariant(
                "a pending signing backend is already staged",
            ));
        }
        let durable = self
            .store
            .load_state()?
            .ok_or(KeyringError::StateInvariant("key log is not initialized"))?;
        if durable.active_signing_key()?.key_id != router.active_key_id
            || durable.signing_epoch() != router.signing_epoch
            || durable.pending_event_id() != Some(&event_id)
        {
            return Err(KeyringError::StateInvariant(
                "pending event does not match durable key selector",
            ));
        }
        let pending = durable
            .pending_rotation_key()
            .ok_or(KeyringError::StateInvariant(
                "durable pending key is absent",
            ))?;
        let backend_public_key = backend.public_key()?;
        let key_id = backend_public_key.id();
        if key_id != pending.key_id || backend_public_key != pending.public_key {
            return Err(KeyringError::StateInvariant(
                "pending backend does not match durable pending key",
            ));
        }
        let lease = PendingLease {
            event_id,
            key_id,
            base_epoch: router.signing_epoch,
        };
        router.pending_lease = Some(lease.clone());
        Ok(StagedPendingBackend {
            lease,
            backend: Some(backend),
            owner: Arc::downgrade(&self.state),
        })
    }

    /// Sign the signing wrapper over the canonical `artifact` under
    /// `schema_id` at `expected_epoch`.
    pub fn sign_canonical<T: Serialize>(
        &self,
        expected_epoch: u64,
        schema_id: &str,
        artifact: &T,
    ) -> Result<KeyringArtifactSignature> {
        let canonical = CanonicalBytes::from_serializable(artifact)?;
        self.sign_bound(
            Some(expected_epoch),
            None,
            RouterArtifact::Canonical {
                schema_id,
                canonical: &canonical,
            },
        )
        .map(|result| result.evidence)
    }

    /// Sign the signing wrapper over `canonical` under `schema_id` with the
    /// active selector and return the complete durable result.
    pub fn sign_wrapped_with_identity(
        &self,
        schema_id: &str,
        canonical: &CanonicalBytes,
    ) -> Result<KeyringSigningResult> {
        self.sign_bound(
            None,
            None,
            RouterArtifact::Canonical {
                schema_id,
                canonical,
            },
        )
    }

    /// [`Self::sign_wrapped_with_identity`] bound to `expected_public_key`.
    pub fn sign_wrapped_for_identity(
        &self,
        expected_public_key: &PublicKey,
        schema_id: &str,
        canonical: &CanonicalBytes,
    ) -> Result<KeyringSigningResult> {
        self.sign_bound(
            None,
            Some(expected_public_key),
            RouterArtifact::Canonical {
                schema_id,
                canonical,
            },
        )
    }

    /// Sign a wrapper message with the active selector. Exempt-format
    /// messages are refused: no exempt caller signs through the router.
    pub fn sign_message_with_identity(
        &self,
        message: SigningMessage<'_>,
    ) -> Result<KeyringSigningResult> {
        self.sign_bound(None, None, RouterArtifact::Forwarded(message))
    }

    /// [`Self::sign_message_with_identity`] bound to `expected_public_key`.
    pub fn sign_message_for_identity(
        &self,
        expected_public_key: &PublicKey,
        message: SigningMessage<'_>,
    ) -> Result<KeyringSigningResult> {
        self.sign_bound(
            None,
            Some(expected_public_key),
            RouterArtifact::Forwarded(message),
        )
    }

    /// Resolve the exact durable evidence produced by a prior router-backed
    /// signature. This never signs. It lets guarded [`Signer`] wrappers
    /// retain their enforcement boundary while callers recover the evidence
    /// that the trait-level signing outcome cannot represent.
    pub fn persisted_signing_result_for_artifact(
        &self,
        expected_public_key: &PublicKey,
        artifact: &[u8],
        expected_signature: &Signature,
    ) -> Result<KeyringSigningResult> {
        if artifact.len() > crate::MAX_CANONICAL_RECORD_BYTES {
            return Err(KeyringError::Canonical(
                "artifact exceeds 1048576 bytes".to_string(),
            ));
        }
        let artifact_hash = domain_hash(ARTIFACT_HASH_DOMAIN, artifact)?;
        let evidence = self
            .store
            .artifact_signature(&artifact_hash)?
            .ok_or(KeyringError::InvalidArtifactTimeEvidence)?;
        if evidence.artifact_signature != *expected_signature {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        evidence.verify_artifact_bytes(expected_public_key, artifact)?;
        let time_anchor = self
            .store
            .artifact_time_anchor(&artifact_hash)?
            .ok_or(KeyringError::InvalidArtifactTimeEvidence)?;
        if time_anchor.body.artifact_hash != artifact_hash {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        Ok(KeyringSigningResult {
            public_key: expected_public_key.clone(),
            key_id: evidence.key_id,
            signing_epoch: evidence.signing_epoch,
            signature: evidence.artifact_signature.clone(),
            evidence,
            time_anchor: Some(time_anchor),
        })
    }

    fn sign_bound(
        &self,
        expected_epoch: Option<u64>,
        expected_public_key: Option<&PublicKey>,
        input: RouterArtifact<'_>,
    ) -> Result<KeyringSigningResult> {
        let router = self.read_state()?;
        // The durable selector, not this router's cache, decides whether the
        // current key is honoured: a suspend appended by any writer stops
        // signing before a signature exists.
        if self
            .store
            .head()?
            .ok_or(KeyringError::StateInvariant("key log is not initialized"))?
            .suspended
        {
            return Err(KeyringError::Suspended);
        }
        let wrapper = match input {
            RouterArtifact::Forwarded(message) => {
                if message.exempt_format().is_some() {
                    return Err(KeyringError::StateInvariant(
                        "keyring router signs only signing-wrapper messages",
                    ));
                }
                SigningWrapper::from_bytes(message.as_bytes())?
            }
            RouterArtifact::Canonical {
                schema_id,
                canonical,
            } => {
                if canonical.len() > crate::MAX_CANONICAL_RECORD_BYTES {
                    return Err(KeyringError::Canonical(
                        "canonical artifact exceeds 1048576 bytes".to_string(),
                    ));
                }
                SigningWrapper::new(schema_id, canonical)?
            }
        };
        let artifact: &[u8] = wrapper.as_bytes();
        let artifact_hash = domain_hash(ARTIFACT_HASH_DOMAIN, artifact)?;
        if expected_epoch.is_some_and(|expected| router.signing_epoch != expected) {
            return Err(KeyringError::StateInvariant("stale signing epoch"));
        }
        let public_key = router.active.public_key()?;
        if expected_public_key.is_some_and(|expected| expected != &public_key) {
            return Err(KeyringError::StateInvariant(
                "active signing identity does not match the requested key",
            ));
        }
        if public_key.id() != router.active_key_id {
            return Err(KeyringError::StateInvariant(
                "active backend changed signing identity",
            ));
        }
        if let Some(existing) = self.store.artifact_signature(&artifact_hash)? {
            if existing.key_id != router.active_key_id
                || existing.signing_epoch != router.signing_epoch
            {
                return Err(KeyringError::StateInvariant(
                    "artifact signature conflicts with the active signing epoch",
                ));
            }
            existing.verify_artifact_bytes(&public_key, artifact)?;
            let time_anchor = self.artifact_time_anchor_for_existing(&artifact_hash)?;
            return Ok(KeyringSigningResult {
                public_key,
                key_id: existing.key_id,
                signing_epoch: existing.signing_epoch,
                signature: existing.artifact_signature.clone(),
                evidence: existing,
                time_anchor,
            });
        }
        // The artifact goes through the signer bound to the log's role, so
        // a schema id of another role is refused before the key signs.
        let artifact_outcome = match input {
            RouterArtifact::Forwarded(message) => router.active_role.sign(message)?,
            RouterArtifact::Canonical {
                schema_id,
                canonical,
            } => sign_wrapped_bytes(&router.active_role, schema_id, canonical)?,
        };
        if artifact_outcome.public_key != public_key {
            return Err(KeyringError::StateInvariant(
                "active backend changed signing identity",
            ));
        }
        let evidence = KeyringArtifactSignature::sign_fence(
            router.active.as_ref(),
            &public_key,
            artifact_hash,
            router.active_key_id,
            router.signing_epoch,
            artifact_outcome,
        )?;
        evidence.verify(&public_key)?;
        evidence.verify_artifact_bytes(&public_key, artifact)?;
        let (persisted, time_anchor) = match &self.artifact_time_signer {
            Some(anchor_signer) => {
                let anchor = self.store.build_local_artifact_time_anchor(
                    artifact_hash,
                    &anchor_signer.anchor_id,
                    &anchor_signer.signer,
                )?;
                let persisted = self
                    .store
                    .persist_artifact_signature_with_time_anchor(&evidence, &anchor)?;
                (persisted, Some(anchor))
            }
            None => (self.store.persist_artifact_signature(&evidence)?, None),
        };
        persisted.verify_artifact_bytes(&public_key, artifact)?;
        Ok(KeyringSigningResult {
            public_key,
            key_id: persisted.key_id,
            signing_epoch: persisted.signing_epoch,
            signature: persisted.artifact_signature.clone(),
            evidence: persisted,
            time_anchor,
        })
    }

    fn artifact_time_anchor_for_existing(
        &self,
        artifact_hash: &Hash,
    ) -> Result<Option<SignedArtifactTimeAnchor>> {
        if self.artifact_time_signer.is_none() {
            return Ok(None);
        }
        self.store
            .artifact_time_anchor(artifact_hash)?
            .map(Some)
            .ok_or(KeyringError::StateInvariant(
                "enterprise artifact signature is missing trusted-time evidence",
            ))
    }

    pub fn signing_epoch(&self) -> Result<u64> {
        Ok(self.read_state()?.signing_epoch)
    }

    pub fn active_public_key(&self) -> Result<PublicKey> {
        Ok(self.read_state()?.active.public_key()?)
    }

    pub fn activate_rotation(
        &self,
        staged: &mut StagedPendingBackend,
        checkpoint_hash: &Hash,
        operator: &RoleSigner,
    ) -> Result<()> {
        if self.requires_enterprise_activation_guard() {
            return Err(KeyringError::StateInvariant(
                "enterprise router activation requires the guarded enterprise runtime",
            ));
        }
        self.activate_rotation_with_fence(staged, checkpoint_hash, operator, || Ok(()))
    }

    pub(crate) fn activate_rotation_guarded(
        &self,
        staged: &mut StagedPendingBackend,
        checkpoint_hash: &Hash,
        operator: &RoleSigner,
        activation_guard: &dyn crate::runtime::KeyLogActivationGuard,
    ) -> Result<()> {
        self.activate_rotation_with_fence(staged, checkpoint_hash, operator, || {
            activation_guard.require_activation()
        })
    }

    fn activate_rotation_with_fence<F>(
        &self,
        staged: &mut StagedPendingBackend,
        checkpoint_hash: &Hash,
        operator: &RoleSigner,
        activation_fence: F,
    ) -> Result<()>
    where
        F: Fn() -> Result<()>,
    {
        let mut router = self.write_state()?;
        let durable = self
            .store
            .load_state()?
            .ok_or(KeyringError::StateInvariant("key log is not initialized"))?;
        if durable.pending_event_id().is_none()
            && durable.active_signing_key()?.key_id == staged.lease.key_id
            && durable.signing_epoch() > staged.lease.base_epoch
            && router.active_key_id == durable.active_signing_key()?.key_id
            && router.signing_epoch == durable.signing_epoch()
        {
            activation_fence()?;
            if router.pending_lease.as_ref() == Some(&staged.lease) {
                router.pending_lease = None;
            }
            let discarded = staged.backend.take();
            drop(router);
            drop(discarded);
            return Ok(());
        }
        let pending = router
            .pending_lease
            .as_ref()
            .ok_or(KeyringError::StateInvariant(
                "pending signing lease is absent",
            ))?;
        if pending != &staged.lease || staged.backend.is_none() {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        if durable.active_signing_key()?.key_id != router.active_key_id
            || durable.signing_epoch() != router.signing_epoch
            || durable.pending_event_id() != Some(&staged.lease.event_id)
            || durable.pending_rotation_key().map(|key| key.key_id) != Some(staged.lease.key_id)
        {
            return Err(KeyringError::StateInvariant(
                "router selector does not match durable pending rotation",
            ));
        }
        let backend = staged.backend.as_ref().ok_or(KeyringError::StateInvariant(
            "staged signing backend is absent",
        ))?;
        if backend.public_key()?.id() != staged.lease.key_id {
            return Err(KeyringError::StateInvariant(
                "staged signing backend changed identity",
            ));
        }
        activation_fence()?;
        let activated =
            self.store
                .activate_rotation(&staged.lease.event_id, checkpoint_hash, operator)?;
        let backend = staged.backend.take().ok_or(KeyringError::StateInvariant(
            "staged signing backend disappeared",
        ))?;
        router.active_key_id = staged.lease.key_id;
        router.signing_epoch = activated.signing_epoch();
        let role = router.active_role.role();
        router.active_role = RoleSigner::new(role, Arc::clone(&backend));
        let retired = std::mem::replace(&mut router.active, backend);
        router.pending_lease = None;
        drop(router);
        drop(retired);
        Ok(())
    }

    fn read_state(&self) -> Result<RwLockReadGuard<'_, RouterState>> {
        self.state.read().map_err(|_| KeyringError::Synchronization)
    }

    fn write_state(&self) -> Result<RwLockWriteGuard<'_, RouterState>> {
        self.state
            .write()
            .map_err(|_| KeyringError::Synchronization)
    }
}

pub struct KeyringAuthoritySigner {
    router: Arc<KeyringSigningRouter>,
    _independent_services: Arc<IndependentKeyLogServices>,
}

impl KeyringAuthoritySigner {
    pub fn new_enterprise(
        router: Arc<KeyringSigningRouter>,
        independent_services: Arc<IndependentKeyLogServices>,
    ) -> Result<Self> {
        if !router.requires_enterprise_activation_guard() {
            return Err(KeyringError::StateInvariant(
                "enterprise authority signing requires an enterprise router",
            ));
        }
        if router.configuration_binding()? != independent_services.configuration_binding() {
            return Err(KeyringError::StateInvariant(
                "authority router and independent services use different policy bindings",
            ));
        }
        Ok(Self {
            router,
            _independent_services: independent_services,
        })
    }
}

impl Signer for KeyringAuthoritySigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        self.router
            .active_public_key()
            .map_err(|error| chio_core_types::Error::InvalidPublicKey(error.to_string()))
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.router
            .sign_message_with_identity(message)
            .map(|result| SigningOutcome {
                public_key: result.public_key,
                signature: result.signature,
            })
            .map_err(|error| chio_core_types::Error::SigningFailed(error.to_string()))
    }
}

fn domain_hash(domain: &[u8], bytes: &[u8]) -> Result<Hash> {
    let capacity = domain
        .len()
        .checked_add(bytes.len())
        .ok_or(KeyringError::NumericRange)?;
    let mut input = Vec::with_capacity(capacity);
    input.extend_from_slice(domain);
    input.extend_from_slice(bytes);
    Ok(sha256(&input))
}

#[cfg(test)]
mod signed_wire_vector_tests;
