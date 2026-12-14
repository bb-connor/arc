//! One validated selection of signing slots and verification keys.
//!
//! Load one snapshot at request entry. A replacement is a separate candidate
//! until its caller publishes it. A generation is local bookkeeping, never
//! proof of the signer selected for a retained operation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use chio_core_types::capability::attenuation::ScopeHash;
use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet, PublicKey, RoleKeyResolver};

use super::{KernelAuthorities, KernelAuthoritiesError};
use crate::kernel::key_resolver::KernelKeyResolver;

#[cfg(test)]
mod tests;

/// The signer set and the resolver built from the same installation.
pub struct KernelAuthoritySnapshot {
    generation: u64,
    pub(super) original_use: Arc<super::publication::OriginalUseFence>,
    authorities: Arc<KernelAuthorities>,
    resolver: KernelKeyResolver,
    current_issuers: BTreeSet<KeyId>,
    roots: BTreeMap<KeyId, ScopeHash>,
    dispatch_id: KeyId,
    dispatch_key: PublicKey,
}

impl KernelAuthoritySnapshot {
    /// Build the initial snapshot from installed slots and explicit policy.
    pub fn new(
        authorities: Arc<KernelAuthorities>,
        verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
        capability_issuers: &KeySet,
    ) -> Result<Self, KernelAuthoritiesError> {
        Self::new_with_roots(
            authorities,
            verify_only_keys,
            capability_issuers,
            &BTreeMap::new(),
        )
    }

    /// Install role pins and their issuer scope commitments atomically.
    pub fn new_with_roots(
        authorities: Arc<KernelAuthorities>,
        verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
        capability_issuers: &KeySet,
        roots: &BTreeMap<KeyId, ScopeHash>,
    ) -> Result<Self, KernelAuthoritiesError> {
        Self::build(0, authorities, verify_only_keys, capability_issuers, roots)
    }

    /// Prepare a complete replacement. Failed validation leaves the current
    /// selection unchanged. No old key is copied into the new trust set.
    pub fn next(
        &self,
        authorities: Arc<KernelAuthorities>,
        verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
        capability_issuers: &KeySet,
    ) -> Result<Self, KernelAuthoritiesError> {
        self.next_with_roots(
            authorities,
            verify_only_keys,
            capability_issuers,
            &BTreeMap::new(),
        )
    }

    /// Revalidate every root against the incoming issuer set.
    pub fn next_with_roots(
        &self,
        authorities: Arc<KernelAuthorities>,
        verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
        capability_issuers: &KeySet,
        roots: &BTreeMap<KeyId, ScopeHash>,
    ) -> Result<Self, KernelAuthoritiesError> {
        Self::build(
            self.next_generation()?,
            authorities,
            verify_only_keys,
            capability_issuers,
            roots,
        )
    }

    fn next_generation(&self) -> Result<u64, KernelAuthoritiesError> {
        self.generation
            .checked_add(1)
            .ok_or(KernelAuthoritiesError::GenerationExhausted)
    }

    /// A root-only replacement must keep the exact slots and resolver. It
    /// cannot repopulate retired issuers from the verification history.
    pub(super) fn replace_roots(
        &self,
        roots: &BTreeMap<KeyId, ScopeHash>,
    ) -> Result<Self, KernelAuthoritiesError> {
        self.validate_roots(roots)?;
        Ok(Self {
            generation: self.next_generation()?,
            original_use: Arc::default(),
            authorities: Arc::clone(&self.authorities),
            resolver: self.resolver.clone(),
            current_issuers: self.current_issuers.clone(),
            roots: roots.clone(),
            dispatch_id: self.dispatch_id,
            dispatch_key: self.dispatch_key.clone(),
        })
    }

    fn build(
        generation: u64,
        authorities: Arc<KernelAuthorities>,
        verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
        capability_issuers: &KeySet,
        roots: &BTreeMap<KeyId, ScopeHash>,
    ) -> Result<Self, KernelAuthoritiesError> {
        let resolver = KernelKeyResolver::from_authorities(
            &authorities,
            verify_only_keys,
            capability_issuers,
        )?;
        authorities.validate_federation_peers(&resolver)?;
        // This slot is mandatory and frozen at installation. Historical
        // resolver entries are never eligible for the request selection.
        let dispatch_id = authorities.dispatch.id;
        let dispatch_key = resolver
            .selected_dispatch(&dispatch_id)
            .filter(|key| key.as_bytes() == authorities.dispatch.key.as_bytes())
            .ok_or(KernelAuthoritiesError::InvalidResolverKeys)?;
        let mut current_issuers: BTreeSet<_> =
            capability_issuers.iter().map(|(id, _)| *id).collect();
        current_issuers.insert(authorities.capability.id);
        let snapshot = Self {
            generation,
            original_use: Arc::default(),
            authorities,
            resolver,
            current_issuers,
            roots: roots.clone(),
            dispatch_id,
            dispatch_key,
        };
        snapshot.validate_roots(&snapshot.roots)?;
        Ok(snapshot)
    }

    fn validate_roots(
        &self,
        roots: &BTreeMap<KeyId, ScopeHash>,
    ) -> Result<(), KernelAuthoritiesError> {
        for (id, digest) in roots {
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                || self.current_capability_issuer(id).is_none()
            {
                return Err(KernelAuthoritiesError::InvalidIssuerRoot);
            }
        }
        Ok(())
    }

    /// The current set includes the local slot even when explicitly listed
    /// as an issuer. Verification history and scope roots are separate.
    pub(crate) fn external_capability_issuer_count(&self) -> usize {
        let local = self.authorities.capability.id;
        self.current_issuers
            .iter()
            .filter(|id| **id != local)
            .count()
    }

    /// Resolve for live admission. A key retained only to check historic
    /// evidence is deliberately absent from the current issuer set.
    #[must_use]
    pub fn current_capability_issuer(&self, id: &KeyId) -> Option<PublicKey> {
        if !self.current_issuers.contains(id) {
            return None;
        }
        self.resolve(AuthorityRole::Capability, id)
            .filter(|key| key.id() == *id)
    }

    /// Retrieve only operator-installed roots from this immutable view.
    #[must_use]
    pub fn trusted_scope_hash(&self, issuer: &KeyId) -> Option<ScopeHash> {
        self.roots.get(issuer).cloned()
    }

    pub(crate) fn capability_trust_roots(&self) -> &BTreeMap<KeyId, ScopeHash> {
        &self.roots
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn authorities(&self) -> &KernelAuthorities {
        &self.authorities
    }

    /// Check an independently pinned public key against both the installed
    /// signing slot and the role resolver in this exact snapshot. PublicKey
    /// equality compares IDs, while original custody also binds the key bytes.
    pub(crate) fn matches_active_key(&self, role: AuthorityRole, expected: &PublicKey) -> bool {
        let exact =
            |key: &PublicKey| key.id() == expected.id() && key.as_bytes() == expected.as_bytes();
        self.authorities()
            .slot_keys()
            .any(|(slot, key)| slot == role && exact(key))
            && self
                .resolve(role, &expected.id())
                .is_some_and(|key| exact(&key))
    }

    pub(crate) fn resolver(&self) -> &KernelKeyResolver {
        &self.resolver
    }

    #[must_use]
    pub fn dispatch_id(&self) -> KeyId {
        self.dispatch_id
    }

    #[must_use]
    pub fn dispatch_key(&self) -> &PublicKey {
        &self.dispatch_key
    }
}

impl RoleKeyResolver for KernelAuthoritySnapshot {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        self.resolver().resolve(role, id)
    }
}

impl fmt::Debug for KernelAuthoritySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelAuthoritySnapshot")
            .field("generation", &self.generation)
            .field("authorities", &self.authorities)
            .finish_non_exhaustive()
    }
}

#[test]
fn external_issuer_count_excludes_local_alias_and_history_after_rotation(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::kernel::authorities::LocalRootSeed;
    use chio_core_types::crypto::{Keypair, Signer};

    let first_slots = Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
        [63; 32],
    ))?);
    let next_slots = Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
        [64; 32],
    ))?);
    let first_local = first_slots.capability().public_key()?;
    let next_local = next_slots.capability().public_key()?;
    let external = Keypair::generate().public_key();
    let first_issuers =
        KeySet::from_untrusted_keys([first_local.clone(), next_local.clone(), external.clone()])?;
    let first = KernelAuthoritySnapshot::new(first_slots, &BTreeMap::new(), &first_issuers)?;
    assert_eq!(first.external_capability_issuer_count(), 2);

    // An external issuer becomes the new local slot. Both retired keys
    // remain resolvable for verification but no external issuer is active.
    let history = BTreeMap::from([(
        AuthorityRole::Capability,
        KeySet::from_untrusted_keys([first_local.clone(), external.clone()])?,
    )]);
    let next = first.next(
        next_slots,
        &history,
        &KeySet::from_untrusted_keys([next_local])?,
    )?;
    for pin in [first_local, external] {
        assert_eq!(
            next.resolve(AuthorityRole::Capability, &pin.id()),
            Some(pin)
        );
    }
    assert_eq!(next.external_capability_issuer_count(), 0);
    assert_eq!(first.external_capability_issuer_count(), 2);
    Ok(())
}
