//! Immutable role pins for one kernel authority snapshot.
//!
//! Historical verification and active Dispatch selection are distinct.
//! A retired key may verify historical evidence without authorizing a nonce.

use std::collections::{btree_map::Entry, BTreeMap};

use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet, PublicKey, RoleKeyResolver};

use super::authorities::{KernelAuthorities, KernelAuthoritiesError};

#[derive(Clone, Debug, Default)]
pub(crate) struct KernelKeyResolver {
    // Index by the re-derived id so one key cannot occupy two roles.
    keys: BTreeMap<KeyId, (AuthorityRole, PublicKey)>,
    active_dispatch: Option<KeyId>,
}

impl KernelKeyResolver {
    /// Build a fresh snapshot from cached slot keys and explicit policy.
    /// No signer backend or previous snapshot participates in resolution.
    pub(crate) fn from_authorities(
        authorities: &KernelAuthorities,
        verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
        capability_issuers: &KeySet,
    ) -> Result<Self, KernelAuthoritiesError> {
        let mut resolver = Self::default();
        let dispatch = authorities.key_id(AuthorityRole::Dispatch).ok_or(
            KernelAuthoritiesError::MissingSlot {
                role: AuthorityRole::Dispatch,
            },
        )?;
        for (role, key) in authorities.slot_keys() {
            if role != AuthorityRole::Capability && capability_issuers.get(&key.id()).is_some() {
                return Err(KernelAuthoritiesError::OwnKeyInTrustSet { role });
            }
            resolver.insert(role, key.clone())?;
        }
        // Only a cached active slot can satisfy the selection.
        if !matches!(
            resolver.keys.get(&dispatch),
            Some((AuthorityRole::Dispatch, _))
        ) {
            return Err(KernelAuthoritiesError::InvalidResolverKeys);
        }
        resolver.active_dispatch = Some(dispatch);
        for (_, key) in capability_issuers.iter() {
            // The active Capability slot may also be explicitly trusted.
            // Collapse only this exact overlap, before adding retired pins.
            if matches!(resolver.keys.get(&key.id()),
                Some((AuthorityRole::Capability, active)) if active.as_bytes() == key.as_bytes()
            ) {
                continue;
            }
            resolver.insert(AuthorityRole::Capability, key.clone())?;
        }
        for (&role, keys) in verify_only_keys {
            for (_, key) in keys.iter() {
                resolver.insert(role, key.clone())?;
            }
        }
        Ok(resolver)
    }

    /// Explicit verification pins carry no active Dispatch selection.
    pub(crate) fn pinned(
        entries: impl IntoIterator<Item = (AuthorityRole, PublicKey)>,
    ) -> Result<Self, chio_core::Error> {
        let mut resolver = Self::default();
        for (role, key) in entries {
            resolver.insert(role, key).map_err(|_| {
                chio_core::Error::InvalidKeyId(format!("conflicting role pin for {role}"))
            })?;
        }
        Ok(resolver)
    }

    // As in DisjointRoleKeys, even a repeated pin for one role is invalid.
    fn insert(
        &mut self,
        role: AuthorityRole,
        key: PublicKey,
    ) -> Result<(), KernelAuthoritiesError> {
        match self.keys.entry(key.id()) {
            Entry::Vacant(entry) => {
                entry.insert((role, key));
            }
            Entry::Occupied(entry) => {
                let (first, _) = entry.get();
                if *first != role {
                    return Err(KernelAuthoritiesError::KeyInTwoRoles {
                        first: *first,
                        second: role,
                    });
                }
                return Err(KernelAuthoritiesError::InvalidResolverKeys);
            }
        }
        Ok(())
    }

    /// A nonce or dispatch authorization expires across Dispatch rotation.
    /// The frozen id comes from the request's independently selected slot.
    pub(crate) fn selected_dispatch(&self, frozen: &KeyId) -> Option<PublicKey> {
        if self.active_dispatch.as_ref() != Some(frozen) {
            return None;
        }
        self.resolve(AuthorityRole::Dispatch, frozen)
            .filter(|key| &key.id() == frozen)
    }
}

impl RoleKeyResolver for KernelKeyResolver {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        let (assigned, key) = self.keys.get(id)?;
        (*assigned == role).then(|| key.clone())
    }
}
