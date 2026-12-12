//! The kernel's role key resolver.
//!
//! A [`KernelKeyResolver`] answers a verifier's `(role, KeyId)` lookup from a
//! table the kernel pins: one [`KeySet`] per role. A key pinned for one role
//! never resolves for another, and a role with no pinned key resolves nothing.

use std::collections::BTreeMap;

use chio_core::crypto::{AuthorityRole, KeyId, KeyResolver, KeySet, PublicKey, RoleKeyResolver};

/// Pinned role keys, built once per verification and read-only after that.
#[derive(Clone, Debug, Default)]
pub(crate) struct KernelKeyResolver {
    keys: BTreeMap<AuthorityRole, KeySet>,
}

impl KernelKeyResolver {
    /// Pin each `(role, key)` entry. A key listed twice for one role is
    /// pinned once; a key listed for two roles is pinned for both, and each
    /// role resolves it only under its own entry.
    pub(crate) fn pinned(
        entries: impl IntoIterator<Item = (AuthorityRole, PublicKey)>,
    ) -> Result<Self, chio_core::Error> {
        let mut by_role: BTreeMap<AuthorityRole, BTreeMap<KeyId, PublicKey>> = BTreeMap::new();
        for (role, key) in entries {
            let keys = by_role.entry(role).or_default();
            if let Some(previous) = keys.get(&key.id()) {
                if previous.as_bytes() != key.as_bytes() {
                    return Err(chio_core::Error::InvalidKeyId(format!(
                        "conflicting keys for {} under {role}",
                        key.id()
                    )));
                }
            } else {
                keys.insert(key.id(), key);
            }
        }
        let keys = by_role
            .into_iter()
            .map(|(role, keys)| Ok((role, KeySet::from_untrusted_keys(keys.into_values())?)))
            .collect::<Result<_, chio_core::Error>>()?;
        Ok(Self { keys })
    }
}

impl RoleKeyResolver for KernelKeyResolver {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        self.keys.get(&role).and_then(|keys| keys.resolve(id))
    }
}
