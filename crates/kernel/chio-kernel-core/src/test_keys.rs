//! Role-pinned key table for the crate's unit tests.

use alloc::vec::Vec;

use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey, RoleKeyResolver};

/// Keys pinned per role. A key resolves only under the role it was pinned
/// for and only under its own id.
#[derive(Default)]
pub(crate) struct PinnedRoleKeys {
    entries: Vec<(AuthorityRole, PublicKey)>,
}

impl PinnedRoleKeys {
    /// A table that resolves nothing.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// A table pinning every key in `keys` for `role`.
    pub(crate) fn pinned<I>(role: AuthorityRole, keys: I) -> Self
    where
        I: IntoIterator<Item = PublicKey>,
    {
        Self::default().with(role, keys)
    }

    /// Add every key in `keys` for `role`.
    pub(crate) fn with<I>(mut self, role: AuthorityRole, keys: I) -> Self
    where
        I: IntoIterator<Item = PublicKey>,
    {
        self.entries.extend(keys.into_iter().map(|key| (role, key)));
        self
    }
}

impl RoleKeyResolver for PinnedRoleKeys {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        self.entries
            .iter()
            .find(|(pinned_role, key)| *pinned_role == role && key.id() == *id)
            .map(|(_, key)| key.clone())
    }
}
