//! Role-pinned key table shared by the integration tests.
#![allow(
    dead_code,
    reason = "shared by several test binaries, each using a subset"
)]

use chio_core_types::crypto::{
    AuthorityRole, KeyId, Keypair, PublicKey, RoleKeyResolver, RoleSigner,
};

/// Bind issuance to the Capability role. Verifiers receive an independent
/// table of public keys, never a key selected from the token.
pub fn capability_signer(issuer: &Keypair) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Capability,
        std::sync::Arc::new(issuer.clone()),
    )
}

/// Keys pinned per role. A key resolves only under the role it was pinned
/// for and only under its own id.
#[derive(Default)]
pub struct PinnedRoleKeys {
    entries: Vec<(AuthorityRole, PublicKey)>,
}

impl PinnedRoleKeys {
    /// A table that resolves nothing.
    pub fn empty() -> Self {
        Self::default()
    }

    /// A table pinning every key in `keys` for `role`.
    pub fn pinned<I>(role: AuthorityRole, keys: I) -> Self
    where
        I: IntoIterator<Item = PublicKey>,
    {
        Self::default().with(role, keys)
    }

    /// Add every key in `keys` for `role`.
    pub fn with<I>(mut self, role: AuthorityRole, keys: I) -> Self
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
