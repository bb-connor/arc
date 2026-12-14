use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, Keypair, RoleSigner};
use std::sync::{Arc, LazyLock};

pub struct Subject {
    id: KeyId,
    signer: RoleSigner,
}

impl Subject {
    pub fn new(seed: u8) -> Self {
        let key = Keypair::from_seed(&[seed; 32]);
        Self {
            id: key.public_key().id(),
            signer: RoleSigner::new(AuthorityRole::Subject, Arc::new(key)),
        }
    }
    pub fn id(&self) -> KeyId {
        self.id
    }
}

impl std::ops::Deref for Subject {
    type Target = RoleSigner;
    fn deref(&self) -> &RoleSigner {
        &self.signer
    }
}

/// Independent fixture enrollment. Never collect keys from the test artifacts.
pub static KEYS: LazyLock<DisjointRoleKeys> = LazyLock::new(|| {
    let seeds = [1, 2, 3, 4, 6, 9, 10, 15, 16, 17, 41, 42, 43, 44, 45, 46, 51];
    match DisjointRoleKeys::from_pins(seeds.into_iter().map(|seed| {
        (
            AuthorityRole::Subject,
            Keypair::from_seed(&[seed; 32]).public_key(),
        )
    })) {
        Ok(keys) => keys,
        Err(error) => panic!("invalid test enrollment {error}"),
    }
});
