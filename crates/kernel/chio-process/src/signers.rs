//! Process identities are operator-provisioned Subject role signers. The
//! process table stores only their key ids; signing uses the signers the
//! trusted host installs in memory for this run.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, KeyId, RoleSigner, Signer};

use crate::ProcessError;

/// The host's in-memory process identities: every Subject signer by key id,
/// and for each spawn template the bounded pool of identities its dynamic
/// children may consume, one per child for life.
#[derive(Default)]
pub(crate) struct ProcessSigners {
    identities: BTreeMap<KeyId, Arc<RoleSigner>>,
    pools: BTreeMap<String, Vec<KeyId>>,
    pooled: BTreeSet<KeyId>,
}

impl ProcessSigners {
    /// Hold one identity. Only a Subject role signer is a process identity.
    fn insert(&mut self, signer: Arc<RoleSigner>) -> Result<KeyId, ProcessError> {
        if signer.role() != AuthorityRole::Subject {
            return Err(ProcessError::Invalid(
                "a process identity must be a Subject role signer",
            ));
        }
        let key_id = signer.public_key()?.id();
        self.identities.entry(key_id).or_insert(signer);
        Ok(key_id)
    }

    /// Hold the identity of a named process. A pooled identity is reserved
    /// for dynamic children and cannot name a configured process.
    pub(crate) fn insert_process(
        &mut self,
        signer: Arc<RoleSigner>,
    ) -> Result<KeyId, ProcessError> {
        let key_id = signer.public_key()?.id();
        if self.pooled.contains(&key_id) {
            return Err(ProcessError::Conflict);
        }
        self.insert(signer)
    }

    /// Name the pool of identities a spawn template may consume. Each must
    /// be a distinct Subject signer held by no process and no other pool.
    pub(crate) fn add_pool(
        &mut self,
        template: &str,
        signers: Vec<Arc<RoleSigner>>,
    ) -> Result<(), ProcessError> {
        crate::validate_id(template)?;
        if self.pools.contains_key(template) {
            return Err(ProcessError::Conflict);
        }
        let mut ids = Vec::with_capacity(signers.len());
        for signer in signers {
            let key_id = signer.public_key()?.id();
            if self.identities.contains_key(&key_id) || self.pooled.contains(&key_id) {
                return Err(ProcessError::Conflict);
            }
            self.insert(signer)?;
            self.pooled.insert(key_id);
            ids.push(key_id);
        }
        self.pools.insert(template.to_owned(), ids);
        Ok(())
    }

    /// The signer for a persisted process identity, refused by name when
    /// the host installed none for this run.
    pub(crate) fn signer(
        &self,
        process: &str,
        key_id: &KeyId,
    ) -> Result<&RoleSigner, ProcessError> {
        self.identities
            .get(key_id)
            .map(AsRef::as_ref)
            .ok_or_else(|| ProcessError::SignerMissing(process.to_owned()))
    }

    pub(crate) fn pool(&self, template: &str) -> &[KeyId] {
        self.pools.get(template).map_or(&[], Vec::as_slice)
    }
}
