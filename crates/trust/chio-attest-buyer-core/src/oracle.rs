use std::collections::BTreeSet;

use chio_core_types::crypto::KeyId;
use chio_federation::bilateral_verifier::RevocationOracle;

#[derive(Debug, Clone)]
pub(crate) struct OfflineRevocationOracle {
    pub(crate) revoked_key_fingerprints: BTreeSet<KeyId>,
}

impl RevocationOracle for OfflineRevocationOracle {
    fn is_active_at_epoch(&self, fingerprint: &KeyId, _epoch_height: u64) -> bool {
        !self.revoked_key_fingerprints.contains(fingerprint)
    }
}
