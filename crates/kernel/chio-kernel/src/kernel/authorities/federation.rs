//! An operator binds a peer's identity to its separate bilateral signing key.
//! Neither a handshake nor a key in the verification history creates a binding.

use super::{AuthorityRole, KernelAuthorities, KernelAuthoritiesError, PublicKey};
use chio_core_types::crypto::RoleKeyResolver;

pub(super) struct EnrolledPeer {
    identity: PublicKey,
    dsse: PublicKey,
}

fn same_key(a: &PublicKey, b: &PublicKey) -> bool {
    a.id() == b.id() && a.as_bytes() == b.as_bytes()
}

fn overlaps(a: &PublicKey, b: &PublicKey) -> bool {
    a.id() == b.id() || a.as_bytes() == b.as_bytes()
}

impl KernelAuthorities {
    /// Enroll one peer before installing the authority snapshot. Both keys
    /// must also be verified under their own roles by the snapshot resolver.
    ///
    /// # Errors
    /// Reject a missing local DSSE slot, ambiguous name or shared key.
    pub fn with_federation_peer(
        mut self,
        kernel_id: String,
        identity: PublicKey,
        dsse: PublicKey,
    ) -> Result<Self, KernelAuthoritiesError> {
        if self.exempt_dsse.is_none() {
            return Err(KernelAuthoritiesError::MissingSlot {
                role: AuthorityRole::ExemptDsse,
            });
        }
        if kernel_id.is_empty()
            || kernel_id.trim() != kernel_id
            || kernel_id.chars().any(char::is_control)
            || self.federation_peers.contains_key(&kernel_id)
            || overlaps(&identity, &dsse)
            || [&identity, &dsse].into_iter().any(|key| {
                self.slot_keys().any(|(_, local)| overlaps(local, key))
                    || self
                        .federation_peers
                        .values()
                        .any(|peer| overlaps(&peer.identity, key) || overlaps(&peer.dsse, key))
            })
        {
            return Err(KernelAuthoritiesError::InvalidResolverKeys);
        }
        self.federation_peers
            .insert(kernel_id, EnrolledPeer { identity, dsse });
        Ok(self)
    }

    // Called on initial installation and every candidate reload. In
    // particular, removing a pin from verification cannot silently retain
    // an active peer association from the previous installation.
    pub(super) fn validate_federation_peers(
        &self,
        resolver: &impl RoleKeyResolver,
    ) -> Result<(), KernelAuthoritiesError> {
        for peer in self.federation_peers.values() {
            for (role, key) in [
                (AuthorityRole::FederationIdentity, &peer.identity),
                (AuthorityRole::ExemptDsse, &peer.dsse),
            ] {
                if !resolver
                    .resolve(role, &key.id())
                    .is_some_and(|k| same_key(&k, key))
                {
                    return Err(KernelAuthoritiesError::InvalidResolverKeys);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn federation_peer_dsse_key(
        &self,
        kernel_id: &str,
        identity: &PublicKey,
    ) -> Option<&PublicKey> {
        let peer = self.federation_peers.get(kernel_id)?;
        same_key(&peer.identity, identity).then_some(&peer.dsse)
    }

    pub(in crate::kernel) fn federation_receipt_key(&self) -> &PublicKey {
        &self.receipt.key
    }

    pub(in crate::kernel) fn federation_local_dsse_key(&self) -> Option<&PublicKey> {
        self.exempt_dsse.as_ref().map(|slot| &slot.key)
    }
}
