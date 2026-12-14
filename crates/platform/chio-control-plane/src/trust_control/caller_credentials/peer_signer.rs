//! Local peer custody for the canonical request built by caller credentials.
use super::{TrustAccessError, CLUSTER_PEER_SIGNATURE_SCHEME};
use chio_core::crypto::{
    registered_wrapper_schema_role, sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole,
    DisjointRoleKeys, PublicKey, RoleKeyResolver, RoleSigner, Signature, Signer,
};
use chio_core::signed_artifact::registered_wrapper_schema;
use chio_core::{CanonicalBytes, CanonicalJsonWitness};

/// An operator-enrolled signer restricted to this node's peer requests.
/// Changing the enrollment requires installing a new signer.
pub struct ClusterPeerSigner {
    signer: RoleSigner,
    expected: PublicKey,
}

impl ClusterPeerSigner {
    /// Bind custody to an independently provisioned node key and role policy.
    /// Construction checks the identity without requesting a signature.
    ///
    /// # Errors
    /// Refuse a missing or inconsistent enrollment, schema, role or backend.
    pub fn new(
        signer: RoleSigner,
        expected: PublicKey,
        enrolled: &DisjointRoleKeys,
    ) -> Result<Self, TrustAccessError> {
        if signer.role() != AuthorityRole::ClusterPeer
            || !registered_wrapper_schema(CLUSTER_PEER_SIGNATURE_SCHEME)
            || registered_wrapper_schema_role(CLUSTER_PEER_SIGNATURE_SCHEME)
                != Some(AuthorityRole::ClusterPeer)
        {
            return Err(TrustAccessError::InvalidNodeSigner);
        }
        let pin = enrolled
            .resolve(AuthorityRole::ClusterPeer, &expected.id())
            .ok_or(TrustAccessError::InvalidNodeSigner)?;
        let node = Self { signer, expected };
        node.require_key(&pin)?;
        node.require_backend()?;
        Ok(node)
    }

    /// Return the enrolled node identity without contacting the backend.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.expected
    }

    fn require_key(&self, key: &PublicKey) -> Result<(), TrustAccessError> {
        if key.id() != self.expected.id() || key.as_bytes() != self.expected.as_bytes() {
            return Err(TrustAccessError::InvalidNodeSigner);
        }
        Ok(())
    }

    fn require_backend(&self) -> Result<(), TrustAccessError> {
        let current = self
            .signer
            .public_key()
            .map_err(|_| TrustAccessError::InvalidNodeSigner)?;
        self.require_key(&current)
    }

    pub(super) fn sign(
        &self,
        payload: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<Signature, TrustAccessError> {
        self.require_backend()?;
        let outcome = sign_wrapped_bytes(&self.signer, CLUSTER_PEER_SIGNATURE_SCHEME, payload)
            .map_err(|_| TrustAccessError::InvalidNodeSigner)?;
        self.require_key(&outcome.public_key)?;
        verify_wrapped_bytes(
            &self.expected,
            CLUSTER_PEER_SIGNATURE_SCHEME,
            payload,
            &outcome.signature,
        )
        .map_err(|_| TrustAccessError::InvalidNodeSigner)?;
        self.require_backend()?;
        Ok(outcome.signature)
    }
}

#[cfg(test)]
#[path = "peer_signer/tests.rs"]
mod tests;
