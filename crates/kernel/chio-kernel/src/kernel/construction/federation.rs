//! A retained receipt constrains a fresh signing selection. Only the
//! independently enrolled snapshot supplies local and remote key material.
use crate::admission_operation::{
    AdmissionAuthorityUse, AdmissionOperationBindingV1, OriginalAdmissionAuthority,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::KernelError;
use chio_core_types::crypto::{AuthorityRole, PublicKey};
use chio_federation::bilateral_dsse::ToolHostSigningKeys;
use chio_federation::trust_establishment::FederationPeer;

#[cfg(test)]
#[path = "federation/tests.rs"]
mod tests;

fn unavailable() -> KernelError {
    KernelError::Internal("original bilateral signing authority is unavailable".into())
}

fn same_key(a: &PublicKey, b: &PublicKey) -> bool {
    a.id() == b.id() && a.as_bytes() == b.as_bytes()
}

/// A live request holds its original selection. Durable calls additionally
/// keep the operation's fresh credential alive through publication.
pub(in crate::kernel) struct FederationAuthority<'a>(Selection<'a>);

enum Selection<'a> {
    Request(&'a KernelAuthoritySnapshot),
    Durable {
        binding: &'a AdmissionOperationBindingV1,
        original: &'a OriginalAdmissionAuthority,
        usage: AdmissionAuthorityUse,
        fresh: &'a OriginalAdmissionAuthority,
    },
}

impl<'a> FederationAuthority<'a> {
    pub(in crate::kernel) fn request(snapshot: &'a KernelAuthoritySnapshot) -> Self {
        Self(Selection::Request(snapshot))
    }

    pub(in crate::kernel) fn durable(
        binding: &'a AdmissionOperationBindingV1,
        original: &'a OriginalAdmissionAuthority,
        usage: AdmissionAuthorityUse,
        fresh: &'a OriginalAdmissionAuthority,
    ) -> Result<Self, KernelError> {
        if std::ptr::eq(original, fresh)
            || !same_key(original.dispatch_key(), fresh.dispatch_key())
            || !same_key(original.receipt_key(), fresh.receipt_key())
        {
            return Err(unavailable());
        }
        let selected = Self(Selection::Durable {
            binding,
            original,
            usage,
            fresh,
        });
        selected.require_current()?;
        Ok(selected)
    }

    pub(super) fn require_current(&self) -> Result<(), KernelError> {
        if let Selection::Durable {
            binding,
            original,
            usage,
            fresh,
        } = self.0
        {
            original
                .require_binding(binding, usage)
                .map_err(|_| unavailable())?;
            fresh
                .require_binding(binding, AdmissionAuthorityUse::Fresh)
                .map_err(|_| unavailable())?;
        }
        Ok(())
    }

    pub(in crate::kernel) fn is_durable(&self) -> bool {
        matches!(self.0, Selection::Durable { .. })
    }

    pub(super) fn keys(&self, peer: &FederationPeer) -> Result<FederationKeys<'a>, KernelError> {
        match self.0 {
            Selection::Request(snapshot) => FederationKeys::request(snapshot, peer),
            Selection::Durable {
                original, fresh, ..
            } => {
                let keys = FederationKeys::from_original(original, peer, Some(fresh))?;
                keys.require_same(&FederationKeys::enrolled(fresh, peer)?)?;
                Ok(keys)
            }
        }
    }

    /// Verification alone cannot confer signing authority. A live request
    /// uses its original slot. A durable operation needs a fresh grant and
    /// a live slot matching every independently retained participant.
    pub(super) fn signing_keys<'s>(
        &'s self,
        active: &'s KernelAuthoritySnapshot,
        peer: &FederationPeer,
    ) -> Result<ToolHostSigningKeys<'s>, KernelError> {
        self.require_current()?;
        let keys = self.keys(peer)?;
        keys.require_selection(active, peer)?;
        let signing = match self.0 {
            Selection::Request(snapshot) => snapshot,
            Selection::Durable { .. } => active,
        };
        let dsse = signing
            .authorities()
            .exempt_dsse()
            .ok_or(KernelError::FederationCosignUnavailable)?;
        Ok(ToolHostSigningKeys {
            dsse,
            receipt: keys.receipt,
        })
    }
}

pub(in crate::kernel) struct FederationKeys<'a> {
    pub(in crate::kernel) receipt: &'a PublicKey,
    pub(in crate::kernel) local: &'a PublicKey,
    pub(in crate::kernel) remote: &'a PublicKey,
}

impl<'a> FederationKeys<'a> {
    pub(in crate::kernel) fn enrolled(
        original: &'a OriginalAdmissionAuthority,
        peer: &FederationPeer,
    ) -> Result<Self, KernelError> {
        Self::from_original(original, peer, None)
    }

    fn from_original(
        original: &'a OriginalAdmissionAuthority,
        peer: &FederationPeer,
        fresh: Option<&OriginalAdmissionAuthority>,
    ) -> Result<Self, KernelError> {
        Ok(Self {
            receipt: original.receipt_key(),
            local: original
                .exempt_dsse_key()
                .ok_or(KernelError::FederationCosignUnavailable)?,
            remote: original
                .federation_peer_dsse_key(&peer.kernel_id, &peer.public_key, fresh)
                .ok_or_else(unavailable)?,
        })
    }

    fn request(
        snapshot: &'a KernelAuthoritySnapshot,
        peer: &FederationPeer,
    ) -> Result<Self, KernelError> {
        let slots = snapshot.authorities();
        let keys = Self {
            receipt: slots.federation_receipt_key(),
            local: slots
                .federation_local_dsse_key()
                .ok_or(KernelError::FederationCosignUnavailable)?,
            remote: slots
                .federation_peer_dsse_key(&peer.kernel_id, &peer.public_key)
                .ok_or_else(unavailable)?,
        };
        if !snapshot.matches_active_key(AuthorityRole::Receipt, keys.receipt)
            || !snapshot.matches_active_key(AuthorityRole::ExemptDsse, keys.local)
        {
            return Err(unavailable());
        }
        Ok(keys)
    }

    fn require_same(&self, other: &FederationKeys<'_>) -> Result<(), KernelError> {
        if !same_key(self.receipt, other.receipt)
            || !same_key(self.local, other.local)
            || !same_key(self.remote, other.remote)
        {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(in crate::kernel) fn require_selection(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        peer: &FederationPeer,
    ) -> Result<(), KernelError> {
        self.require_same(&FederationKeys::request(snapshot, peer)?)
    }
}
