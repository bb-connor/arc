//! Sealed key-log heads.
//!
//! A seal is an SLH-DSA-SHA2-256s signature over a checkpoint body's own
//! signing wrapper, made by a seal key the pinned cold root delegated for
//! `chio.key-log.checkpoint.v1`. It is kept beside the checkpoint, outside
//! the checkpoint hash. This crate never makes a seal and has no `Signer` on
//! a seal key.
//!
//! The delegation statement has no registered schema id yet (w2a B1), so no
//! delegated seal key can exist: every seal is refused with
//! [`KeyringError::SealDelegationUnavailable`] after the checks that do not
//! need one. Every verification result is therefore signature-verified, and
//! no `Recover` takes effect.

use chio_core_types::{Hash, KeyId, SealPublicKey, SealSignature};
use serde::{Deserialize, Serialize};

use crate::{KeyringError, Result, SignedKeyLogCheckpoint};

/// A checkpoint seal, kept beside the checkpoint and outside its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedKeyLogHead {
    pub checkpoint_sequence: u64,
    pub checkpoint_hash: Hash,
    /// `SealPublicKey::id()` of the delegated seal key.
    pub seal_key_id: KeyId,
    /// Over the checkpoint body's own 152-byte signing wrapper.
    pub seal: SealSignature,
}

impl SealedKeyLogHead {
    /// Checks that the seal names `checkpoint` and comes from a delegated
    /// seal key, never the cold root itself: the cold root signs only
    /// delegations, enrolment and succession. Then refuses, because no seal
    /// delegation can be verified until its schema id is registered.
    pub(crate) fn verify(
        &self,
        checkpoint: &SignedKeyLogCheckpoint,
        cold_root: &SealPublicKey,
    ) -> Result<()> {
        if checkpoint.body.checkpoint_sequence != self.checkpoint_sequence
            || checkpoint.checkpoint_hash()? != self.checkpoint_hash
        {
            return Err(KeyringError::SealRejected("seal names another checkpoint"));
        }
        if self.seal_key_id == cold_root.id() {
            return Err(KeyringError::SealRejected(
                "the cold root seals delegations, not key-log heads",
            ));
        }
        Err(KeyringError::SealDelegationUnavailable)
    }
}
