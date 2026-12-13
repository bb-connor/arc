//! The only signing path: one message per key, recorded durably before the
//! signature leaves the crate.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::derive::{derive_release_key, MasterSecret, ReleaseKeyContext};
use crate::error::LmsError;
use crate::key::{LmotsPublicKey, LmotsSecret, LmotsSignature};
use crate::lmots;
use crate::store::{CommitOutcome, IssuedKey, KeyState, KeyTag, OneTimeStateStore, StoreError};

/// Issues and signs with release keys derived from one master secret, under
/// one state store bound to that master.
pub struct OneTimeSigner<'a> {
    master: &'a MasterSecret,
    store: &'a dyn OneTimeStateStore,
}

impl<'a> OneTimeSigner<'a> {
    /// Pairs a master secret with its state store.
    ///
    /// # Errors
    ///
    /// [`LmsError::WrongMaster`] if the store is bound to another master;
    /// [`LmsError::Store`] if the store cannot answer.
    pub fn new(
        master: &'a MasterSecret,
        store: &'a dyn OneTimeStateStore,
    ) -> Result<Self, LmsError> {
        if store.master()? != master.id() {
            return Err(LmsError::WrongMaster);
        }
        Ok(Self { master, store })
    }

    fn key(&self, context: &ReleaseKeyContext) -> Result<(LmotsSecret, KeyTag), LmsError> {
        let secret = derive_release_key(self.master, context)?;
        let tag = KeyTag {
            master: self.master.id(),
            identifier: *secret.identifier(),
        };
        Ok((secret, tag))
    }

    /// Records the key for `context` as issued in this store and returns its
    /// public key. Idempotent.
    ///
    /// # Errors
    ///
    /// [`LmsError::KeyAbandoned`] if the store already holds this key as
    /// abandoned, so no offer is ever made for a key that cannot sign;
    /// [`LmsError::Store`] or [`LmsError::KeyDerivation`] otherwise.
    pub fn issue(&self, context: &ReleaseKeyContext) -> Result<LmotsPublicKey, LmsError> {
        let (secret, tag) = self.key(context)?;
        let public_key = secret.public_key();
        self.store.issue(&IssuedKey {
            tag,
            public_key,
            context_info: context.to_info(),
        })?;
        match self.store.state(&tag)? {
            Some(KeyState::Issued | KeyState::Signed { .. }) => Ok(public_key),
            Some(KeyState::Abandoned) => Err(LmsError::KeyAbandoned),
            None => Err(LmsError::KeyNotIssuedHere),
        }
    }

    /// The public key for `context`, only if this store issued it. Never
    /// issues.
    ///
    /// # Errors
    ///
    /// [`LmsError::KeyNotIssuedHere`] if this store did not issue the key.
    pub fn public_key(&self, context: &ReleaseKeyContext) -> Result<LmotsPublicKey, LmsError> {
        let (secret, tag) = self.key(context)?;
        match self.store.state(&tag)? {
            Some(_) => Ok(secret.public_key()),
            None => Err(LmsError::KeyNotIssuedHere),
        }
    }

    /// Signs `message` with the key for `context`, at most once per key.
    ///
    /// In this order: derive the key and `SHA-256(message)`; refuse a key
    /// this store did not issue; refuse an abandoned key; return the stored
    /// signature if this message was already signed, and refuse a different
    /// message without computing anything; otherwise sign, verify, commit
    /// durably, and only then return the signature.
    ///
    /// # Errors
    ///
    /// [`LmsError::KeyNotIssuedHere`], [`LmsError::KeyAbandoned`],
    /// [`LmsError::KeyAlreadyUsed`], [`LmsError::SelfCheckFailed`] or
    /// [`LmsError::Store`]. On every error no signature is returned.
    pub fn sign(
        &self,
        context: &ReleaseKeyContext,
        message: &[u8],
    ) -> Result<LmotsSignature, LmsError> {
        let (secret, tag) = self.key(context)?;
        let message_digest: [u8; 32] = Sha256::digest(message).into();

        match self.store.state(&tag)? {
            None => return Err(LmsError::KeyNotIssuedHere),
            Some(KeyState::Abandoned) => return Err(LmsError::KeyAbandoned),
            Some(KeyState::Signed {
                message_digest: stored,
                signature,
            }) => {
                return if bool::from(stored.as_slice().ct_eq(message_digest.as_slice())) {
                    Ok(signature)
                } else {
                    Err(LmsError::KeyAlreadyUsed)
                };
            }
            Some(KeyState::Issued) => {}
        }

        let public_key = secret.public_key();
        let signature = secret.sign(message);
        if lmots::verify(&public_key, message, signature.as_bytes()).is_err() {
            return Err(LmsError::SelfCheckFailed);
        }
        match self.store.commit(&tag, &message_digest, &signature) {
            Ok(CommitOutcome::Committed) => Ok(signature),
            Ok(CommitOutcome::AlreadyCommittedSame(stored)) => Ok(stored),
            Err(StoreError::AlreadySignedDifferentMessage) => Err(LmsError::KeyAlreadyUsed),
            Err(StoreError::KeyAbandoned) => Err(LmsError::KeyAbandoned),
            Err(StoreError::KeyNotIssued) => Err(LmsError::KeyNotIssuedHere),
            Err(error) => Err(LmsError::Store(error)),
        }
    }
}
