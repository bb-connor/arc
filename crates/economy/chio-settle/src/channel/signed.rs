use chio_core::canonical::CanonicalBytes;
use chio_core::crypto::{verify_wrapped, Keypair, PublicKey, Signature};
use serde::{Deserialize, Serialize};

use super::validation::{validate_positive, validate_text};
use super::ChannelError;

/// A channel body a party signs. Its `schema` id is the signing-wrapper id, so
/// a signature over one body kind never verifies as another.
pub trait ChannelSignedBody: Serialize {
    const SIGNATURE_SCHEMA: &'static str;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChannelSignaturePayloadV1<'a, T> {
    signer_id: &'a str,
    key_epoch: u64,
    signer_key: &'a PublicKey,
    body: &'a T,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChannelSignatureV1 {
    pub signer_id: String,
    pub key_epoch: u64,
    pub signer_key: PublicKey,
    pub signature: Signature,
}

impl ChannelSignatureV1 {
    pub fn sign<T: ChannelSignedBody>(
        body: &T,
        signer_id: String,
        key_epoch: u64,
        keypair: &Keypair,
    ) -> Result<Self, ChannelError> {
        let signer_key = keypair.public_key();
        let payload = ChannelSignaturePayloadV1 {
            signer_id: &signer_id,
            key_epoch,
            signer_key: &signer_key,
            body,
        };
        Self::sign_detached(
            T::SIGNATURE_SCHEMA,
            &payload,
            signer_id.clone(),
            key_epoch,
            keypair,
        )
    }

    /// Sign `payload` under the fixed wrapper `schema`. The payload already
    /// binds the signer tuple; the caller owns that binding.
    pub(super) fn sign_detached<P: Serialize>(
        schema: &'static str,
        payload: &P,
        signer_id: String,
        key_epoch: u64,
        keypair: &Keypair,
    ) -> Result<Self, ChannelError> {
        validate_text("signer_id", &signer_id)?;
        validate_positive("signer_key_epoch", key_epoch)?;
        let signature = CanonicalBytes::from_serializable(payload)
            .and_then(|canonical| keypair.sign_wrapped(schema, &canonical))
            .map_err(|error| ChannelError::Canonicalization(error.to_string()))?;
        Ok(Self {
            signer_id,
            key_epoch,
            signer_key: keypair.public_key(),
            signature,
        })
    }

    pub fn verify<T: ChannelSignedBody>(
        &self,
        body: &T,
        expected_signer_id: &str,
        expected_key_epoch: u64,
        expected_key: &PublicKey,
    ) -> Result<(), ChannelError> {
        self.ensure_pinned(expected_signer_id, expected_key_epoch, expected_key)?;
        let payload = ChannelSignaturePayloadV1 {
            signer_id: &self.signer_id,
            key_epoch: self.key_epoch,
            signer_key: &self.signer_key,
            body,
        };
        self.verify_detached(T::SIGNATURE_SCHEMA, &payload, expected_key)
    }

    /// Compare the carried signer tuple with the independently pinned one.
    /// No signature work happens here.
    pub(super) fn ensure_pinned(
        &self,
        expected_signer_id: &str,
        expected_key_epoch: u64,
        expected_key: &PublicKey,
    ) -> Result<(), ChannelError> {
        validate_text("signer_id", &self.signer_id)?;
        validate_positive("signer_key_epoch", self.key_epoch)?;
        if self.signer_id != expected_signer_id
            || self.key_epoch != expected_key_epoch
            || &self.signer_key != expected_key
        {
            return Err(ChannelError::AuthorityVerification);
        }
        Ok(())
    }

    /// Verify the signature over `payload` under the fixed wrapper `schema`.
    /// Call [`Self::ensure_pinned`] first.
    pub(super) fn verify_detached<P: Serialize>(
        &self,
        schema: &'static str,
        payload: &P,
        expected_key: &PublicKey,
    ) -> Result<(), ChannelError> {
        verify_wrapped(expected_key, schema, payload, &self.signature)
            .map_err(|_| ChannelError::AuthorityVerification)
    }
}
