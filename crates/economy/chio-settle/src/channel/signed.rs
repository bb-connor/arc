use chio_core::crypto::{
    ensure_schema_role, sign_wrapped, verify_wrapped, AuthorityRole, KeyId, PublicKey,
    RoleKeyResolver, RoleSigner, Signature, Signer,
};
use serde::{Deserialize, Serialize};

use super::validation::{validate_positive, validate_text};
use super::ChannelError;

/// A channel body a party signs. Its `schema` id is the signing-wrapper id, so
/// a signature over one body kind never verifies as another. The role is the
/// one the signed-artifact registry assigns to that id.
pub trait ChannelSignedBody: Serialize {
    const SIGNATURE_SCHEMA: &'static str;
    const SIGNER_ROLE: AuthorityRole;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChannelSignaturePayloadV1<'a, T> {
    signer_id: &'a str,
    key_epoch: u64,
    signer: KeyId,
    body: &'a T,
}

/// One party signature: the party id, its key epoch and the signing key's
/// `KeyId`. The key itself comes from the verifier's role resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChannelSignatureV1 {
    pub signer_id: String,
    pub key_epoch: u64,
    pub signer: KeyId,
    pub signature: Signature,
}

impl ChannelSignatureV1 {
    pub fn sign<T: ChannelSignedBody>(
        body: &T,
        signer_id: String,
        key_epoch: u64,
        signer: &RoleSigner,
    ) -> Result<Self, ChannelError> {
        let key_id = signer_key_id(signer)?;
        let payload = ChannelSignaturePayloadV1 {
            signer_id: &signer_id,
            key_epoch,
            signer: key_id,
            body,
        };
        Self::sign_detached(
            T::SIGNATURE_SCHEMA,
            &payload,
            signer_id.clone(),
            key_epoch,
            key_id,
            signer,
        )
    }

    /// Sign `payload` under the fixed wrapper `schema`. The payload already
    /// binds the signer tuple, including `key_id`; the signer must hold that
    /// key.
    pub(super) fn sign_detached<P: Serialize>(
        schema: &'static str,
        payload: &P,
        signer_id: String,
        key_epoch: u64,
        key_id: KeyId,
        signer: &RoleSigner,
    ) -> Result<Self, ChannelError> {
        validate_text("signer_id", &signer_id)?;
        validate_positive("signer_key_epoch", key_epoch)?;
        let signature = sign_as_key_id(schema, payload, key_id, signer)?;
        Ok(Self {
            signer_id,
            key_epoch,
            signer: key_id,
            signature,
        })
    }

    pub fn verify<T: ChannelSignedBody>(
        &self,
        body: &T,
        expected_signer_id: &str,
        expected_key_epoch: u64,
        expected_key_id: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), ChannelError> {
        self.ensure_pinned(expected_signer_id, expected_key_epoch, expected_key_id)?;
        let payload = ChannelSignaturePayloadV1 {
            signer_id: &self.signer_id,
            key_epoch: self.key_epoch,
            signer: self.signer,
            body,
        };
        self.verify_detached(T::SIGNATURE_SCHEMA, T::SIGNER_ROLE, &payload, keys)
    }

    /// Compare the carried signer tuple with the independently pinned one.
    /// No signature work happens here.
    pub(super) fn ensure_pinned(
        &self,
        expected_signer_id: &str,
        expected_key_epoch: u64,
        expected_key_id: &KeyId,
    ) -> Result<(), ChannelError> {
        validate_text("signer_id", &self.signer_id)?;
        validate_positive("signer_key_epoch", self.key_epoch)?;
        if self.signer_id != expected_signer_id
            || self.key_epoch != expected_key_epoch
            || &self.signer != expected_key_id
        {
            return Err(ChannelError::AuthorityVerification);
        }
        Ok(())
    }

    /// Resolve the pinned signer under `role`, then verify the signature over
    /// `payload` under the fixed wrapper `schema`. Call
    /// [`Self::ensure_pinned`] first. An unresolved signer returns
    /// [`ChannelError::UnresolvedSigner`] without calling the verifier.
    pub(super) fn verify_detached<P: Serialize>(
        &self,
        schema: &'static str,
        role: AuthorityRole,
        payload: &P,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), ChannelError> {
        verify_resolved(schema, role, &self.signer, payload, &self.signature, keys)
    }
}

/// Sign `payload` under the fixed wrapper `schema` with `signer`, which must
/// hold the key `key_id` names.
pub(super) fn sign_as_key_id<P: Serialize>(
    schema: &'static str,
    payload: &P,
    key_id: KeyId,
    signer: &RoleSigner,
) -> Result<Signature, ChannelError> {
    let (outcome, _) = sign_wrapped(signer, schema, payload)
        .map_err(|error| ChannelError::Canonicalization(error.to_string()))?;
    if outcome.public_key.id() != key_id {
        return Err(ChannelError::AuthorityVerification);
    }
    Ok(outcome.signature)
}

/// Resolve `signer` under `role`, then verify `signature` over `payload`
/// under the fixed wrapper `schema`. An unresolved signer returns
/// [`ChannelError::UnresolvedSigner`] without calling the verifier.
pub(super) fn verify_resolved<P: Serialize>(
    schema: &'static str,
    role: AuthorityRole,
    signer: &KeyId,
    payload: &P,
    signature: &Signature,
    keys: &dyn RoleKeyResolver,
) -> Result<(), ChannelError> {
    ensure_schema_role(schema, role).map_err(|_| ChannelError::AuthorityVerification)?;
    let key = resolve_signer(role, signer, keys)?;
    verify_wrapped(&key, schema, payload, signature)
        .map_err(|_| ChannelError::AuthorityVerification)
}

/// The key `signer` names under `role`, or [`ChannelError::UnresolvedSigner`].
pub(super) fn resolve_signer(
    role: AuthorityRole,
    signer: &KeyId,
    keys: &dyn RoleKeyResolver,
) -> Result<PublicKey, ChannelError> {
    keys.resolve(role, signer)
        .ok_or(ChannelError::UnresolvedSigner { role })
}

pub(super) fn signer_key_id(signer: &RoleSigner) -> Result<KeyId, ChannelError> {
    signer
        .public_key()
        .map(|key| key.id())
        .map_err(|error| ChannelError::Canonicalization(error.to_string()))
}
