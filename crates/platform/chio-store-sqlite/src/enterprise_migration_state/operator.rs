//! The local ledger carries labelled key text. Only the dedicated operator
//! pins authorize a transition, and only the unsigned body below is signed.

use super::{
    SqliteEnterpriseMigrationStateStoreError as StoreError, ENTERPRISE_MIGRATION_TRANSITION_SCHEMA,
};
use chio_core::{
    ensure_schema_role, sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole, CanonicalBytes,
    DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver, RoleSigner, Sha256State, Signature,
    Signer,
};
use chio_security_types::ports::Digest32;
use chio_security_types::{
    EnterpriseMigrationHead, EnterpriseMigrationKey, EnterpriseMigrationTransition,
    EnterpriseMigrationTransitionBody,
};
use serde::Serialize;
use std::collections::BTreeMap;

const ROLE: AuthorityRole = AuthorityRole::OperatorConfig;
const MAX_TRUSTED_AT_UNIX_MS: u64 = (1 << 53) - 1;
const BODY_DIGEST_DOMAIN: &[u8] = b"chio.enterprise-migration.transition.body-digest.v1\0";

/// Trust and anti-rollback inputs kept outside the database being opened.
#[derive(Clone)]
pub struct SqliteEnterpriseMigrationOpenPolicy {
    trusted_signers: BTreeMap<KeyId, PublicKey>,
    pub(super) heads: BTreeMap<EnterpriseMigrationKey, EnterpriseMigrationHead>,
}

impl SqliteEnterpriseMigrationOpenPolicy {
    /// Select this ledger's dedicated pins from independent role enrollment.
    /// Other OperatorConfig keys in the enrollment confer no ledger access.
    ///
    /// # Errors
    /// Reject missing, duplicate or wrongly enrolled pins and invalid or
    /// repeated rollback heads.
    pub fn new(
        trusted_signers: Vec<PublicKey>,
        heads: Vec<EnterpriseMigrationHead>,
        enrolled: &DisjointRoleKeys,
    ) -> Result<Self, StoreError> {
        if trusted_signers.is_empty() {
            return Err(StoreError::MissingTrustedSigner);
        }
        ensure_schema_role(ENTERPRISE_MIGRATION_TRANSITION_SCHEMA, ROLE)
            .map_err(|_| StoreError::InvalidOpenPolicy)?;
        let mut trusted = BTreeMap::new();
        for signer in trusted_signers {
            let id = signer.id();
            let pin = enrolled
                .resolve(ROLE, &id)
                .filter(|pin| same_key(pin, &signer))
                .ok_or(StoreError::InvalidOpenPolicy)?;
            if trusted.insert(id, pin).is_some() {
                return Err(StoreError::InvalidOpenPolicy);
            }
        }
        let mut anchors = BTreeMap::new();
        for head in heads {
            if !head.is_valid() || anchors.insert(head.key.clone(), head).is_some() {
                return Err(StoreError::InvalidOpenPolicy);
            }
        }
        Ok(Self {
            trusted_signers: trusted,
            heads: anchors,
        })
    }

    fn authorized_body(
        &self,
        body: &EnterpriseMigrationTransitionBody,
    ) -> Result<(&PublicKey, CanonicalBytes), StoreError> {
        ensure_schema_role(ENTERPRISE_MIGRATION_TRANSITION_SCHEMA, ROLE)
            .map_err(|_| StoreError::Cryptography)?;
        body.validate_shape()
            .map_err(|_| StoreError::Cryptography)?;
        if body.trusted_at_unix_ms > MAX_TRUSTED_AT_UNIX_MS {
            return Err(StoreError::Cryptography);
        }
        let declared =
            PublicKey::from_text(&body.signer_public_key).map_err(|_| StoreError::Cryptography)?;
        let pin = self
            .trusted_signers
            .get(&declared.id())
            .filter(|pin| same_key(pin, &declared) && pin.to_text() == body.signer_public_key)
            .ok_or(StoreError::Cryptography)?;
        let canonical = CanonicalBytes::from_serializable(&UnsignedBody {
            signature_domain: &body.signature_domain,
            schema_version: body.schema_version,
            key: &body.key,
            posture_digest: body.posture_digest,
            evidence_digest: body.evidence_digest,
            authorization_digest: body.authorization_digest,
            intent_digest: body.intent_digest,
            trusted_at_unix_ms: body.trusted_at_unix_ms,
            signer: pin.id(),
        })
        .map_err(|_| StoreError::Cryptography)?;
        Ok((pin, canonical))
    }
}

fn same_key(left: &PublicKey, right: &PublicKey) -> bool {
    left.id() == right.id() && left.as_bytes() == right.as_bytes()
}

// The signed schema uses the ledger-selected ID in place of the local key text.
#[derive(Serialize)]
struct UnsignedBody<'a> {
    signature_domain: &'a str,
    schema_version: u8,
    key: &'a EnterpriseMigrationKey,
    posture_digest: Digest32,
    evidence_digest: Digest32,
    authorization_digest: Digest32,
    intent_digest: Digest32,
    trusted_at_unix_ms: u64,
    signer: KeyId,
}

/// Sign only as the operator selected by this ledger and the declared key.
///
/// # Errors
/// Refuse an invalid body, a foreign or drifting signer, or a signature that
/// fails verification under the independent pin.
pub fn sign_enterprise_migration_transition(
    body: EnterpriseMigrationTransitionBody,
    signer: &RoleSigner,
    policy: &SqliteEnterpriseMigrationOpenPolicy,
) -> Result<EnterpriseMigrationTransition, StoreError> {
    let (pin, canonical) = policy.authorized_body(&body)?;
    if signer.role() != ROLE
        || !same_key(
            pin,
            &signer.public_key().map_err(|_| StoreError::Cryptography)?,
        )
    {
        return Err(StoreError::Cryptography);
    }
    let outcome = sign_wrapped_bytes(signer, ENTERPRISE_MIGRATION_TRANSITION_SCHEMA, &canonical)
        .map_err(|_| StoreError::Cryptography)?;
    if !same_key(pin, &outcome.public_key) {
        return Err(StoreError::Cryptography);
    }
    verify_wrapped_bytes(
        pin,
        ENTERPRISE_MIGRATION_TRANSITION_SCHEMA,
        &canonical,
        &outcome.signature,
    )
    .map_err(|_| StoreError::Cryptography)?;
    let transition = EnterpriseMigrationTransition {
        body,
        signature: outcome.signature.to_text(),
    };
    transition
        .validate_shape()
        .map_err(|_| StoreError::Cryptography)?;
    Ok(transition)
}

/// Verify the signature before exposing the stable unsigned body digest.
///
/// # Errors
/// Reject a noncanonical key or signature, an untrusted operator or an
/// invalid signature over the registry body.
pub fn enterprise_migration_transition_digest(
    transition: &EnterpriseMigrationTransition,
    policy: &SqliteEnterpriseMigrationOpenPolicy,
) -> Result<Digest32, StoreError> {
    let (pin, canonical) = policy.authorized_body(&transition.body)?;
    transition
        .validate_shape()
        .map_err(|_| StoreError::Cryptography)?;
    let signature =
        Signature::from_text(&transition.signature).map_err(|_| StoreError::Cryptography)?;
    if signature.to_text() != transition.signature {
        return Err(StoreError::Cryptography);
    }
    verify_wrapped_bytes(
        pin,
        ENTERPRISE_MIGRATION_TRANSITION_SCHEMA,
        &canonical,
        &signature,
    )
    .map_err(|_| StoreError::Cryptography)?;
    let mut hash = Sha256State::new();
    hash.update(BODY_DIGEST_DOMAIN);
    hash.update(canonical.as_bytes());
    Ok(Digest32::new(*hash.finalize().as_bytes()))
}

#[cfg(test)]
mod tests;
