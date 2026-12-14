//! Signing-wrapper calls shared by every key-log artifact.
//!
//! Every role-bound artifact is signed through a [`RoleSigner`] whose role
//! must be the one the caller names, and verified only after
//! [`ensure_schema_role`] has accepted that role for the schema id. The two
//! any-role ids (key authorizations and the router fence) are verified with
//! [`ensure_own_custody_statement`] instead, at their call sites.

use chio_core_types::crypto::{
    ensure_own_custody_statement, ensure_schema_role, verify_wrapped, verify_wrapped_bytes,
};
use chio_core_types::{
    sign_wrapped, sign_wrapped_bytes, AuthorityRole, CanonicalBytes, KeyId, PublicKey, RoleSigner,
    Signature, Signer, SigningOutcome,
};
use serde::Serialize;

use crate::{KeyringError, Result};

/// Refuses a [`RoleSigner`] bound to any role but `role`.
pub(crate) fn require_role(signer: &RoleSigner, role: AuthorityRole) -> Result<()> {
    if signer.role() == role {
        Ok(())
    } else {
        Err(KeyringError::RoleRefused)
    }
}

/// Signs the wrapper over the canonical `value` under `schema_id` with a
/// signer bound to `role`. The core helper verifies the outcome under the
/// key it reports before returning it.
pub(crate) fn sign_role_value<T: Serialize>(
    signer: &RoleSigner,
    role: AuthorityRole,
    schema_id: &str,
    value: &T,
) -> Result<SigningOutcome> {
    require_role(signer, role)?;
    let (outcome, _) = sign_wrapped(signer, schema_id, value)?;
    Ok(outcome)
}

/// [`sign_role_value`] over canonical bytes the caller already holds.
pub(crate) fn sign_role_canonical(
    signer: &RoleSigner,
    role: AuthorityRole,
    schema_id: &str,
    canonical: &CanonicalBytes,
) -> Result<SigningOutcome> {
    require_role(signer, role)?;
    Ok(sign_wrapped_bytes(signer, schema_id, canonical)?)
}

/// Signs an any-role statement about the signer's own custody. The caller
/// checks the statement names the key that signed it.
pub(crate) fn sign_own_custody_value<T: Serialize>(
    signer: &dyn Signer,
    schema_id: &str,
    value: &T,
) -> Result<SigningOutcome> {
    let (outcome, _) = sign_wrapped(signer, schema_id, value)?;
    Ok(outcome)
}

/// Verifies a role-bound wrapper signature against the key the policy pins
/// for `role`. The role is checked against the schema-to-role table first.
pub(crate) fn verify_role_value<T: Serialize>(
    role: AuthorityRole,
    key: &PublicKey,
    schema_id: &str,
    value: &T,
    signature: &Signature,
) -> Result<()> {
    ensure_schema_role(schema_id, role)?;
    verify_wrapped(key, schema_id, value, signature)?;
    Ok(())
}

/// Verifies an any-role own-custody statement: the statement must name
/// `key` as its signer (`statement_key`), and the signature must verify
/// under `key`.
pub(crate) fn verify_own_custody_value<T: Serialize>(
    key: &PublicKey,
    statement_key: &KeyId,
    schema_id: &str,
    value: &T,
    signature: &Signature,
) -> Result<()> {
    ensure_own_custody_statement(schema_id, statement_key, key)?;
    verify_wrapped(key, schema_id, value, signature)?;
    Ok(())
}

/// [`verify_role_value`] over canonical bytes the caller already holds.
pub(crate) fn verify_role_canonical(
    role: AuthorityRole,
    key: &PublicKey,
    schema_id: &str,
    canonical: &CanonicalBytes,
    signature: &Signature,
) -> Result<()> {
    ensure_schema_role(schema_id, role)?;
    verify_wrapped_bytes(key, schema_id, canonical, signature)?;
    Ok(())
}
