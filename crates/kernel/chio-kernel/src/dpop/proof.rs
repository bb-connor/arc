//! Hosted signing and verification of the portable Subject proof.
//! Nothing in this module reserves a nonce or activates a replay authority.

use chio_core::crypto::{
    ensure_schema_role, sign_wrapped_for_identity, verify_wrapped, AuthorityRole, RoleSigner,
    Signer,
};

use super::authority::{DpopInvocation, DpopReplayAuthority};
use super::{
    dpop_freshness_admits, validate_dpop_replay_identity, DpopConfig, DpopError, DpopProof,
    DpopProofBody, KernelError, DPOP_SCHEMA,
};

pub(super) fn validate_body(body: &DpopProofBody) -> Result<(), KernelError> {
    validate_dpop_replay_identity(&body.nonce, &body.capability_id)?;
    if body.schema != DPOP_SCHEMA {
        return Err(DpopError::Schema.into());
    }
    ensure_schema_role(DPOP_SCHEMA, AuthorityRole::Subject).map_err(|_| DpopError::Schema)?;
    if body.capability_id.is_empty() {
        return Err(DpopError::Capability.into());
    }
    if !body.has_valid_nonce() {
        return Err(DpopError::Malformed(serde::de::Error::custom(
            "DPoP nonce must contain 16 to 128 graphic ASCII bytes",
        ))
        .into());
    }
    if !body.has_valid_action_hash() {
        return Err(DpopError::Action.into());
    }
    Ok(())
}

/// Sign one proof with the matching Subject signer. A change of backend key
/// between selection and signing invalidates the entire result.
/// The recipient must independently select its replay domain and Subject pin.
pub fn sign_dpop_proof(body: DpopProofBody, signer: &RoleSigner) -> Result<DpopProof, KernelError> {
    validate_body(&body)?;
    if signer.role() != AuthorityRole::Subject {
        return Err(DpopError::Sender.into());
    }
    DpopReplayAuthority::validate_proof_domain(&body.replay_authority)?;
    let pinned = signer
        .public_key()
        .map_err(|error| DpopError::Signing(Box::new(error)))?;
    if pinned.id() != body.agent_key_id {
        return Err(DpopError::Sender.into());
    }
    let (outcome, _) = sign_wrapped_for_identity(signer, &pinned, DPOP_SCHEMA, &body)
        .map_err(|error| DpopError::Signing(Box::new(error)))?;
    Ok(DpopProof {
        body,
        signature: outcome.signature,
    })
}

/// Called after checking the configured replay domain and the deadline.
/// Resolve by the independently supplied capability subject only. Neither the
/// request nor its optional delegator material can supply a verification key.
pub(super) fn verify_bindings_at(
    proof: &DpopProof,
    expected: &DpopInvocation<'_>,
    config: &DpopConfig,
    now_secs: u64,
) -> Result<(), KernelError> {
    let body = &proof.body;
    let subject = expected.capability.subject;
    if body.agent_key_id != subject {
        return Err(DpopError::Sender.into());
    }
    if body.capability_id != expected.capability.id {
        return Err(DpopError::Capability.into());
    }
    if body.tool_server != expected.tool_server {
        return Err(DpopError::Server.into());
    }
    if body.tool_name != expected.tool_name {
        return Err(DpopError::Tool.into());
    }
    if body.action_hash != expected.action_hash {
        return Err(DpopError::Action.into());
    }
    if !dpop_freshness_admits(now_secs, body.issued_at, config) {
        if body.issued_at > now_secs.saturating_add(config.max_clock_skew_secs) {
            return Err(DpopError::NotYetValid.into());
        }
        return Err(DpopError::Expired.into());
    }
    let pinned = expected
        .subject_keys
        .resolve(AuthorityRole::Subject, &subject)
        .filter(|key| key.id() == subject)
        .ok_or(DpopError::Sender)?;
    verify_wrapped(&pinned, DPOP_SCHEMA, body, &proof.signature)
        .map_err(|_| DpopError::Signature.into())
}
