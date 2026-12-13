//! Provisional subject proofs for tests only. No production proof issuer.
use super::ToolCallRequestJson;
use base64ct::{Base64UrlUnpadded, Encoding};
use chio_core_types::{
    canonical::canonical_json_bytes,
    crypto::{sha256_hex, sign_wrapped, AuthorityRole, KeyId, Keypair, RoleSigner},
};
use chio_kernel_core::subject_proof::{
    DpopProof, DpopProofBody, ProofReplayAuthority, CHIO_DPOP_PROOF_SCHEMA,
};
use std::{string::String, sync::Arc};

pub fn authority(store: &str) -> ProofReplayAuthority {
    ProofReplayAuthority {
        destination_store_uuid: store.into(),
        dpop_authority_id: "browser-test".into(),
        expectation_id: "local-evaluation".into(),
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    }
}

pub fn role(key: &Keypair, role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

pub fn sign_subject_proof(
    key: &Keypair,
    replay_authority: ProofReplayAuthority,
    capability_id: &str,
    request: &ToolCallRequestJson,
    nonce: &str,
    issued_at: u64,
) -> chio_core_types::Result<String> {
    sign_for_subject(
        key,
        key.public_key().id(),
        replay_authority,
        capability_id,
        request,
        nonce,
        issued_at,
    )
}

/// Keep the signed identity independent of the signer for negative controls.
pub fn sign_for_subject(
    key: &Keypair,
    subject: KeyId,
    replay_authority: ProofReplayAuthority,
    capability_id: &str,
    request: &ToolCallRequestJson,
    nonce: &str,
    issued_at: u64,
) -> chio_core_types::Result<String> {
    let body = DpopProofBody {
        schema: CHIO_DPOP_PROOF_SCHEMA.into(),
        replay_authority,
        capability_id: capability_id.into(),
        tool_server: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        action_hash: sha256_hex(&canonical_json_bytes(&request.arguments)?),
        nonce: nonce.into(),
        issued_at,
        agent_key_id: subject,
    };
    let (outcome, _) = sign_wrapped(
        &role(key, AuthorityRole::Subject),
        CHIO_DPOP_PROOF_SCHEMA,
        &body,
    )?;
    let proof = DpopProof {
        body,
        signature: outcome.signature,
    };
    Ok(Base64UrlUnpadded::encode_string(&canonical_json_bytes(
        &proof,
    )?))
}
