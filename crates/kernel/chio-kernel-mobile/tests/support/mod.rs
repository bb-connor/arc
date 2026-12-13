//! Explicit issuer policy and a distinct replay domain for every test instance.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use chio_core_types::{
    crypto::{canonical_json_bytes, sha256_hex, sign_wrapped, AuthorityRole, Keypair, RoleSigner},
    signed_artifact::CHIO_DPOP_PROOF_SCHEMA,
};
use chio_kernel_core::subject_proof::{DpopProof, DpopProofBody, ProofReplayAuthority};
use serde_json::{json, Value};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub fn signer(key: &Keypair, role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

pub fn authority() -> ProofReplayAuthority {
    let counter = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    ProofReplayAuthority {
        destination_store_uuid: format!("fde7c841-02ad-4241-b3cb-{counter:012x}"),
        dpop_authority_id: "mobile-test".into(),
        expectation_id: "mobile-expectation".into(),
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    }
}

pub fn config(issuer: &Keypair, domain: &ProofReplayAuthority) -> Value {
    json!({
        "capability_issuers": [issuer.public_key().to_text()],
        "proof_replay_authority": domain,
    })
}

pub fn prove(envelope: &mut Value, subject: &Keypair, domain: &ProofReplayAuthority) {
    let request = &envelope["request"];
    let counter = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    // The proof must be strictly later than the instance's start second.
    // Exercise the allowed skew instead of sleeping or exporting a clock override.
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 1;
    let body = DpopProofBody {
        schema: CHIO_DPOP_PROOF_SCHEMA.into(),
        replay_authority: domain.clone(),
        capability_id: envelope["capability"]["id"].as_str().unwrap().into(),
        tool_server: request["server_id"].as_str().unwrap().into(),
        tool_name: request["tool_name"].as_str().unwrap().into(),
        action_hash: sha256_hex(&canonical_json_bytes(&request["arguments"]).unwrap()),
        nonce: format!("mobile-proof-{counter:016x}"),
        issued_at,
        agent_key_id: subject.public_key().id(),
    };
    let (signed, _) = sign_wrapped(
        &signer(subject, AuthorityRole::Subject),
        CHIO_DPOP_PROOF_SCHEMA,
        &body,
    )
    .unwrap();
    let proof = DpopProof {
        body,
        signature: signed.signature,
    };
    envelope["subject_key"] = json!(subject.public_key().to_text());
    envelope["caller_proof"] = json!(Base64UrlUnpadded::encode_string(
        &canonical_json_bytes(&proof).unwrap()
    ));
}
