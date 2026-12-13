//! Exercise the public binding with real subject signatures and the device clock.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use chio_core_types::{
    capability::{
        attenuation::scope_hash,
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    crypto::{canonical_json_bytes, sha256_hex, sign_wrapped},
    signed_artifact::CHIO_DPOP_PROOF_SCHEMA,
    AuthorityRole, Keypair, RoleSigner,
};
use chio_kernel_core::subject_proof::{DpopProof, DpopProofBody, ProofReplayAuthority};
use chio_kernel_mobile::{ChioMobileError, PortableKernel};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn now() -> TestResult<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn sign(body: &DpopProofBody, signer: &RoleSigner) -> TestResult<String> {
    let (signed, _) = sign_wrapped(signer, CHIO_DPOP_PROOF_SCHEMA, body)?;
    let proof = DpopProof {
        body: body.clone(),
        signature: signed.signature,
    };
    Ok(Base64UrlUnpadded::encode_string(&canonical_json_bytes(
        &proof,
    )?))
}

#[test]
fn proof_must_postdate_construction_and_resigning_does_not_reset_replay() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let authority = ProofReplayAuthority {
        destination_store_uuid: "5198beba-ddca-4008-8f89-faa5bcf23952".into(),
        dpop_authority_id: "portable-mobile".into(),
        expectation_id: "request-proof".into(),
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    };
    let cfg = json!({
        "capability_issuers": [issuer.public_key().to_text()],
        "proof_replay_authority": authority,
        "proof_nonce_capacity": 1,
    });
    let before_open = now()?;
    let kernel = PortableKernel::new(cfg.to_string())?;
    let policy = ChioScope {
        grants: vec![ToolGrant {
            tool_name: "echo".into(),
            server_id: "local".into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..Default::default()
    };
    let pin = scope_hash(&policy)?;
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "capability-at-open".into(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: policy,
            issued_at: before_open,
            expires_at: before_open + 600,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, issuer.clone()),
    )?;
    let arguments = json!({"message":"signed"});
    let mut proof = DpopProofBody {
        schema: CHIO_DPOP_PROOF_SCHEMA.into(),
        replay_authority: authority,
        capability_id: token.id.clone(),
        tool_server: "local".into(),
        tool_name: "echo".into(),
        action_hash: sha256_hex(&canonical_json_bytes(&arguments)?),
        nonce: "same-subject-nonce".into(),
        issued_at: before_open,
        agent_key_id: subject.public_key().id(),
    };
    let signer = RoleSigner::new(AuthorityRole::Subject, subject.clone());
    let mut request = json!({
        "capability": token,
        "capability_trust_roots": { (issuer.public_key().id().to_hex()): pin },
        "subject_key": subject.public_key().to_text(),
        "caller_proof": sign(&proof, &signer)?,
        "request": {"request_id":"initial", "tool_name":"echo", "server_id":"local", "arguments":arguments},
    });
    assert!(matches!(
        kernel.evaluate(request.to_string()),
        Err(ChioMobileError::SubjectProofRefused { message }) if message.contains("Stale")
    ));

    // Within the configured clock skew, but strictly past the construction second.
    proof.issued_at = now()? + 1;
    request["caller_proof"] = json!(sign(&proof, &signer)?);
    let accepted: Value = serde_json::from_str(&kernel.evaluate(request.to_string())?)?;
    assert_eq!(accepted["verdict"], "allow");

    // A new timestamp, fresh signature and host request ID cannot reuse this nonce.
    proof.issued_at += 1;
    request["request"]["request_id"] = json!("second");
    request["caller_proof"] = json!(sign(&proof, &signer)?);
    assert!(matches!(
        kernel.evaluate(request.to_string()),
        Err(ChioMobileError::SubjectProofRefused { message }) if message.contains("Replayed")
    ));
    Ok(())
}
