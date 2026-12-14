use super::*;
use crate::dpop::authority::{invocation_binding_digest, verify_dpop_proof_stateless};
use crate::dpop::{sign_dpop_proof, test_authority, DpopInvocation, DpopProofBody, DPOP_SCHEMA};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{
    canonical_json_bytes, sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner,
};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn credential() -> TestResult<DpopReplayCredentialV1> {
    let authority = test_authority();
    let issuer = Arc::new(Keypair::from_seed(&[41; 32]));
    let subject = Arc::new(Keypair::from_seed(&[42; 32]));
    let subject_keys =
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, subject.public_key())])?;
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "capability".into(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: Default::default(),
            issued_at: 1_799_999_999,
            expires_at: 1_800_000_600,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, issuer),
    )?;
    let action_hash = sha256_hex(b"{}");
    let proof = sign_dpop_proof(
        DpopProofBody {
            schema: DPOP_SCHEMA.into(),
            replay_authority: authority.proof_authority(),
            capability_id: capability.id.clone(),
            tool_server: "server".into(),
            tool_name: "tool".into(),
            action_hash: action_hash.clone(),
            nonce: "claim-test-nonce-01".into(),
            issued_at: 1_800_000_000,
            agent_key_id: capability.subject,
        },
        &RoleSigner::new(AuthorityRole::Subject, subject),
    )?;
    let verified = verify_dpop_proof_stateless(
        &proof,
        DpopInvocation {
            capability: &capability,
            subject_keys: &subject_keys,
            tool_server: "server",
            tool_name: "tool",
            action_hash: &action_hash,
        },
        &authority,
        1_800_000_000,
    )?;
    let credential = DpopReplayCredentialV1::from_verified(verified);
    assert_eq!(credential.authority(), &authority);
    assert_eq!(credential.capability_id(), capability.id);
    assert_eq!(credential.nonce(), proof.body.nonce);
    assert_eq!(
        credential.invocation_digest(),
        &invocation_binding_digest(&capability, "server", "tool", &action_hash)?
    );
    assert_eq!(
        credential.proof_digest().as_str(),
        sha256_hex(&canonical_json_bytes(&proof)?)
    );
    Ok(credential)
}

#[test]
fn credential_roundtrip_retains_exact_commitments_without_a_reusable_signature() -> TestResult {
    let credential = credential()?;
    let value = serde_json::to_value(&credential)?;
    let restored: DpopReplayCredentialV1 = serde_json::from_value(value.clone())?;
    assert_eq!(restored, credential);
    assert!(value.get("signature").is_none());
    assert_eq!(credential.valid_through_unix_secs()?, 1_800_000_300);
    let debug = format!("{credential:?}");
    assert!(!debug.contains("nonce"));
    assert!(!debug.contains("capability"));
    Ok(())
}

#[test]
fn credential_freshness_is_inclusive_and_uses_the_pinned_future_skew() -> TestResult {
    let credential = credential()?;
    for (time, valid) in [
        (1_799_999_969_999, false),
        (1_799_999_970_000, true),
        (1_800_000_300_999, true),
        (1_800_000_301_000, false),
        (super::super::I_JSON_MAX_SAFE_INTEGER + 1, false),
    ] {
        assert_eq!(credential.validate_at(time).is_ok(), valid, "{time}");
    }
    Ok(())
}

#[test]
fn decoded_credential_bounds_and_unknown_fields_fail_before_custody() -> TestResult {
    let original = serde_json::to_value(credential()?)?;
    for (field, value) in [
        ("nonce", serde_json::json!("é".repeat(2049))),
        ("capabilityId", serde_json::json!("x".repeat(4097))),
        ("issuedAtUnixSecs", serde_json::json!(9_007_199_254_740_u64)),
        ("invocationDigest", serde_json::json!("bad")),
        ("activated", serde_json::json!(true)),
    ] {
        let mut candidate = original.clone();
        candidate[field] = value;
        assert!(
            serde_json::from_value::<DpopReplayCredentialV1>(candidate).is_err(),
            "{field}"
        );
    }
    Ok(())
}
