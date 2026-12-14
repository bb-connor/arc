//! Check signed input before the replay store or any JSON normalization.

use super::*;
use chio_core_types::canonical::UntrustedJsonText;
use chio_kernel_core::subject_proof::MAX_CALLER_PROOF_BYTES;
use serde_json::{json, Value};

fn rejects_wire(raw: &[u8]) {
    assert!(raw.len() <= MAX_CALLER_PROOF_BYTES);
    assert!(serde_json::from_slice::<DpopProof>(raw).is_err());
    assert!(UntrustedJsonText::from_wire(raw, MAX_CALLER_PROOF_BYTES)
        .and_then(|input| input.decode_signed::<DpopProof>())
        .is_err());
}

#[test]
fn signed_preimage_requires_the_exact_authority_object() -> TestResult {
    let f = Fixture::new()?;
    let body = &f.proof.body;
    let expected = json!({
        "schema": "chio.dpop_proof.v1",
        "capability_id": f.capability.id,
        "tool_server": SERVER,
        "tool_name": TOOL,
        "action_hash": f.action_hash,
        "nonce": NONCE,
        "issued_at": NOW,
        "agent_key_id": f.subject.public_key().id(),
        "replay_authority": serde_json::to_value(authority())?,
    });
    assert_eq!(serde_json::to_value(body)?, expected);
    assert_eq!(
        canonical_json_bytes(body)?,
        canonical_json_bytes(&expected)?
    );
    let decoded: DpopProofBody = serde_json::from_value(expected)?;
    assert_eq!(decoded, *body);
    Ok(())
}

#[test]
fn proof_equality_includes_both_the_signed_body_and_the_signature() -> TestResult {
    let f = Fixture::new()?;
    let raw = canonical_json_bytes(&f.proof)?;
    let decoded =
        UntrustedJsonText::from_wire(&raw, MAX_CALLER_PROOF_BYTES)?.decode_signed::<DpopProof>()?;
    assert_eq!(decoded, f.proof);
    f.verify(&decoded)?;

    let mut changed = decoded.clone();
    changed.body.nonce.push('!');
    assert_ne!(changed, decoded);
    assert!(matches!(
        f.verify(&changed),
        Err(KernelError::Dpop(DpopError::Signature))
    ));
    let mut bytes = decoded.signature.as_bytes().to_vec();
    bytes[0] ^= 1;
    changed = decoded.clone();
    changed.signature = Signature::from_bytes(&bytes)?;
    assert_ne!(changed, decoded);
    assert!(matches!(
        f.verify(&changed),
        Err(KernelError::Dpop(DpopError::Signature))
    ));
    Ok(())
}

#[test]
fn single_profile_refuses_authority_free_shape() -> TestResult {
    let f = Fixture::new()?;
    let original = serde_json::to_value(&f.proof)?;
    let mut missing = original.clone();
    missing["body"]
        .as_object_mut()
        .ok_or("body object")?
        .remove("replay_authority");
    rejects_wire(&serde_json::to_vec(&missing)?);
    for invalid in [Value::Null, json!({}), json!(false)] {
        let mut changed = original.clone();
        changed["body"]["replay_authority"] = invalid;
        rejects_wire(&serde_json::to_vec(&changed)?);
    }
    Ok(())
}

/// The hosted signer and portable adapter must agree on the exact signed
/// bytes. Only the portable call consumes its instance-local nonce.
#[test]
fn hosted_proof_crosses_the_portable_boundary_without_reencoding_its_body() -> TestResult {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use chio_kernel_core::subject_proof::{
        verify_subject_proof, PortableNonceStore, ProofRequest, SubjectProofError,
        SubjectProofPolicy,
    };
    use chio_kernel_core::{verify_capability, FixedClock};

    let f = Fixture::new()?;
    let clock = FixedClock::new(NOW);
    let capability =
        verify_capability(&f.capability, &f.subject_keys, &clock).expect("pinned issuer");
    let policy = SubjectProofPolicy::new(authority().proof_authority(), &FixedClock::new(NOW - 1))
        .expect("independent domain");
    let mut nonces = PortableNonceStore::new(1).expect("one proof");
    let request = ProofRequest {
        server_id: SERVER,
        tool_name: TOOL,
        arguments: &json!({}),
    };
    let key = f.subject.public_key();
    let verify = |wire: &str, store: &mut PortableNonceStore| {
        verify_subject_proof(wire, &key, &capability, &request, &policy, &clock, store)
    };
    let mut changed = f.proof.clone();
    changed.body.nonce = "different-nonce-01".into();
    let bad = URL_SAFE_NO_PAD.encode(canonical_json_bytes(&changed)?);
    assert!(matches!(
        verify(&bad, &mut nonces),
        Err(SubjectProofError::Signature)
    ));
    assert!(nonces.is_empty());

    let wire = URL_SAFE_NO_PAD.encode(canonical_json_bytes(&f.proof)?);
    let subject = verify(&wire, &mut nonces).expect("hosted signature");
    assert_eq!(subject.subject(), f.capability.subject);
    assert_eq!(subject.capability_id(), f.capability.id);
    assert!(matches!(
        verify(&wire, &mut nonces),
        Err(SubjectProofError::Replayed)
    ));
    assert_eq!(nonces.len(), 1);
    // Preview authenticates a proof even when the adapter already consumed
    // it. Dispatch still needs the independent hosted replay participant.
    f.verify(&f.proof)?;
    Ok(())
}

#[test]
fn proof_records_reject_positional_forms_even_with_all_fields_in_order() -> TestResult {
    let f = Fixture::new()?;
    let original = serde_json::to_value(&f.proof)?;
    let body = &original["body"];
    let domain = &body["replay_authority"];
    let mut positional_domain = original.clone();
    positional_domain["body"]["replay_authority"] = json!([
        domain["destination_store_uuid"],
        domain["dpop_authority_id"],
        domain["expectation_id"],
        domain["proof_ttl_secs"],
        domain["max_clock_skew_secs"],
    ]);
    let mut positional_body = original.clone();
    positional_body["body"] = json!([
        body["schema"],
        domain,
        body["capability_id"],
        body["tool_server"],
        body["tool_name"],
        body["action_hash"],
        body["nonce"],
        body["issued_at"],
        body["agent_key_id"],
    ]);
    for wire in [
        json!([body, original["signature"]]),
        positional_body,
        positional_domain,
    ] {
        rejects_wire(&serde_json::to_vec(&wire)?);
    }
    Ok(())
}

#[test]
fn raw_json_rejects_duplicate_keys_at_every_level_and_extra_key_material() -> TestResult {
    let f = Fixture::new()?;
    let raw = serde_json::to_string(&f.proof)?;
    let signature = serde_json::to_string(&f.proof.signature)?;
    let embedded = serde_json::to_string(&f.subject.public_key())?;
    for malformed in [
        raw.replacen('{', &format!(r#"{{"signature":{signature},"#), 1),
        raw.replacen(r#""body":{"#, r#""body":{"issued_at":1800000000,"#, 1),
        raw.replacen(
            r#""replay_authority":{"#,
            r#""replay_authority":{"proof_ttl_secs":300,"#,
            1,
        ),
        raw.replacen(
            r#""body":{"#,
            r#""body":{"\u006eonce":"private-nonce-01","#,
            1,
        ),
        raw.replacen(
            r#""replay_authority":{"#,
            r#""replay_authority":{"active":true,"#,
            1,
        ),
        raw.replacen(
            r#""body":{"#,
            &format!(r#""body":{{"agent_key":{embedded},"#),
            1,
        ),
        raw.replacen(r#""agent_key_id":"#, r#""agent_key":"#, 1),
        raw.replacen('{', r#"{"keys":[],"#, 1),
    ] {
        assert_ne!(malformed, raw);
        rejects_wire(malformed.as_bytes());
    }
    Ok(())
}

#[test]
fn nonce_is_graphic_ascii_with_inclusive_byte_bounds() -> TestResult {
    let f = Fixture::new()?;
    for nonce in ["!".repeat(16), "~".repeat(128)] {
        let mut body = f.proof.body.clone();
        body.nonce = nonce;
        let proof = sign_dpop_proof(body, &f.signer())?;
        assert_eq!(f.verify(&proof)?.nonce(), proof.body.nonce);
    }
    for nonce in [
        String::new(),
        "x".repeat(15),
        "x".repeat(129),
        "a ".repeat(8),
        "é".repeat(8),
        "a\n".repeat(8),
        "a\x7f".repeat(8),
    ] {
        let mut body = f.proof.body.clone();
        body.nonce = nonce;
        assert!(sign_dpop_proof(body.clone(), &f.signer()).is_err());
        let proof = signed_envelope(body, &f.signer())?;
        assert!(matches!(
            f.verify(&proof),
            Err(KernelError::Dpop(DpopError::Malformed(_)))
        ));
    }
    Ok(())
}

#[test]
fn matching_invalid_action_hash_or_empty_capability_id_is_still_refused() -> TestResult {
    let f = Fixture::new()?;
    for hash in [
        "0".repeat(63),
        "0".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        let mut body = f.proof.body.clone();
        body.action_hash = hash.clone();
        assert!(sign_dpop_proof(body.clone(), &f.signer()).is_err());
        let proof = signed_envelope(body, &f.signer())?;
        let invocation = DpopInvocation {
            action_hash: &hash,
            ..f.invocation()
        };
        assert!(matches!(
            verify_dpop_proof_stateless(&proof, invocation, &authority(), NOW),
            Err(KernelError::Dpop(DpopError::Action))
        ));
    }
    let mut capability = f.capability.clone();
    capability.id.clear();
    let mut body = f.proof.body.clone();
    body.capability_id.clear();
    assert!(sign_dpop_proof(body.clone(), &f.signer()).is_err());
    let proof = signed_envelope(body, &f.signer())?;
    let invocation = DpopInvocation {
        capability: &capability,
        ..f.invocation()
    };
    assert!(matches!(
        verify_dpop_proof_stateless(&proof, invocation, &authority(), NOW),
        Err(KernelError::Dpop(DpopError::Capability))
    ));
    Ok(())
}

#[test]
fn oversized_replay_keys_fail_before_signature_or_evidence_allocation() -> TestResult {
    let f = Fixture::new()?;
    let oversized = "é".repeat(crate::dpop::MAX_DPOP_REPLAY_IDENTITY_PART_BYTES / 2 + 1);
    let mut nonce = f.proof.clone();
    nonce.body.nonce = oversized.clone();
    let mut capability = f.proof.clone();
    capability.body.capability_id = oversized;
    for proof in [nonce, capability] {
        assert!(matches!(
            f.verify(&proof),
            Err(KernelError::Dpop(DpopError::IdentityLimit))
        ));
    }
    Ok(())
}
