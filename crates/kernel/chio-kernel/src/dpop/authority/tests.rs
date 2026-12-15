use super::*;
use crate::dpop::{
    sign_dpop_proof, DpopError, DpopInvocation, DpopNonceStore, DpopProof, DpopProofBody,
    DPOP_SCHEMA,
};
use chio_core_types::capability::{
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::crypto::{
    canonical_json_bytes, sha256_hex, sign_wrapped, AuthorityRole, DisjointRoleKeys, KeyId,
    Keypair, PublicKey, RoleKeyResolver, RoleSigner, Signature,
};
use std::sync::Arc;
use std::time::Duration;

#[path = "tests/fixture.rs"]
mod fixture;
#[path = "tests/shape.rs"]
mod shape;
use fixture::{signed_envelope, Fixture};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const NONCE: &str = "private-nonce-01";
const SERVER: &str = "server";
const TOOL: &str = "tool";
const NOW: u64 = 1_800_000_000;

fn authority() -> DpopReplayAuthority {
    DpopReplayAuthority::new(DpopReplayAuthorityInput {
        destination_store_uuid: AdmissionIdentifier::try_new(
            "destination",
            "018f9878-7047-7abc-8c98-120dc65700ea",
        )
        .unwrap(),
        dpop_authority_id: AdmissionIdentifier::try_new("authority", "configured-dpop").unwrap(),
        expectation_id: AdmissionDigest::try_new("expectation", "a".repeat(64)).unwrap(),
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    })
    .unwrap()
}

#[test]
fn single_profile_accepts_authority_bound_v1() -> TestResult {
    let f = Fixture::new()?;
    let portable: &chio_kernel_core::subject_proof::DpopProof = &f.proof;
    assert_eq!(portable.body.schema, "chio.dpop_proof.v1");
    assert_eq!(
        portable.body.replay_authority,
        authority().proof_authority()
    );
    assert_eq!(portable.body.agent_key_id, f.capability.subject);
    f.verify(portable)?;
    Ok(())
}

#[test]
fn single_profile_refuses_retired_v2_id() -> TestResult {
    let f = Fixture::new()?;
    let mut body = f.proof.body.clone();
    body.schema = "chio.dpop_proof.v2".into();
    assert!(sign_dpop_proof(body.clone(), &f.signer()).is_err());
    let proof = signed_envelope(body, &f.signer())?;
    assert!(matches!(
        f.verify(&proof),
        Err(KernelError::Dpop(DpopError::Schema))
    ));
    Ok(())
}

#[test]
fn durable_dpop_rejects_weak_key_forgery() -> TestResult {
    let f = Fixture::new()?;
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    assert!(PublicKey::from_bytes(&identity).is_err());
    let mut short_signature = [0_u8; 64];
    short_signature[0] = 1;
    assert!(Signature::from_bytes(&short_signature).is_err());

    // Keep the real subject and all invocation fields intact. An unrelated
    // Subject signature over this exact body cannot authenticate the claim.
    let other = RoleSigner::new(
        AuthorityRole::Subject,
        Arc::new(Keypair::from_seed(&[13; 32])),
    );
    let forgery = signed_envelope(f.proof.body.clone(), &other)?;
    assert!(matches!(
        f.verify(&forgery),
        Err(KernelError::Dpop(DpopError::Signature))
    ));
    f.verify(&f.proof)?;
    Ok(())
}

#[test]
fn sign_and_verify_require_an_independently_pinned_subject() -> TestResult {
    let f = Fixture::new()?;
    let wrong_role = RoleSigner::new(AuthorityRole::Capability, f.subject.clone());
    assert!(sign_dpop_proof(f.proof.body.clone(), &wrong_role).is_err());
    let other = Arc::new(Keypair::from_seed(&[13; 32]));
    let wrong_id = RoleSigner::new(AuthorityRole::Subject, other.clone());
    assert!(sign_dpop_proof(f.proof.body.clone(), &wrong_id).is_err());

    // A resolver that ignores the requested key ID must not authenticate a
    // proof signed by its replacement, even when that signature verifies.
    struct Substitution(PublicKey);
    impl RoleKeyResolver for Substitution {
        fn resolve(&self, role: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
            (role == AuthorityRole::Subject).then(|| self.0.clone())
        }
    }
    let forgery = signed_envelope(f.proof.body.clone(), &wrong_id)?;
    let substituted = Substitution(other.public_key());
    let wrong_role =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, f.subject.public_key())])?;
    let absent = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, other.public_key())])?;
    for (proof, keys) in [
        (&f.proof, &wrong_role as &dyn RoleKeyResolver),
        (&f.proof, &absent),
        (&forgery, &substituted),
    ] {
        let invocation = DpopInvocation {
            subject_keys: keys,
            ..f.invocation()
        };
        assert!(matches!(
            verify_dpop_proof_stateless(proof, invocation, &authority(), NOW),
            Err(KernelError::Dpop(DpopError::Sender))
        ));
    }
    f.verify(&f.proof)?;
    Ok(())
}

#[test]
fn exact_authority_signature_yields_only_non_consuming_bounded_evidence() -> TestResult {
    let f = Fixture::new()?;
    let verified = f.verify(&f.proof)?;
    assert_eq!(verified.authority(), &authority());
    assert_eq!(verified.capability_id(), f.capability.id);
    assert_eq!(verified.nonce(), NONCE);
    assert_eq!(verified.issued_at_unix_secs(), NOW);
    assert_eq!(verified.valid_through_unix_secs(), NOW + 300);
    assert_eq!(
        verified.proof_digest().as_str(),
        sha256_hex(&canonical_json_bytes(&f.proof)?)
    );
    let commitment = canonical_json_bytes(&(
        "chio.dpop-invocation-binding.v1",
        &f.capability.id,
        &f.capability.subject,
        SERVER,
        TOOL,
        &f.action_hash,
    ))?;
    assert_eq!(
        verified.invocation_digest().as_str(),
        sha256_hex(&commitment)
    );
    let debug = format!("{verified:?}");
    assert!(!debug.contains(NONCE));
    assert!(!debug.contains(&f.capability.id));
    let repeated = f.verify(&f.proof)?;
    assert_eq!(verified.proof_digest(), repeated.proof_digest());
    Ok(())
}

#[test]
fn every_destination_generation_and_policy_field_is_pinned_and_signed() -> TestResult {
    let f = Fixture::new()?;
    for field in 0..5 {
        let mut changed = authority();
        match field {
            0 => {
                changed.destination_store_uuid = AdmissionIdentifier::try_new(
                    "destination",
                    "018f9878-7047-7abc-8c98-120dc65700eb",
                )?
            }
            1 => {
                changed.dpop_authority_id =
                    AdmissionIdentifier::try_new("authority", "another-authority")?
            }
            2 => changed.expectation_id = AdmissionDigest::try_new("expectation", "b".repeat(64))?,
            3 => changed.proof_ttl_secs -= 1,
            _ => changed.max_clock_skew_secs -= 1,
        }
        assert!(matches!(
            verify_dpop_proof_stateless(&f.proof, f.invocation(), &changed, NOW),
            Err(KernelError::Dpop(DpopError::AuthorityMismatch))
        ));
        let mut tampered = f.proof.clone();
        tampered.body.replay_authority = changed.proof_authority();
        assert!(matches!(
            verify_dpop_proof_stateless(&tampered, f.invocation(), &changed, NOW),
            Err(KernelError::Dpop(DpopError::Signature))
        ));
        let resigned = sign_dpop_proof(tampered.body, &f.signer())?;
        assert!(matches!(
            f.verify(&resigned),
            Err(KernelError::Dpop(DpopError::AuthorityMismatch))
        ));
        verify_dpop_proof_stateless(&resigned, f.invocation(), &changed, NOW)?;
    }
    Ok(())
}

#[test]
fn durable_freshness_preserves_inclusive_horizon_and_future_skew() -> TestResult {
    let f = Fixture::new()?;
    let verify = |now| verify_dpop_proof_stateless(&f.proof, f.invocation(), &authority(), now);
    assert!(matches!(
        verify(NOW - 31),
        Err(KernelError::Dpop(DpopError::NotYetValid))
    ));
    for now in [NOW - 30, NOW, NOW + 300] {
        verify(now)?;
    }
    assert!(matches!(
        verify(NOW + 301),
        Err(KernelError::Dpop(DpopError::Expired))
    ));
    for issued in [u64::MAX, MAX_UNIX_SECS - 299] {
        let mut proof = f.proof.clone();
        proof.body.issued_at = issued;
        assert!(matches!(
            verify_dpop_proof_stateless(&proof, f.invocation(), &authority(), MAX_UNIX_SECS),
            Err(KernelError::Dpop(DpopError::WindowOverflow))
        ));
    }
    assert!(verify(MAX_UNIX_SECS + 1)
        .is_err_and(|error| error.to_string().contains("authority clock exceeds")));
    Ok(())
}

#[test]
fn common_sender_and_invocation_checks_remain_mandatory() -> TestResult {
    let f = Fixture::new()?;
    for reason in [
        DpopError::Sender,
        DpopError::Capability,
        DpopError::Server,
        DpopError::Tool,
        DpopError::Action,
    ] {
        let mut body = f.proof.body.clone();
        match &reason {
            DpopError::Sender => body.agent_key_id = f.capability.issuer,
            DpopError::Capability => body.capability_id = "other-capability".into(),
            DpopError::Server => body.tool_server = "other-server".into(),
            DpopError::Tool => body.tool_name = "other-tool".into(),
            _ => body.action_hash = sha256_hex(b"changed"),
        }
        let proof = signed_envelope(body, &f.signer())?;
        assert!(matches!(f.verify(&proof), Err(KernelError::Dpop(e)) if e.code() == reason.code()));
    }
    Ok(())
}

#[test]
fn authority_decode_rejects_noncanonical_identity_unknown_fields_and_unbounded_policy() {
    let original = serde_json::to_value(authority()).unwrap();
    for (field, value, expected) in [
        (
            "destination_store_uuid",
            serde_json::json!("018F9878-7047-7ABC-8C98-120DC65700EA"),
            "DPoP proof verification failed: durable DPoP profile: destination store UUID is not canonical",
        ),
        (
            "destination_store_uuid",
            serde_json::json!(uuid::Uuid::nil().to_string()),
            "DPoP proof verification failed: durable DPoP profile: destination store UUID is not canonical",
        ),
        (
            "expectation_id",
            serde_json::json!("not-a-digest"),
            "persisted_admission_digest must be lowercase SHA-256 hex",
        ),
        (
            "dpop_authority_id",
            serde_json::json!(" padded"),
            "persisted_admission_text must not have leading or trailing whitespace",
        ),
        (
            "proof_ttl_secs",
            serde_json::json!(0),
            "DPoP proof verification failed: durable DPoP profile: durable freshness policy exceeds its bounds",
        ),
        (
            "proof_ttl_secs",
            serde_json::json!(MAX_DURABLE_DPOP_TTL_SECS + 1),
            "DPoP proof verification failed: durable DPoP profile: durable freshness policy exceeds its bounds",
        ),
        (
            "max_clock_skew_secs",
            serde_json::json!(MAX_DURABLE_DPOP_CLOCK_SKEW_SECS + 1),
            "DPoP proof verification failed: durable DPoP profile: durable freshness policy exceeds its bounds",
        ),
        (
            "active",
            serde_json::json!(true),
            "unknown field `active`, expected one of `destination_store_uuid`, `dpop_authority_id`, `expectation_id`, `proof_ttl_secs`, `max_clock_skew_secs`",
        ),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        assert_eq!(
            serde_json::from_value::<DpopReplayAuthority>(changed)
                .unwrap_err()
                .to_string(),
            expected,
            "{field}"
        );
    }
    assert_eq!(
        serde_json::from_value::<DpopReplayAuthority>(original).unwrap(),
        authority()
    );
}

#[test]
fn invalid_system_clock_is_not_reinterpreted_as_epoch_zero() {
    use chio_security_types::clock::{Clock, ClockError, ClockReading};
    struct BeforeEpoch;
    impl Clock for BeforeEpoch {
        fn read(&self) -> Result<ClockReading, ClockError> {
            Err(ClockError::BeforeEpoch)
        }
    }
    let store = DpopNonceStore::with_clock(
        8,
        8,
        4096,
        Duration::from_secs(60),
        std::sync::Arc::new(BeforeEpoch),
    )
    .expect("positive replay store test capacities");
    assert!(matches!(
        store.check_and_insert("nonce", "cap"),
        Err(KernelError::Clock(ClockError::BeforeEpoch))
    ));
    assert_eq!(store.utilization().unwrap().0, 0);
}

#[test]
fn typescript_wire_vector_matches_rust_canonical_bytes_and_signature_verification() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../tests/bindings/fixtures/dpop-authority-v1.json"
    )))
    .unwrap();
    let proof: DpopProof = serde_json::from_value(vector["proof"].clone()).unwrap();
    assert_eq!(
        String::from_utf8(canonical_json_bytes(&proof.body).unwrap()).unwrap(),
        vector["canonical_body"].as_str().unwrap()
    );
    assert_eq!(
        sha256_hex(&canonical_json_bytes(&proof).unwrap()),
        vector["proof_sha256"].as_str().unwrap()
    );
    // The public fixture signer and invocation are pinned outside the file.
    // A new vector must still verify against these independent values.
    let subject = Keypair::from_seed_hex(FIXTURE_AGENT_SEED_HEX).unwrap();
    let keys =
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, subject.public_key())]).unwrap();
    let issuer = Arc::new(Keypair::from_seed(&[12; 32]));
    let cap = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "capability".into(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: ChioScope::default(),
            issued_at: NOW - 1,
            expires_at: NOW + 3600,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, issuer.clone()),
    )
    .unwrap();
    assert!(cap.verify_signature(&issuer.public_key()).unwrap());
    let verified = verify_dpop_proof_stateless(
        &proof,
        DpopInvocation {
            capability: &cap,
            subject_keys: &keys,
            tool_server: SERVER,
            tool_name: TOOL,
            action_hash: &sha256_hex(b"{}"),
        },
        &authority(),
        NOW,
    )
    .unwrap();
    assert_eq!(
        verified.proof_digest().as_str(),
        vector["proof_sha256"].as_str().unwrap()
    );
}

#[test]
fn proof_decode_rejects_unsigned_unknown_body_and_envelope_fields() {
    let proof = Fixture::new().unwrap().proof;
    let original = serde_json::to_value(&proof).unwrap();
    let mut body_extra = original.clone();
    body_extra["body"]["activated"] = true.into();
    assert!(serde_json::from_value::<DpopProof>(body_extra).is_err());
    let mut envelope_extra = original;
    envelope_extra["dispatch_permit"] = true.into();
    assert!(serde_json::from_value::<DpopProof>(envelope_extra).is_err());
}

const FIXTURE_AGENT_SEED_HEX: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[derive(serde::Serialize)]
struct WireBodyView<'a> {
    action_hash: &'a str,
    agent_key_id: &'a KeyId,
    capability_id: &'a str,
    issued_at: u64,
    nonce: &'a str,
    replay_authority: &'a crate::dpop::ProofReplayAuthority,
    schema: &'a str,
    tool_name: &'a str,
    tool_server: &'a str,
}

#[derive(serde::Serialize)]
struct WireProofView<'a> {
    body: WireBodyView<'a>,
    signature: &'a chio_core::crypto::Signature,
}

#[derive(serde::Serialize)]
struct WireVectorView<'a> {
    description: &'static str,
    agent_seed_hex: &'static str,
    authority: &'a DpopReplayAuthority,
    proof: WireProofView<'a>,
    canonical_body: String,
    proof_sha256: String,
}

fn wire_vector_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/bindings/fixtures/dpop-authority-v1.json")
}

fn wire_vector_text() -> String {
    let agent = Keypair::from_seed_hex(FIXTURE_AGENT_SEED_HEX).unwrap();
    let replay_authority = authority();
    let proof = sign_dpop_proof(
        DpopProofBody {
            schema: DPOP_SCHEMA.into(),
            replay_authority: replay_authority.proof_authority(),
            capability_id: "capability".into(),
            tool_server: "server".into(),
            tool_name: "tool".into(),
            action_hash: sha256_hex(b"{}"),
            nonce: "wire-proof-nonce".into(),
            issued_at: NOW,
            agent_key_id: agent.public_key().id(),
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(agent)),
    )
    .unwrap();
    let body = &proof.body;
    let view = WireVectorView {
        description: "Public deterministic test seed. Non-consuming proof vector, not an activated authority or execution permit.",
        agent_seed_hex: FIXTURE_AGENT_SEED_HEX,
        authority: &replay_authority,
        proof: WireProofView {
            body: WireBodyView {
                action_hash: &body.action_hash,
                agent_key_id: &body.agent_key_id,
                capability_id: &body.capability_id,
                issued_at: body.issued_at,
                nonce: &body.nonce,
                replay_authority: &body.replay_authority,
                schema: &body.schema,
                tool_name: &body.tool_name,
                tool_server: &body.tool_server,
            },
            signature: &proof.signature,
        },
        canonical_body: String::from_utf8(canonical_json_bytes(&proof.body).unwrap()).unwrap(),
        proof_sha256: sha256_hex(&canonical_json_bytes(&proof).unwrap()),
    };
    let mut rendered = serde_json::to_string_pretty(&view).unwrap();
    rendered.push('\n');
    rendered
}

/// ML-DSA-87 signing is hedged, so the committed proof keeps its own
/// signature. Everything except the signature and its digest equals the
/// generator output, the signature verifies under the fixture agent key, and
/// the digest is recomputed from the committed proof.
fn committed_wire_vector_is_current(committed: &str) -> Result<(), String> {
    fn unsigned(vector: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut vector = vector.clone();
        vector
            .get_mut("proof")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or("vector has no proof object")?
            .remove("signature");
        vector
            .as_object_mut()
            .ok_or("vector is not an object")?
            .remove("proof_sha256");
        Ok(vector)
    }
    let parsed: serde_json::Value =
        serde_json::from_str(committed).map_err(|error| error.to_string())?;
    let generated: serde_json::Value =
        serde_json::from_str(&wire_vector_text()).map_err(|error| error.to_string())?;
    if unsigned(&parsed)? != unsigned(&generated)? {
        return Err("vector body differs from the generator output".into());
    }
    let proof: DpopProof =
        serde_json::from_value(parsed["proof"].clone()).map_err(|error| error.to_string())?;
    let agent =
        Keypair::from_seed_hex(FIXTURE_AGENT_SEED_HEX).map_err(|error| error.to_string())?;
    chio_core::crypto::verify_wrapped(
        &agent.public_key(),
        DPOP_SCHEMA,
        &proof.body,
        &proof.signature,
    )
    .map_err(|error| error.to_string())?;
    let digest = sha256_hex(&canonical_json_bytes(&proof).map_err(|error| error.to_string())?);
    if parsed["proof_sha256"].as_str() != Some(digest.as_str()) {
        return Err("proof_sha256 does not match the committed proof".into());
    }
    Ok(())
}

#[test]
fn wire_vector_is_current() {
    let path = wire_vector_path();
    let committed = std::fs::read_to_string(&path).unwrap();
    if let Err(reason) = committed_wire_vector_is_current(&committed) {
        panic!("fixture {} is out of date: {reason}", path.display());
    }
}

#[test]
#[ignore = "regenerator: rewrite tests/bindings/fixtures/dpop-authority-v1.json from the proof builder; run with --ignored"]
fn regenerate_wire_vector() {
    let path = wire_vector_path();
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    // A current vector keeps its hedged signature.
    if committed_wire_vector_is_current(&committed).is_err() {
        std::fs::write(path, wire_vector_text()).unwrap();
    }
}
