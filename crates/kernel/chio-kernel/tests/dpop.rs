//! DPoP verification and volatile source-retention boundaries.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use chio_core_types::capability::{
    scope::ChioScope,
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::crypto::{
    sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleKeyResolver, RoleSigner,
};
use chio_kernel::dpop::authority::{DpopReplayAuthority, VerifiedDpopReplayProof};
use chio_kernel::dpop::{
    sign_dpop_proof, DpopError, DpopInvocation, MAX_DPOP_REPLAY_IDENTITY_PART_BYTES,
};
use chio_kernel::{
    verify_dpop_proof_stateless, DpopNonceStore, DpopProof, DpopProofBody, KernelError, DPOP_SCHEMA,
};

const NOW: u64 = 1_800_000_000;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    capability: CapabilityToken,
    subject: RoleSigner,
    subject_keys: DisjointRoleKeys,
    domain: DpopReplayAuthority,
    action_hash: String,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        Self::with_id("cap-dpop-test-01")
    }

    fn with_id(id: &str) -> TestResult<Self> {
        let issuer = Arc::new(Keypair::from_seed(&[51; 32]));
        let subject = Arc::new(Keypair::from_seed(&[52; 32]));
        let issuer_key = issuer.public_key();
        let subject_keys =
            DisjointRoleKeys::from_pins([(AuthorityRole::Subject, subject.public_key())])?;
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: id.into(),
                issuer: issuer_key.id(),
                subject: subject.public_key().id(),
                scope: ChioScope::default(),
                issued_at: NOW - 3600,
                expires_at: NOW + 3600,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &RoleSigner::new(AuthorityRole::Capability, issuer),
        )?;
        assert!(capability.verify_signature_at(&issuer_key, NOW)?);
        let domain = serde_json::from_value(serde_json::json!({
            "destination_store_uuid": "018f9878-7047-7abc-8c98-120dc65700ea",
            "dpop_authority_id": "configured-dpop",
            "expectation_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "proof_ttl_secs": 300,
            "max_clock_skew_secs": 30
        }))?;
        Ok(Self {
            capability,
            subject: RoleSigner::new(AuthorityRole::Subject, subject),
            subject_keys,
            domain,
            action_hash: sha256_hex(b"{}"),
        })
    }

    fn body(&self) -> DpopProofBody {
        DpopProofBody {
            replay_authority: self.domain.proof_authority(),
            schema: DPOP_SCHEMA.into(),
            capability_id: self.capability.id.clone(),
            tool_server: "srv-a".into(),
            tool_name: "read_file".into(),
            action_hash: self.action_hash.clone(),
            nonce: "nonce-abc-123-456".into(),
            issued_at: NOW,
            agent_key_id: self.capability.subject,
        }
    }

    fn invocation(&self) -> DpopInvocation<'_> {
        DpopInvocation {
            capability: &self.capability,
            subject_keys: &self.subject_keys,
            tool_server: "srv-a",
            tool_name: "read_file",
            action_hash: &self.action_hash,
        }
    }

    fn verify(&self, proof: &DpopProof) -> Result<VerifiedDpopReplayProof, KernelError> {
        verify_dpop_proof_stateless(proof, self.invocation(), &self.domain, NOW)
    }
}

#[test]
fn dpop_identity_byte_limit_is_shared_by_verification_and_source_retention() -> TestResult {
    // A proof nonce has a narrower grammar. The capability ID still exercises
    // the full replay identity byte bound, including multibyte UTF-8.
    let boundary = "é".repeat(MAX_DPOP_REPLAY_IDENTITY_PART_BYTES / 2);
    let fixture = Fixture::with_id(&boundary)?;
    let source = DpopNonceStore::new(8, Duration::from_secs(60))?;
    let mut proof = sign_dpop_proof(fixture.body(), &fixture.subject)?;
    let verified = fixture.verify(&proof)?;
    assert!(source.check_and_insert(verified.nonce(), verified.capability_id())?);
    proof.body.capability_id.push('x');
    assert!(matches!(
        fixture.verify(&proof),
        Err(KernelError::Dpop(DpopError::IdentityLimit))
    ));
    assert!(matches!(
        source.check_and_insert(&proof.body.nonce, &proof.body.capability_id),
        Err(KernelError::Dpop(DpopError::IdentityLimit))
    ));
    assert_eq!(source.utilization()?.0, 1);
    Ok(())
}

#[test]
fn dpop_oversized_identity_is_refused_before_signature_canonicalization() -> TestResult {
    let fixture = Fixture::new()?;
    let mut proof = sign_dpop_proof(fixture.body(), &fixture.subject)?;
    proof.body.nonce = "n".repeat(MAX_DPOP_REPLAY_IDENTITY_PART_BYTES + 1);
    assert!(matches!(
        fixture.verify(&proof),
        Err(KernelError::Dpop(DpopError::IdentityLimit))
    ));
    Ok(())
}

fn historical_nonce() -> String {
    "é\n\t".repeat(MAX_DPOP_REPLAY_IDENTITY_PART_BYTES / 4)
}

#[test]
fn dpop_historical_source_roundtrips_the_full_nonce_byte_limit() -> TestResult {
    use chio_kernel::admission_operation::AdmissionIdentifier;
    use chio_kernel::dpop::replay_source::{
        DpopReplaySourceBinding, DpopReplaySourcePort, DpopReplaySourceSnapshot,
    };

    let nonce = historical_nonce();
    assert_eq!(nonce.len(), MAX_DPOP_REPLAY_IDENTITY_PART_BYTES);
    let source = DpopNonceStore::new(8, Duration::from_secs(60))?;
    assert!(source.check_and_insert(&nonce, "capability")?);
    let snapshot = source.preview_unsealed(&DpopReplaySourceBinding {
        dpop_authority_id: AdmissionIdentifier::try_new("authority", "configured-dpop")?,
        destination_authority_id: AdmissionIdentifier::try_new("destination", "admission")?,
    })?;
    let restored = DpopReplaySourceSnapshot::from_canonical_bytes(&snapshot.canonical_bytes()?)?;
    assert_eq!(restored, snapshot);
    assert!(matches!(restored.markers(), [marker] if marker.nonce == nonce));
    Ok(())
}

#[test]
fn dpop_source_retention_does_not_relax_fresh_nonce_limits() -> TestResult {
    let fixture = Fixture::new()?;
    let source = DpopNonceStore::new(8, Duration::from_secs(60))?;
    let mut proof = sign_dpop_proof(fixture.body(), &fixture.subject)?;
    for nonce in [
        "n".repeat(15),
        "n".repeat(129),
        historical_nonce(),
        "n".repeat(15) + "\n",
    ] {
        assert!(source.check_and_insert(&nonce, &fixture.capability.id)?);
        assert!(!source.check_and_insert(&nonce, &fixture.capability.id)?);
        proof.body.nonce = nonce;
        assert!(matches!(
            fixture.verify(&proof),
            Err(KernelError::Dpop(DpopError::Malformed(_)))
        ));
    }
    assert_eq!(source.utilization()?.0, 4);
    Ok(())
}

#[test]
fn dpop_valid_proof_yields_repeatable_evidence_without_replay_custody() -> TestResult {
    let fixture = Fixture::new()?;
    let proof: chio_kernel_core::subject_proof::DpopProof =
        sign_dpop_proof(fixture.body(), &fixture.subject)?;
    for _ in 0..2 {
        let verified = fixture.verify(&proof)?;
        assert_eq!(verified.authority(), &fixture.domain);
        assert_eq!(verified.valid_through_unix_secs(), NOW + 300);
    }
    Ok(())
}

#[test]
fn dpop_rechecks_the_independent_subject_pin_after_reload() -> TestResult {
    let mut fixture = Fixture::new()?;
    let proof = sign_dpop_proof(fixture.body(), &fixture.subject)?;
    let original = fixture
        .subject_keys
        .resolve(AuthorityRole::Subject, &fixture.capability.subject)
        .ok_or("missing original Subject pin")?;
    let verified = fixture.verify(&proof)?;
    let other = Keypair::from_seed(&[53; 32]);
    fixture
        .subject_keys
        .reload([(AuthorityRole::Subject, other.public_key())])?;
    assert!(matches!(
        fixture.verify(&proof),
        Err(KernelError::Dpop(DpopError::Sender))
    ));
    fixture
        .subject_keys
        .reload([(AuthorityRole::Subject, original)])?;
    assert_eq!(
        fixture.verify(&proof)?.proof_digest(),
        verified.proof_digest()
    );
    Ok(())
}

fn assert_binding_mismatch(
    change: impl FnOnce(&mut DpopProofBody),
    expected: DpopError,
) -> TestResult {
    let fixture = Fixture::new()?;
    let mut body = fixture.body();
    change(&mut body);
    let proof = sign_dpop_proof(body, &fixture.subject)?;
    let error = fixture
        .verify(&proof)
        .err()
        .ok_or("accepted mismatched proof")?;
    assert!(matches!(error, KernelError::Dpop(_)));
    assert_eq!(error.report().code, expected.code());
    Ok(())
}

#[test]
fn dpop_wrong_capability_id_rejected() -> TestResult {
    assert_binding_mismatch(
        |b| b.capability_id = "another-capability".into(),
        DpopError::Capability,
    )
}

#[test]
fn dpop_wrong_tool_server_rejected() -> TestResult {
    assert_binding_mismatch(
        |b| b.tool_server = "another-server".into(),
        DpopError::Server,
    )
}

#[test]
fn dpop_wrong_tool_name_rejected() -> TestResult {
    assert_binding_mismatch(|b| b.tool_name = "another-tool".into(), DpopError::Tool)
}

#[test]
fn dpop_wrong_action_hash_rejected() -> TestResult {
    assert_binding_mismatch(
        |b| b.action_hash = sha256_hex(b"changed"),
        DpopError::Action,
    )
}

#[test]
fn dpop_wrong_agent_key_rejected() -> TestResult {
    let mut fixture = Fixture::new()?;
    let other = Arc::new(Keypair::from_seed(&[53; 32]));
    let pinned = fixture
        .subject_keys
        .resolve(AuthorityRole::Subject, &fixture.capability.subject)
        .ok_or("missing original Subject pin")?;
    fixture.subject_keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, pinned),
        (AuthorityRole::Subject, other.public_key()),
    ])?;
    let mut body = fixture.body();
    body.agent_key_id = other.public_key().id();
    assert!(sign_dpop_proof(body.clone(), &fixture.subject).is_err());
    // A correct signature for another Subject still fails sender binding.
    let proof = sign_dpop_proof(body, &RoleSigner::new(AuthorityRole::Subject, other))?;
    assert!(matches!(
        fixture.verify(&proof),
        Err(KernelError::Dpop(DpopError::Sender))
    ));
    Ok(())
}

#[test]
fn dpop_expired_proof_rejected() -> TestResult {
    let fixture = Fixture::new()?;
    let mut body = fixture.body();
    body.issued_at = NOW - fixture.domain.proof_ttl_secs() - 1;
    let proof = sign_dpop_proof(body, &fixture.subject)?;
    assert!(matches!(
        fixture.verify(&proof),
        Err(KernelError::Dpop(DpopError::Expired))
    ));
    Ok(())
}

#[test]
fn volatile_source_rejects_duplicate_markers_within_its_retention_window() {
    let source = DpopNonceStore::new(8, Duration::from_secs(3600)).unwrap();
    assert!(source.check_and_insert("nonce", "capability").unwrap());
    assert!(!source.check_and_insert("nonce", "capability").unwrap());
    assert_eq!(source.utilization().unwrap().0, 1);
}

#[test]
fn volatile_source_signed_horizon_is_not_shortened_by_its_local_ttl() -> TestResult {
    let fixture = Fixture::new()?;
    let proof = sign_dpop_proof(fixture.body(), &fixture.subject)?;
    let verified = fixture.verify(&proof)?;
    let end = verified.valid_through_unix_secs();
    let source_at = |time| {
        DpopNonceStore::with_clock(
            8,
            8,
            chio_kernel::dpop::DEFAULT_DPOP_IDENTITY_BYTE_CAPACITY,
            Duration::ZERO,
            Arc::new(chio_security_types::clock::FixedClock::new(time)),
        )
    };
    let reserve = |source: &DpopNonceStore| {
        source.check_and_insert_through(verified.nonce(), verified.capability_id(), end)
    };
    let source = source_at(end)?;
    assert!(reserve(&source)?);
    assert!(!reserve(&source)?);
    let elapsed = source_at(end + 1)?;
    assert!(matches!(
        reserve(&elapsed),
        Err(KernelError::Dpop(DpopError::Expired))
    ));
    assert_eq!(elapsed.utilization()?.0, 0);
    Ok(())
}

#[test]
fn dpop_required_field_roundtrip() {
    use chio_core::capability::scope::{Operation, ToolGrant};

    // Some(true) must survive a JSON roundtrip and appear in the output.
    let grant_required = ToolGrant {
        server_id: "srv".to_string(),
        tool_name: "tool".to_string(),
        operations: vec![Operation::Invoke],
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: Some(true),
    };

    let json = serde_json::to_string(&grant_required).expect("serialize");
    assert!(
        json.contains("dpop_required"),
        "dpop_required must appear in JSON when Some(true)"
    );

    let restored: ToolGrant = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(restored.dpop_required, Some(true));

    // None must be omitted from JSON.
    let grant_none = ToolGrant {
        server_id: "srv".to_string(),
        tool_name: "tool".to_string(),
        operations: vec![Operation::Invoke],
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    };
    let json_none = serde_json::to_string(&grant_none).expect("serialize");
    assert!(
        !json_none.contains("dpop_required"),
        "dpop_required must be absent from JSON when None"
    );

    let restored_none: ToolGrant = serde_json::from_str(&json_none).expect("deserialize");
    assert_eq!(restored_none.dpop_required, None);
}

#[test]
fn dpop_issued_at_u64_max_rejected_with_window_overflow() -> TestResult {
    let fixture = Fixture::new()?;
    let mut proof = sign_dpop_proof(fixture.body(), &fixture.subject)?;
    proof.body.issued_at = u64::MAX;
    assert!(matches!(
        fixture.verify(&proof),
        Err(KernelError::Dpop(DpopError::WindowOverflow))
    ));
    Ok(())
}
