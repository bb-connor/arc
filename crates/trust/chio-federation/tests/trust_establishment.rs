//! Kernel trust establishment / mTLS handshake tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chio_core_types::capability::features::{
    CapabilityNegotiation, AGGREGATE_INVOCATION_BUDGET, CUMULATIVE_APPROVAL_BUDGET,
};
use chio_core_types::crypto::{
    sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole, DisjointRoleKeys, Keypair, PublicKey,
    RoleSigner, Signer, SigningMessage, SigningOutcome,
};
use chio_federation::{
    trust_establishment::ConformanceEvidence, trust_establishment::ConformanceTier,
    trust_establishment::KernelTrustExchange, trust_establishment::KernelTrustExchangeConfig,
    trust_establishment::LadderManifestRef, trust_establishment::PeerHandshakeEnvelope,
    trust_establishment::PeerHandshakeError, trust_establishment::QuorumPolicy,
    trust_establishment::DEFAULT_HANDSHAKE_MAX_SKEW_SECS,
    trust_establishment::FEDERATION_HANDSHAKE_SCHEMA,
};

/// `key` pinned under `role`.
fn pins(role: AuthorityRole, key: PublicKey) -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([(role, key)]).unwrap()
}

#[test]
fn handshake_verifies_only_under_its_pinned_federation_identity() {
    let signer = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let envelope =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce-pin", now, &signer)
            .unwrap();
    envelope
        .verify(&pins(
            AuthorityRole::FederationIdentity,
            signer.public_key(),
        ))
        .unwrap();
    let unresolved = || PeerHandshakeError::UnresolvedSigner {
        role: AuthorityRole::FederationIdentity,
    };
    // Self-signed under a key nobody pinned.
    assert_eq!(
        envelope.verify(&pins(
            AuthorityRole::FederationIdentity,
            Keypair::generate().public_key()
        )),
        Err(unresolved())
    );
    // The same key pinned under another role.
    assert_eq!(
        envelope.verify(&pins(AuthorityRole::Capability, signer.public_key())),
        Err(unresolved())
    );
}

#[test]
fn handshake_succeeds_and_pins_both_sides() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;

    let exchange_a = KernelTrustExchange::new("kernel.org-a", kp_a.clone())
        .with_trusted_peer("kernel.org-b", kp_b.public_key());
    let exchange_b = KernelTrustExchange::new("kernel.org-b", kp_b.clone())
        .with_trusted_peer("kernel.org-a", kp_a.public_key());

    // Each side builds its own signed envelope.
    let envelope_a = exchange_a
        .local_envelope("kernel.org-b", "nonce-a", now)
        .unwrap();
    let envelope_b = exchange_b
        .local_envelope("kernel.org-a", "nonce-b", now)
        .unwrap();

    // Each side verifies and pins the remote.
    let peer_b = exchange_a
        .accept_envelope(&envelope_b, "kernel.org-b", now)
        .unwrap();
    let peer_a = exchange_b
        .accept_envelope(&envelope_a, "kernel.org-a", now)
        .unwrap();

    assert_eq!(peer_b.kernel_id, "kernel.org-b");
    assert_eq!(peer_a.kernel_id, "kernel.org-a");
    assert_eq!(peer_b.conformance_tier, ConformanceTier::Bronze);
    assert_eq!(peer_a.conformance_tier, ConformanceTier::Bronze);
    assert!(peer_b.rotation_due > now);
    assert!(peer_a.rotation_due > now);

    // Resolve while fresh succeeds.
    let resolved = exchange_a.resolve("kernel.org-b", now + 60).unwrap();
    assert_eq!(resolved.public_key.id(), kp_b.public_key().id());
}

struct CountingSigner {
    initial: Keypair,
    signing: Keypair,
    calls: AtomicUsize,
}

impl Signer for CountingSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        if self.calls.load(Ordering::SeqCst) == 0 {
            Ok(self.initial.public_key())
        } else {
            Ok(self.signing.public_key())
        }
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Signer::sign(&self.signing, message)
    }
}

#[test]
fn handshake_requires_federation_identity() -> Result<(), Box<dyn std::error::Error>> {
    let key = Keypair::generate();
    let pinned = key.public_key();
    let inner = Arc::new(CountingSigner {
        initial: key.clone(),
        signing: key,
        calls: AtomicUsize::new(0),
    });
    let wrong = RoleSigner::new(AuthorityRole::ClusterPeer, inner.clone());
    let identity = RoleSigner::new(AuthorityRole::FederationIdentity, inner.clone());
    let sign = |signer: &RoleSigner| {
        PeerHandshakeEnvelope::sign_with_backend(
            "kernel.org-b",
            "kernel.org-a",
            "nonce-role",
            1_800_000_000,
            ConformanceTier::Bronze,
            signer,
        )
    };

    let refused = chio_core_types::Error::RoleRefusedSchema {
        role: AuthorityRole::ClusterPeer,
    };
    assert_eq!(
        sign(&wrong),
        Err(PeerHandshakeError::SigningFailed(refused.to_string()))
    );
    assert_eq!(inner.calls.load(Ordering::SeqCst), 0);
    let envelope = sign(&identity)?;
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(envelope.declared_public_key, pinned);
    let body = envelope.challenge.signing_body()?;
    verify_wrapped_bytes(
        &pinned,
        FEDERATION_HANDSHAKE_SCHEMA,
        &body,
        &envelope.signature,
    )?;
    assert!(matches!(
        sign_wrapped_bytes(&wrong, FEDERATION_HANDSHAKE_SCHEMA, &body),
        Err(chio_core_types::Error::RoleRefusedSchema {
            role: AuthorityRole::ClusterPeer
        })
    ));
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn handshake_refuses_a_key_change_during_signing() -> Result<(), Box<dyn std::error::Error>> {
    let inner = Arc::new(CountingSigner {
        initial: Keypair::generate(),
        signing: Keypair::generate(),
        calls: AtomicUsize::new(0),
    });
    let signer = RoleSigner::new(AuthorityRole::FederationIdentity, inner.clone());
    let initial = signer.public_key()?;
    assert_ne!(initial, inner.signing.public_key());
    let sign = || {
        PeerHandshakeEnvelope::sign_with_backend(
            "kernel.org-b",
            "kernel.org-a",
            "nonce-rotation",
            1_800_000_000,
            ConformanceTier::Bronze,
            &signer,
        )
    };

    // The first signature is valid for the new key. The handshake began
    // under the old key and must refuse the change.
    assert_eq!(
        sign(),
        Err(PeerHandshakeError::SigningFailed(
            chio_core_types::Error::SignerKeyMismatch.to_string()
        ))
    );
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    let rotated = inner.signing.public_key();
    assert_eq!(signer.public_key()?, rotated);
    let stable = sign()?;
    assert_eq!(stable.declared_public_key, rotated);
    verify_wrapped_bytes(
        &rotated,
        FEDERATION_HANDSHAKE_SCHEMA,
        &stable.challenge.signing_body()?,
        &stable.signature,
    )?;
    Ok(())
}

#[test]
fn changed_handshake_tier_cannot_upgrade_a_pinned_peer() -> Result<(), PeerHandshakeError> {
    let remote = Keypair::generate();
    let pinned = remote.public_key();
    let exchange = KernelTrustExchange::new("kernel.org-a", Keypair::generate())
        .with_trusted_peer("kernel.org-b", pinned.clone());
    let now = 1_800_000_000;
    let signer = RoleSigner::new(AuthorityRole::FederationIdentity, Arc::new(remote));
    let mut envelope = PeerHandshakeEnvelope::sign_with_backend(
        "kernel.org-b",
        "kernel.org-a",
        "nonce-tier",
        now,
        ConformanceTier::Bronze,
        &signer,
    )?;
    let accepted = exchange.accept_envelope(&envelope, "kernel.org-b", now)?;
    assert_eq!(accepted.public_key, pinned);
    assert_eq!(accepted.conformance_tier, ConformanceTier::Bronze);

    envelope.challenge.conformance_tier = ConformanceTier::Gold;
    assert_eq!(
        exchange.accept_envelope(&envelope, "kernel.org-b", now + 1),
        Err(PeerHandshakeError::InvalidSignature)
    );
    assert_eq!(exchange.resolve("kernel.org-b", now + 1)?, accepted);
    Ok(())
}

#[test]
fn valid_handshake_from_a_different_key_cannot_establish_a_pin() -> Result<(), PeerHandshakeError> {
    let exchange = KernelTrustExchange::new("kernel.org-a", Keypair::generate())
        .with_trusted_peer("kernel.org-b", Keypair::generate().public_key());
    let now = 1_800_000_000;
    let foreign = Keypair::generate();
    let envelope = PeerHandshakeEnvelope::sign(
        "kernel.org-b",
        "kernel.org-a",
        "nonce-foreign",
        now,
        &foreign,
    )?;
    envelope.verify(&pins(
        AuthorityRole::FederationIdentity,
        foreign.public_key(),
    ))?;
    assert!(matches!(
        exchange.accept_envelope(&envelope, "kernel.org-b", now),
        Err(PeerHandshakeError::UnexpectedPeerKey { .. })
    ));
    assert_eq!(
        exchange.resolve("kernel.org-b", now),
        Err(PeerHandshakeError::PeerNotPinned("kernel.org-b".into()))
    );
    Ok(())
}

#[test]
fn default_handshake_signs_capabilities_and_tier() {
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;

    let envelope =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce-b", now, &kp_b).unwrap();
    let challenge = serde_json::to_value(&envelope.challenge).unwrap();

    assert!(challenge.get("capabilities").is_some());
    assert_eq!(challenge["conformanceTier"], "bronze");
    assert!(challenge.get("ladderManifestRef").is_none());
    envelope
        .verify(&pins(AuthorityRole::FederationIdentity, kp_b.public_key()))
        .unwrap();
}

#[test]
fn ladder_manifest_ref_is_signed_and_pinned_when_requested() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let ladder_ref = LadderManifestRef {
        manifest_id: "ladder:payments:v1".to_string(),
        sha256: "a".repeat(64),
        issued_at_unix_ms: now * 1000,
        expires_at_unix_ms: (now + 3_600) * 1000,
    };

    let kp_b_key = kp_b.public_key();
    let exchange_a = KernelTrustExchange::new("kernel.org-a", kp_a)
        .with_trusted_peer("kernel.org-b", kp_b_key.clone());
    let exchange_b =
        KernelTrustExchange::new("kernel.org-b", kp_b).with_ladder_manifest_ref(ladder_ref.clone());

    let envelope_b = exchange_b
        .local_envelope("kernel.org-a", "nonce-ladder", now)
        .unwrap();
    assert_eq!(
        envelope_b.challenge.ladder_manifest_ref.as_ref(),
        Some(&ladder_ref)
    );
    envelope_b
        .verify(&pins(AuthorityRole::FederationIdentity, kp_b_key.clone()))
        .unwrap();

    let peer_b = exchange_a
        .accept_envelope(&envelope_b, "kernel.org-b", now)
        .unwrap();
    assert_eq!(peer_b.ladder_manifest_ref.as_ref(), Some(&ladder_ref));
}

#[test]
fn explicit_t1_capabilities_are_signed_when_requested() {
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;

    let envelope = PeerHandshakeEnvelope::sign_with_capabilities(
        "kernel.org-b",
        "kernel.org-a",
        "nonce-b",
        now,
        &kp_b,
        CapabilityNegotiation::t1_default(),
    )
    .unwrap();
    let challenge = serde_json::to_value(&envelope.challenge).unwrap();

    assert!(challenge.get("capabilities").is_some());
    envelope
        .verify(&pins(AuthorityRole::FederationIdentity, kp_b.public_key()))
        .unwrap();
}

fn assert_feature_negotiation(
    feature: &str,
    nonce: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let mut enabled = CapabilityNegotiation::v1_default();
    enabled.features.insert(feature.to_string(), true);
    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a)
        .with_trusted_peer("kernel.org-b", kp_b.public_key())
        .with_capabilities(enabled.clone());

    let enabled_envelope = PeerHandshakeEnvelope::sign_with_capabilities(
        "kernel.org-b",
        "kernel.org-a",
        &format!("nonce-{nonce}-enabled"),
        now,
        &kp_b,
        enabled,
    )?;
    let enabled_peer = exchange.accept_envelope(&enabled_envelope, "kernel.org-b", now)?;
    assert!(enabled_peer.capabilities.supports(feature));

    let missing_envelope = PeerHandshakeEnvelope::sign_with_capabilities(
        "kernel.org-b",
        "kernel.org-a",
        &format!("nonce-{nonce}-missing"),
        now,
        &kp_b,
        CapabilityNegotiation::v1_default(),
    )?;
    let missing_peer = exchange.accept_envelope(&missing_envelope, "kernel.org-b", now)?;
    assert!(!missing_peer.capabilities.supports(feature));

    let mut disabled = CapabilityNegotiation::v1_default();
    disabled.features.insert(feature.to_string(), false);
    let disabled_envelope = PeerHandshakeEnvelope::sign_with_capabilities(
        "kernel.org-b",
        "kernel.org-a",
        &format!("nonce-{nonce}-disabled"),
        now,
        &kp_b,
        disabled,
    )?;
    let disabled_peer = exchange.accept_envelope(&disabled_envelope, "kernel.org-b", now)?;
    assert!(!disabled_peer.capabilities.supports(feature));
    Ok(())
}

#[test]
fn aggregate_budget_negotiation_requires_both_peers() -> Result<(), Box<dyn std::error::Error>> {
    assert_feature_negotiation(AGGREGATE_INVOCATION_BUDGET, "aggregate")
}

#[test]
fn cumulative_approval_negotiation_requires_both_peers() -> Result<(), Box<dyn std::error::Error>> {
    assert_feature_negotiation(CUMULATIVE_APPROVAL_BUDGET, "cumulative")
}

#[test]
fn stale_peer_is_rejected_fail_closed() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;

    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a.clone())
        .with_config(KernelTrustExchangeConfig {
            rotation_window_secs: 3_600,
            max_handshake_skew_secs: DEFAULT_HANDSHAKE_MAX_SKEW_SECS,
        })
        .with_trusted_peer("kernel.org-b", kp_b.public_key());
    let envelope_b =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce-b", now, &kp_b).unwrap();
    exchange
        .accept_envelope(&envelope_b, "kernel.org-b", now)
        .unwrap();

    // Just past the rotation window the peer is considered stale.
    let future = now + 3_600 + 1;
    let err = exchange
        .resolve("kernel.org-b", future)
        .expect_err("stale peer must be rejected");
    assert!(matches!(err, PeerHandshakeError::PeerStale(_)));
}

#[test]
fn freshness_rotation_reissues_pin() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;

    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a.clone())
        .with_config(KernelTrustExchangeConfig {
            rotation_window_secs: 3_600,
            max_handshake_skew_secs: DEFAULT_HANDSHAKE_MAX_SKEW_SECS,
        })
        .with_trusted_peer("kernel.org-b", kp_b.public_key());

    let envelope_b1 =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce-1", now, &kp_b).unwrap();
    let peer1 = exchange
        .accept_envelope(&envelope_b1, "kernel.org-b", now)
        .unwrap();

    // After expiry, re-running the handshake re-pins the peer with a
    // later rotation_due.
    let later = now + 3_600 + 10;
    let envelope_b2 =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce-2", later, &kp_b)
            .unwrap();
    let peer2 = exchange
        .accept_envelope(&envelope_b2, "kernel.org-b", later)
        .unwrap();

    assert!(peer2.rotation_due > peer1.rotation_due);
    assert!(peer2.is_fresh(later + 60));
    // Resolve at `later` succeeds again.
    exchange.resolve("kernel.org-b", later + 60).unwrap();
}

#[test]
fn accept_rejects_clock_skew() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a.clone())
        .with_trusted_peer("kernel.org-b", kp_b.public_key());

    let skewed_ts = now + DEFAULT_HANDSHAKE_MAX_SKEW_SECS + 60;
    let envelope_b = PeerHandshakeEnvelope::sign(
        "kernel.org-b",
        "kernel.org-a",
        "nonce-skew",
        skewed_ts,
        &kp_b,
    )
    .unwrap();
    let err = exchange
        .accept_envelope(&envelope_b, "kernel.org-b", now)
        .expect_err("skewed envelope must be rejected");
    assert!(matches!(err, PeerHandshakeError::ClockSkewExceeded { .. }));
}

#[test]
fn accept_rejects_wrong_addressee() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a.clone())
        .with_trusted_peer("kernel.org-b", kp_b.public_key());

    // Envelope addressed to someone else.
    let envelope_b =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-c", "nonce-x", now, &kp_b).unwrap();
    let err = exchange
        .accept_envelope(&envelope_b, "kernel.org-b", now)
        .expect_err("misaddressed envelope must be rejected");
    assert!(matches!(err, PeerHandshakeError::AddressMismatch { .. }));
}

#[test]
fn accept_rejects_tampered_signature() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let kp_c = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a.clone())
        .with_trusted_peer("kernel.org-b", kp_b.public_key());

    // Sign with kp_b but declare kp_c's public key.
    let mut envelope =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce", now, &kp_b).unwrap();
    envelope.declared_public_key = kp_c.public_key();

    let err = exchange
        .accept_envelope(&envelope, "kernel.org-b", now)
        .expect_err("mismatched public-key / signature must be rejected");
    assert!(matches!(err, PeerHandshakeError::InvalidSignature));
}

#[test]
fn resolve_unknown_peer_fails_closed() {
    let kp_a = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a);
    let err = exchange
        .resolve("kernel.org-b", now)
        .expect_err("unknown peer must be rejected");
    assert!(matches!(err, PeerHandshakeError::PeerNotPinned(_)));
}

#[test]
fn accept_rejects_untrusted_first_contact() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a);

    let envelope_b =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce-b", now, &kp_b).unwrap();
    let err = exchange
        .accept_envelope(&envelope_b, "kernel.org-b", now)
        .expect_err("untrusted first contact must be rejected");
    assert!(matches!(err, PeerHandshakeError::MissingTrustAnchor(_)));
}

#[test]
fn conformance_tier_is_signed_and_pinned_at_handshake() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let policy = QuorumPolicy {
        min_tier: ConformanceTier::Silver,
    };

    let exchange_a = KernelTrustExchange::new("kernel.org-a", kp_a.clone())
        .with_trusted_peer("kernel.org-b", kp_b.public_key());
    let exchange_b = KernelTrustExchange::new("kernel.org-b", kp_b)
        .with_conformance_tier(ConformanceTier::Silver);

    let envelope_b = exchange_b
        .local_envelope("kernel.org-a", "nonce-tier", now)
        .unwrap();
    assert_eq!(
        envelope_b.challenge.conformance_tier,
        ConformanceTier::Silver
    );

    let peer_b = exchange_a
        .accept_envelope_with_policy(&envelope_b, "kernel.org-b", now, &policy)
        .unwrap();
    assert_eq!(peer_b.conformance_tier, ConformanceTier::Silver);
}

#[test]
fn quorum_policy_rejects_peer_below_min_tier() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let policy = QuorumPolicy {
        min_tier: ConformanceTier::Silver,
    };

    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a)
        .with_trusted_peer("kernel.org-b", kp_b.public_key());
    let envelope_b =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce-b", now, &kp_b).unwrap();

    let err = exchange
        .accept_envelope_with_policy(&envelope_b, "kernel.org-b", now, &policy)
        .expect_err("bronze peer must not satisfy silver policy");
    assert!(matches!(
        err,
        PeerHandshakeError::ConformanceTierBelowMinimum {
            actual: ConformanceTier::Bronze,
            minimum: ConformanceTier::Silver,
            ..
        }
    ));
}

#[test]
fn untrusted_peer_cannot_probe_quorum_tier_floor() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let now: u64 = 1_800_000_000;
    let policy = QuorumPolicy {
        min_tier: ConformanceTier::Silver,
    };

    let exchange = KernelTrustExchange::new("kernel.org-a", kp_a);
    let envelope_b =
        PeerHandshakeEnvelope::sign("kernel.org-b", "kernel.org-a", "nonce-b", now, &kp_b).unwrap();

    let err = exchange
        .accept_envelope_with_policy(&envelope_b, "kernel.org-b", now, &policy)
        .expect_err("untrusted first contact must not reveal tier floor");
    assert!(matches!(err, PeerHandshakeError::MissingTrustAnchor(_)));
}

#[test]
fn conformance_evidence_derives_tiers_from_thresholds() {
    let bronze = ConformanceEvidence {
        threat_coverage_bps: 8_999,
        mutation_kill_bps: 10_000,
        kani_trust_boundary_crates: 8,
    };
    assert_eq!(bronze.derive_tier().unwrap(), ConformanceTier::Bronze);

    let silver = ConformanceEvidence {
        threat_coverage_bps: 9_000,
        mutation_kill_bps: 6_500,
        kani_trust_boundary_crates: 4,
    };
    assert_eq!(silver.derive_tier().unwrap(), ConformanceTier::Silver);

    let gold = ConformanceEvidence {
        threat_coverage_bps: 10_000,
        mutation_kill_bps: 8_000,
        kani_trust_boundary_crates: 8,
    };
    assert_eq!(gold.derive_tier().unwrap(), ConformanceTier::Gold);
}

#[test]
fn conformance_evidence_rejects_impossible_percentages() {
    let invalid = ConformanceEvidence {
        threat_coverage_bps: 10_001,
        mutation_kill_bps: 0,
        kani_trust_boundary_crates: 0,
    };
    assert!(matches!(
        invalid.derive_tier(),
        Err(PeerHandshakeError::InvalidConformanceEvidence(_))
    ));
}
