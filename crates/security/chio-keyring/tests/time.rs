use chio_test_support::prelude::*;

use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core_types::{sha256, AuthorityRole, RoleSigner, Signer};
use chio_keyring::{
    AnchorId, ArtifactTimeAnchorBody, ArtifactTimeAnchorKind, ArtifactTimeVerifier, AuthorityId,
    KeyLogPolicy, KeyLogPolicyConfig, KeyringError, LogId, LogPosition, RecoveryPolicyId,
    SignedArtifactTimeAnchor, WitnessId, WitnessRosterId, ARTIFACT_TIME_ANCHOR_SCHEMA,
};

#[path = "support/keys.rs"]
mod support;

fn time_signer(seed: u8) -> RoleSigner {
    support::role_signer(AuthorityRole::KeyLogTimeAnchor, seed)
}

fn public_key(seed: u8) -> chio_core_types::PublicKey {
    support::keypair(seed).public_key()
}

struct FixedClock(u64);

impl chio_security_types::clock::Clock for FixedClock {
    fn read(
        &self,
    ) -> core::result::Result<
        chio_security_types::clock::ClockReading,
        chio_security_types::clock::ClockError,
    > {
        let value = self.0;
        chio_security_types::clock::Clock::read(
            &chio_security_types::clock::FixedClock::from_millis(value),
        )
    }
}

fn statement(signer: &RoleSigner) -> SignedArtifactTimeAnchor {
    SignedArtifactTimeAnchor::sign(
        ArtifactTimeAnchorBody {
            schema: ARTIFACT_TIME_ANCHOR_SCHEMA.to_string(),
            anchor_id: AnchorId::new("timestamp.service.v1").test_unwrap(),
            artifact_hash: sha256(b"artifact"),
            anchored_at: 2_500,
            anchor: ArtifactTimeAnchorKind::KeyLogCheckpoint {
                checkpoint_sequence: 4,
                checkpoint_hash: sha256(b"key-log-checkpoint"),
            },
        },
        signer,
    )
    .test_unwrap()
}

fn verifier(trusted: &RoleSigner) -> ArtifactTimeVerifier {
    KeyLogPolicy::new(KeyLogPolicyConfig {
        role: support::LOG_ROLE,
        cold_root: support::cold_root(),
        log_id: LogId::new("log.time.test").test_unwrap(),
        authority_id: AuthorityId::new("authority.time.test").test_unwrap(),
        bootstrap_key: public_key(1),
        operator_key: public_key(10),
        witness_roster_id: WitnessRosterId::new("roster.time.v1").test_unwrap(),
        witness_keys: BTreeMap::from([(
            WitnessId::new("witness.time").test_unwrap(),
            public_key(20),
        )]),
        recovery_policy_id: RecoveryPolicyId::new("recovery.time.v1").test_unwrap(),
        recovery_keys: BTreeMap::new(),
        recovery_threshold: 0,
        max_checkpoint_future_skew: 100,
    })
    .test_unwrap()
    .with_artifact_time_roots(BTreeMap::from([(
        AnchorId::new("timestamp.service.v1").test_unwrap(),
        trusted.public_key().test_unwrap(),
    )]))
    .test_unwrap()
    .artifact_time_verifier(Arc::new(FixedClock(2_600)), 50)
    .test_unwrap()
}

#[test]
fn configured_trusted_anchor_authenticates_hash_anchor_and_time() {
    let trusted = time_signer(70);
    let verifier = verifier(&trusted);
    let signed = statement(&trusted);
    let evidence = verifier.verify(&signed).test_unwrap();

    assert_eq!(evidence.artifact_hash(), sha256(b"artifact"));
    assert_eq!(evidence.anchored_at(), 2_500);
    // Checkpoint sequence 4 is first included at tree size 5.
    assert_eq!(evidence.position(), LogPosition::from_tree_size(5));
    assert_eq!(evidence.anchor(), &signed.body.anchor);
}

#[test]
fn untrusted_tampered_and_future_anchor_statements_fail_closed() {
    let trusted = time_signer(70);
    let verifier = verifier(&trusted);

    assert!(matches!(
        verifier.verify(&statement(&time_signer(71))),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));

    let mut tampered = statement(&trusted);
    tampered.body.artifact_hash = sha256(b"other-artifact");
    assert!(matches!(
        verifier.verify(&tampered),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));

    let future = SignedArtifactTimeAnchor::sign(
        ArtifactTimeAnchorBody {
            anchored_at: 2_651,
            ..statement(&trusted).body
        },
        &trusted,
    )
    .test_unwrap();
    assert!(matches!(
        verifier.verify(&future),
        Err(KeyringError::Clock(
            chio_security_types::clock::ClockError::NotYetValid
        ))
    ));
}

#[test]
fn artifact_time_root_cannot_overlap_any_independent_role() {
    let shared = support::keypair(20);
    let policy = KeyLogPolicy::new(KeyLogPolicyConfig {
        role: support::LOG_ROLE,
        cold_root: support::cold_root(),
        log_id: LogId::new("log.time.overlap").test_unwrap(),
        authority_id: AuthorityId::new("authority.time.overlap").test_unwrap(),
        bootstrap_key: public_key(1),
        operator_key: public_key(10),
        witness_roster_id: WitnessRosterId::new("roster.time.overlap").test_unwrap(),
        witness_keys: BTreeMap::from([(
            WitnessId::new("witness.shared").test_unwrap(),
            shared.public_key(),
        )]),
        recovery_policy_id: RecoveryPolicyId::new("recovery.time.overlap").test_unwrap(),
        recovery_keys: BTreeMap::new(),
        recovery_threshold: 0,
        max_checkpoint_future_skew: 100,
    })
    .test_unwrap();
    assert!(matches!(
        policy.with_artifact_time_roots(BTreeMap::from([(
            AnchorId::new("timestamp.shared").test_unwrap(),
            shared.public_key(),
        )])),
        Err(chio_keyring::KeyringError::DuplicateIdentifier)
    ));
}

#[test]
fn external_and_receipt_checkpoint_anchors_fail_to_decode() {
    let signed = statement(&time_signer(70));
    let hash = serde_json::to_value(sha256(b"old anchor kind")).test_unwrap();
    let old_kinds = [
        serde_json::json!({ "type": "external", "commitment": hash }),
        serde_json::json!({
            "type": "receipt_checkpoint",
            "checkpoint_sequence": 4,
            "checkpoint_hash": hash,
        }),
    ];

    // The key-log checkpoint kind decodes from the same envelope.
    let genuine = serde_json::to_value(&signed).test_unwrap();
    let genuine_bytes = chio_core_types::canonical_json_bytes(&genuine).test_unwrap();
    assert_eq!(
        SignedArtifactTimeAnchor::from_canonical_bytes(&genuine_bytes).test_unwrap(),
        signed
    );

    for old_kind in old_kinds {
        // Neither old kind is a kind any more: it is refused, never mapped
        // to the key-log checkpoint kind.
        let unknown = format!(
            "unknown variant `{}`",
            old_kind["type"].as_str().test_unwrap()
        );
        let refused =
            serde_json::from_value::<ArtifactTimeAnchorKind>(old_kind.clone()).test_unwrap_err();
        assert!(refused.to_string().starts_with(&unknown), "{refused}");

        let mut body = serde_json::to_value(&signed.body).test_unwrap();
        body["anchor"] = old_kind.clone();
        let refused = serde_json::from_value::<ArtifactTimeAnchorBody>(body).test_unwrap_err();
        assert!(refused.to_string().starts_with(&unknown), "{refused}");

        let mut envelope = genuine.clone();
        envelope["body"]["anchor"] = old_kind;
        let bytes = chio_core_types::canonical_json_bytes(&envelope).test_unwrap();
        assert!(matches!(
            SignedArtifactTimeAnchor::from_canonical_bytes(&bytes),
            Err(KeyringError::UntrustedInput(
                chio_core_types::canonical::UntrustedJsonError::Decode(_)
            ))
        ));
    }
}
