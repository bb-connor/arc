use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chio_core::crypto::{sign_wrapped, Keypair, SigningMessage, SigningOutcome};
use sha2::{Digest, Sha256};

use super::*;
use crate::authority::{lifecycle::AuthorityKeyLifecycle, AuthorityTrustedKeySnapshot};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    anchor: AuthorityReplicationAnchor,
    issuer: Keypair,
    successor: Keypair,
    offline: Keypair,
    policy: DisjointRoleKeys,
}

fn signer(role: AuthorityRole, key: &Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let issuer = Keypair::from_seed(&[31; 32]);
        let successor = Keypair::from_seed(&[32; 32]);
        let offline = Keypair::from_seed(&[33; 32]);
        let key_id = issuer.public_key().id();
        let mut anchor = AuthorityReplicationAnchor::new(
            "authority-role-tests".into(),
            AuthoritySnapshot {
                key_id,
                generation: 1,
                rotated_at: 100,
                trusted_keys: vec![AuthorityTrustedKeySnapshot {
                    key_id,
                    generation: 1,
                    activated_at: 100,
                    lifecycle: AuthorityKeyLifecycle::Active,
                }],
            },
        )?;
        anchor.recovery_key_id = Some(offline.public_key().id());
        let policy = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, issuer.public_key()),
            (AuthorityRole::Capability, successor.public_key()),
            (AuthorityRole::AuthorityRecovery, offline.public_key()),
        ])?;
        Ok(Self {
            anchor,
            issuer,
            successor,
            offline,
            policy,
        })
    }

    fn rotation(&self) -> TestResult<SignedAuthorityTransition> {
        Ok(SignedAuthorityTransition::sign(
            &self.anchor,
            &self.anchor.snapshot,
            &self.anchor.commitment()?,
            &self.successor.public_key(),
            110,
            &signer(AuthorityRole::Capability, &self.issuer),
            &self.policy,
        )?)
    }

    fn envelope(&self) -> TestResult<SignedAuthoritySnapshot> {
        Ok(SignedAuthoritySnapshot::sign(
            &self.anchor,
            vec![self.rotation()?],
            120,
            &signer(AuthorityRole::Capability, &self.successor),
            &self.policy,
        )?)
    }

    // Construct incoming evidence directly so the verifier is exercised
    // independently of the producer's unconditional recovery refusal.
    fn recovery_body(&self) -> TestResult<AuthorityTransitionBody> {
        let change = AuthorityLifecycleChange::Recover;
        let next = apply_lifecycle_change(
            &self.anchor.snapshot,
            &change,
            self.successor.public_key().id(),
            110,
        )?;
        Ok(AuthorityTransitionBody {
            schema: RECOVERY_SCHEMA.into(),
            stream_id: self.anchor.stream_id.clone(),
            anchor_digest: self.anchor.commitment()?,
            previous_commitment: self.anchor.commitment()?,
            generation: next.generation,
            key_id: next.key_id,
            signer: self.offline.public_key().id(),
            rotated_at: 110,
            issuer_set_digest: digest(&next.trusted_keys)?,
            change,
        })
    }

    fn expect_refusal(&self, transition: SignedAuthorityTransition, reason: &str) {
        assert!(matches!(
            verify_authority_chain(&self.anchor, &[transition], &self.policy),
            Err(AuthorityStoreError::Fence(message)) if message == reason
        ));
    }
}

fn incoming(
    body: AuthorityTransitionBody,
    role: AuthorityRole,
    key: &Keypair,
) -> TestResult<SignedAuthorityTransition> {
    let (outcome, _) = sign_wrapped(&signer(role, key), &body.schema, &body)?;
    Ok(SignedAuthorityTransition {
        body,
        signature: outcome.signature,
    })
}

#[test]
fn capability_key_cannot_sign_authority_recovery() -> TestResult {
    let f = Fixture::new()?;
    let body = f.recovery_body()?;
    assert!(sign_wrapped(
        &signer(AuthorityRole::Capability, &f.issuer),
        RECOVERY_SCHEMA,
        &body,
    )
    .is_err());
    assert!(SignedAuthorityTransition::sign(
        &f.anchor,
        &f.anchor.snapshot,
        &f.anchor.commitment()?,
        &f.successor.public_key(),
        110,
        &signer(AuthorityRole::AuthorityRecovery, &f.offline),
        &f.policy,
    )
    .is_err());
    Ok(())
}

#[test]
fn recovery_signing_refuses_before_backend_access() -> TestResult {
    struct Probe(AtomicUsize);
    impl Signer for Probe {
        fn public_key(&self) -> chio_core::error::Result<PublicKey> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(chio_core::error::Error::SignerKeyMismatch)
        }
        fn sign(&self, _: SigningMessage<'_>) -> chio_core::error::Result<SigningOutcome> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(chio_core::error::Error::SignerKeyMismatch)
        }
    }
    let f = Fixture::new()?;
    let probe = Arc::new(Probe(AtomicUsize::new(0)));
    let offline = RoleSigner::new(AuthorityRole::AuthorityRecovery, probe.clone());
    assert!(matches!(
        SignedAuthorityTransition::sign_change(
            &f.anchor,
            &f.anchor.snapshot,
            &f.anchor.commitment()?,
            AuthorityLifecycleChange::Recover,
            &f.successor.public_key(),
            110,
            &offline,
            &f.policy,
        ),
        Err(AuthorityStoreError::Fence(message)) if message == RECOVERY_PENDING
    ));
    assert_eq!(probe.0.load(Ordering::Relaxed), 0);
    Ok(())
}

#[test]
fn lifecycle_schema_refuses_recover_transition() -> TestResult {
    let f = Fixture::new()?;
    let mut recovery = f.recovery_body()?;
    recovery.schema = TRANSITION_SCHEMA.into();
    recovery.signer = f.issuer.public_key().id();
    f.expect_refusal(
        incoming(recovery, AuthorityRole::Capability, &f.issuer)?,
        "authority transition predecessor or domain mismatch",
    );
    let mut rotation = f.rotation()?.body;
    rotation.schema = RECOVERY_SCHEMA.into();
    rotation.signer = f.offline.public_key().id();
    f.expect_refusal(
        incoming(rotation, AuthorityRole::AuthorityRecovery, &f.offline)?,
        "authority transition predecessor or domain mismatch",
    );
    Ok(())
}

#[test]
fn recover_signed_by_previous_head_is_refused() -> TestResult {
    let f = Fixture::new()?;
    for wrong in [&f.issuer, &f.successor, &Keypair::from_seed(&[34; 32])] {
        f.expect_refusal(
            incoming(f.recovery_body()?, AuthorityRole::AuthorityRecovery, wrong)?,
            "authority transition signature invalid",
        );
    }
    Ok(())
}

#[test]
fn authority_recovery_resolver_is_exclusive() -> TestResult {
    let mut f = Fixture::new()?;
    let proof = incoming(
        f.recovery_body()?,
        AuthorityRole::AuthorityRecovery,
        &f.offline,
    )?;
    let root = f.offline.public_key();
    f.policy.verify_single_role(
        AuthorityRole::AuthorityRecovery,
        &root,
        RECOVERY_SCHEMA,
        &proof.body,
        &proof.signature,
    )?;
    for role in [
        AuthorityRole::Capability,
        AuthorityRole::FlowRecovery,
        AuthorityRole::KeyLogRecovery,
        AuthorityRole::SemanticRootRecovery,
    ] {
        let wrong = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, f.issuer.public_key()),
            (AuthorityRole::Capability, f.successor.public_key()),
            (role, root.clone()),
        ])?;
        assert!(matches!(
            verify_authority_chain(&f.anchor, std::slice::from_ref(&proof), &wrong),
            Err(AuthorityStoreError::Fence(message))
                if message == "authority key is not enrolled for the required role"
        ));
        let duplicate = [
            (role, root.clone()),
            (AuthorityRole::AuthorityRecovery, root.clone()),
        ];
        assert!(DisjointRoleKeys::from_pins(duplicate.clone()).is_err());
        assert!(f.policy.reload(duplicate).is_err());
    }
    f.expect_refusal(proof, RECOVERY_PENDING);
    Ok(())
}

fn domain_hash(domain: &[u8], body: &impl Serialize) -> TestResult<String> {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(CanonicalBytes::from_serializable(body)?.as_bytes());
    Ok(format!("{:x}", hash.finalize()))
}

#[test]
fn authority_transition_commitment_is_body_only() -> TestResult {
    let f = Fixture::new()?;
    let first = f.rotation()?;
    let second = f.rotation()?;
    let (_, commitment) =
        verify_authority_chain(&f.anchor, std::slice::from_ref(&first), &f.policy)?;
    assert_eq!(first.body, second.body);
    assert_ne!(first.signature, second.signature);
    assert_eq!(commitment, second.commitment()?);
    assert_eq!(
        commitment,
        domain_hash(b"chio.authority-transition-commitment.v2\0", &first.body)?
    );
    verify_authority_chain(&f.anchor, &[second], &f.policy)?;

    let mut forged = first.clone();
    forged.signature =
        incoming(first.body.clone(), AuthorityRole::Capability, &f.successor)?.signature;
    assert_eq!(forged.commitment()?, commitment);
    f.expect_refusal(forged, "authority transition signature invalid");

    let mut fork = first.body;
    fork.previous_commitment = "0".repeat(64);
    let fork = incoming(fork, AuthorityRole::Capability, &f.issuer)?;
    assert_ne!(fork.commitment()?, commitment);
    f.expect_refusal(fork, "authority transition predecessor or domain mismatch");
    Ok(())
}

#[test]
fn authority_envelope_digest_is_body_only() -> TestResult {
    let f = Fixture::new()?;
    let mut first = f.envelope()?;
    let second = f.envelope()?;
    let anchor = f.anchor.commitment()?;
    let proof = first.verify(&f.anchor, &f.anchor.snapshot, &anchor, 120, &f.policy)?;
    let again = second.verify(&f.anchor, &f.anchor.snapshot, &anchor, 120, &f.policy)?;
    assert_ne!(proof.signature, again.signature);
    assert_ne!(proof.transitions, again.transitions);
    assert_eq!(proof.chain_commitment, again.chain_commitment);
    let identity = first.envelope_digest()?;
    assert_eq!(identity, second.envelope_digest()?);
    assert_eq!(
        identity,
        domain_hash(
            b"chio.authority-envelope-digest.v2\0",
            &(
                &proof.anchor_digest,
                &proof.chain_commitment,
                proof.issued_at,
                proof.expires_at,
                &first.snapshot,
            )
        )?
    );
    second.verify(
        &f.anchor,
        &first.snapshot,
        &proof.chain_commitment,
        120,
        &f.policy,
    )?;
    assert!(second
        .verify(&f.anchor, &first.snapshot, &anchor, 120, &f.policy)
        .is_err());

    let changed = SignedAuthoritySnapshot::sign(
        &f.anchor,
        vec![f.rotation()?],
        121,
        &signer(AuthorityRole::Capability, &f.successor),
        &f.policy,
    )?;
    assert_ne!(identity, changed.envelope_digest()?);
    first.proof.as_mut().ok_or("missing proof")?.signature =
        changed.proof.ok_or("missing changed proof")?.signature;
    assert_eq!(identity, first.envelope_digest()?);
    assert!(matches!(
        first.verify(&f.anchor, &f.anchor.snapshot, &anchor, 120, &f.policy),
        Err(AuthorityStoreError::Fence(message)) if message == "authority envelope signature invalid"
    ));
    Ok(())
}

#[test]
fn ordinary_authority_signing_requires_the_current_enrolled_key() -> TestResult {
    let f = Fixture::new()?;
    let stale = signer(AuthorityRole::Capability, &f.issuer);
    let wrong_role = signer(AuthorityRole::AuthorityRecovery, &f.successor);
    for invalid in [&stale, &wrong_role] {
        assert!(SignedAuthoritySnapshot::sign(
            &f.anchor,
            vec![f.rotation()?],
            120,
            invalid,
            &f.policy
        )
        .is_err());
    }
    let other = Keypair::from_seed(&[35; 32]).public_key();
    for successor in [other, f.offline.public_key()] {
        assert!(SignedAuthorityTransition::sign(
            &f.anchor,
            &f.anchor.snapshot,
            &f.anchor.commitment()?,
            &successor,
            110,
            &stale,
            &f.policy,
        )
        .is_err());
    }
    Ok(())
}

#[test]
fn a_valid_signature_cannot_claim_a_different_signer() -> TestResult {
    let f = Fixture::new()?;
    let mut body = f.rotation()?.body;
    body.signer = f.successor.public_key().id();
    f.expect_refusal(
        incoming(body, AuthorityRole::Capability, &f.issuer)?,
        "authority transition predecessor or domain mismatch",
    );

    let mut envelope = f.envelope()?;
    let identity = envelope.envelope_digest()?;
    let proof = envelope.proof.as_mut().ok_or("missing proof")?;
    proof.signer = f.issuer.public_key().id();
    let body = EnvelopeBody {
        schema: &proof.schema,
        signer: proof.signer,
        stream_id: &proof.stream_id,
        anchor_digest: &proof.anchor_digest,
        chain_commitment: &proof.chain_commitment,
        issued_at: proof.issued_at,
        expires_at: proof.expires_at,
        snapshot: &envelope.snapshot,
    };
    let (outcome, _) = sign_wrapped(
        &signer(AuthorityRole::Capability, &f.successor),
        ENVELOPE_SCHEMA,
        &body,
    )?;
    proof.signature = outcome.signature;
    assert_eq!(identity, envelope.envelope_digest()?);
    assert!(matches!(
        envelope.verify(&f.anchor, &f.anchor.snapshot, &f.anchor.commitment()?,120,&f.policy),
        Err(AuthorityStoreError::Fence(message)) if message == "authority snapshot differs from authenticated chain"
    ));
    Ok(())
}

#[test]
fn legacy_key_fields_cannot_hide_beside_typed_ids() -> TestResult {
    let f = Fixture::new()?;
    let envelope = f.envelope()?;
    let mut wire = serde_json::to_value(&envelope)?;
    assert_eq!(
        serde_json::from_value::<SignedAuthoritySnapshot>(wire.clone())?,
        envelope
    );
    assert!(wire
        .as_object_mut()
        .ok_or("missing envelope")?
        .insert(
            "publicKeyHex".into(),
            serde_json::Value::String(f.issuer.public_key().to_text()),
        )
        .is_none());
    assert!(serde_json::from_value::<SignedAuthoritySnapshot>(wire).is_err());
    let mut transition = serde_json::to_value(f.rotation()?.body)?;
    assert!(transition
        .as_object_mut()
        .ok_or("missing transition")?
        .remove("signer")
        .is_some());
    assert!(serde_json::from_value::<AuthorityTransitionBody>(transition).is_err());
    Ok(())
}
