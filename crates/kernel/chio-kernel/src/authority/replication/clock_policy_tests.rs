use super::{
    refused, verify_authority_chain, AuthorityEnvelopeClockPolicy, AuthorityReplicationAnchor,
    EnvelopeBody, SignedAuthoritySnapshot, SignedAuthorityTransition,
};
use crate::authority::{AuthoritySnapshot, AuthorityStoreError, AuthorityTrustedKeySnapshot};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use std::sync::Arc;

const ISSUER: u8 = 42;
const SUCCESSOR: u8 = 44;

fn pin(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

fn issuer_signer() -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Capability,
        Arc::new(Keypair::from_seed(&[ISSUER; 32])),
    )
}

fn envelope() -> Result<
    (
        SignedAuthoritySnapshot,
        AuthorityReplicationAnchor,
        DisjointRoleKeys,
    ),
    AuthorityStoreError,
> {
    // Pin both generations independently of the signer and the replicated state.
    let issuer = pin(ISSUER);
    let key_id = issuer.id();
    let pins = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, issuer),
        (AuthorityRole::Capability, pin(SUCCESSOR)),
    ])?;
    let anchor = AuthorityReplicationAnchor::new(
        "clock-policy".into(),
        AuthoritySnapshot {
            key_id,
            generation: 1,
            rotated_at: 100,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id,
                generation: 1,
                activated_at: 100,
                lifecycle: super::super::lifecycle::AuthorityKeyLifecycle::Active,
            }],
        },
    )?;
    let signed = SignedAuthoritySnapshot::sign(&anchor, vec![], 101, &issuer_signer(), &pins)?;
    let proof = signed.verify(&anchor, &anchor.snapshot, &anchor.commitment()?, 101, &pins)?;
    assert_eq!(proof.signer, key_id);
    Ok((signed, anchor, pins))
}

#[test]
fn final_f11_future_skew_and_exclusive_expiry_have_independent_boundaries(
) -> Result<(), AuthorityStoreError> {
    let (signed, anchor, pins) = envelope()?;
    let commitment = anchor.commitment()?;
    for (skew, now, valid) in [
        (0, 100, false),
        (1, 100, true),
        (1, 99, false),
        (1, 101, true),
        (60, 400, true),
        (60, 401, false),
    ] {
        let verified = signed.verify_with_clock_policy(
            &anchor,
            &anchor.snapshot,
            &commitment,
            now,
            AuthorityEnvelopeClockPolicy::new(skew)?,
            &pins,
        );
        if valid {
            verified?;
        } else {
            assert!(
                matches!(verified, Err(AuthorityStoreError::Fence(message)) if message == "authority envelope outside freshness window"),
                "skew={skew}, now={now}"
            );
        }
    }
    assert!(
        matches!(signed.verify(&anchor, &anchor.snapshot, &commitment, 100, &pins), Err(AuthorityStoreError::Fence(message)) if message == "authority envelope outside freshness window")
    );
    assert!(matches!(signed.verify_with_clock_policy(
            &anchor,
            &anchor.snapshot,
            &commitment,
            u64::MAX,
            AuthorityEnvelopeClockPolicy::new(60)?,
            &pins,
        ), Err(AuthorityStoreError::Fence(message)) if message == "authority envelope outside freshness window"));
    Ok(())
}

#[test]
fn final_f11_future_skew_policy_rejects_unbounded_configuration() {
    assert!(AuthorityEnvelopeClockPolicy::new(0).is_ok());
    assert!(AuthorityEnvelopeClockPolicy::new(60).is_ok());
    assert!(
        matches!(AuthorityEnvelopeClockPolicy::new(61), Err(AuthorityStoreError::Fence(message)) if message == "authority envelope future skew exceeds 60 seconds")
    );
    assert!(
        matches!(AuthorityEnvelopeClockPolicy::new(u64::MAX), Err(AuthorityStoreError::Fence(message)) if message == "authority envelope future skew exceeds 60 seconds")
    );
}

#[test]
fn final_f11_skew_never_bypasses_signature_domain_or_replay_checks(
) -> Result<(), AuthorityStoreError> {
    let (signed, anchor, pins) = envelope()?;
    let commitment = anchor.commitment()?;
    let policy = AuthorityEnvelopeClockPolicy::new(1)?;
    let wrong_role = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, pin(ISSUER)),
        (AuthorityRole::Capability, pin(SUCCESSOR)),
    ])?;
    signed.verify_with_clock_policy(&anchor, &anchor.snapshot, &commitment, 100, policy, &pins)?;
    assert!(matches!(
        signed.verify_with_clock_policy(
            &anchor,
            &anchor.snapshot,
            &commitment,
            100,
            policy,
            &wrong_role
        ),
        Err(AuthorityStoreError::Fence(_))
    ));
    for (tamper, refusal) in [
        ("signature", "authority envelope signature invalid"),
        ("domain", "authority envelope domain mismatch"),
        (
            "commitment",
            "authority snapshot differs from authenticated chain",
        ),
        (
            "epoch",
            "authority snapshot differs from authenticated chain",
        ),
        ("lifetime", "authority envelope outside freshness window"),
    ] {
        let mut forged = signed.clone();
        let proof = forged
            .proof
            .as_mut()
            .ok_or_else(|| refused("test envelope missing proof"))?;
        match tamper {
            "signature" => {
                proof.signature =
                    crate::wrapper_refusals::unrelated_signature(&Keypair::from_seed(&[43; 32]))
            }
            "domain" => proof.stream_id = "another-authority".into(),
            "commitment" => proof.chain_commitment = "00".repeat(32),
            "epoch" => forged.snapshot.generation = 2,
            "lifetime" => proof.expires_at = 402,
            _ => unreachable!(),
        }
        assert!(
            matches!(forged.verify_with_clock_policy(&anchor, &anchor.snapshot, &commitment, 100, policy, &pins), Err(AuthorityStoreError::Fence(message)) if message == refusal),
            "skew admitted a forged {tamper}"
        );
    }
    Ok(())
}

#[test]
fn lifecycle_and_snapshot_refuse_unwrapped_and_foreign_id_signatures(
) -> Result<(), AuthorityStoreError> {
    let (signed, anchor, pins) = envelope()?;
    let commitment = anchor.commitment()?;
    let issuer = pin(ISSUER);
    let successor = pin(SUCCESSOR);
    // Keep the signing key fixed when testing raw and foreign-schema signatures.
    let control_key = Keypair::from_seed(&[ISSUER; 32]);
    assert_eq!(control_key.public_key().as_bytes(), issuer.as_bytes());
    let policy = AuthorityEnvelopeClockPolicy::new(1)?;
    let proof = signed
        .proof
        .as_ref()
        .ok_or_else(|| refused("test envelope missing proof"))?;
    let body = EnvelopeBody {
        schema: &proof.schema,
        signer: proof.signer,
        stream_id: &proof.stream_id,
        anchor_digest: &proof.anchor_digest,
        chain_commitment: &proof.chain_commitment,
        issued_at: proof.issued_at,
        expires_at: proof.expires_at,
        snapshot: &signed.snapshot,
    };
    for (label, signature) in crate::wrapper_refusals::refused_signatures(&control_key, &body) {
        let mut forged = signed.clone();
        forged
            .proof
            .as_mut()
            .ok_or_else(|| refused("test envelope missing proof"))?
            .signature = signature;
        assert!(
            matches!(forged.verify_with_clock_policy(&anchor, &anchor.snapshot, &commitment, 100, policy, &pins), Err(AuthorityStoreError::Fence(message)) if message == "authority envelope signature invalid"),
            "{label}"
        );
    }

    let transition = SignedAuthorityTransition::sign(
        &anchor,
        &anchor.snapshot,
        &commitment,
        &successor,
        102,
        &issuer_signer(),
        &pins,
    )?;
    let chain = std::slice::from_ref(&transition);
    let (head, link) = verify_authority_chain(&anchor, chain, &pins)?;
    assert_eq!(transition.body.signer, issuer.id());
    assert_eq!(transition.body.key_id, successor.id());
    assert_eq!(head.key_id, successor.id());
    assert_eq!(link, transition.commitment()?);

    let issuer_only = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, issuer)])?;
    assert!(matches!(
        verify_authority_chain(&anchor, chain, &issuer_only),
        Err(AuthorityStoreError::Fence(_))
    ));
    for (label, signature) in
        crate::wrapper_refusals::refused_signatures(&control_key, &transition.body)
    {
        let forged = SignedAuthorityTransition {
            signature,
            ..transition.clone()
        };
        assert!(
            matches!(verify_authority_chain(&anchor, &[forged], &pins), Err(AuthorityStoreError::Fence(message)) if message == "authority transition signature invalid"),
            "{label}"
        );
    }
    Ok(())
}
