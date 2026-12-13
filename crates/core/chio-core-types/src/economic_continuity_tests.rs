use alloc::string::ToString;
use alloc::vec;

use serde_json::json;

use crate::economic_continuity::*;
use crate::{sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};

#[cfg(not(target_has_atomic = "ptr"))]
use alloc::boxed::Box as Shared;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as Shared;

pub(crate) fn anchor_keypair() -> Keypair {
    Keypair::from_seed(&[0x41; 32])
}

pub(crate) fn anchor_signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::EconomicAnchor, Shared::new(anchor_keypair()))
}

pub(crate) fn pins_for(
    namespace: &str,
    key: &Keypair,
    epoch: u64,
) -> Result<EconomicStateAnchorPins, EconomicStateAnchorError> {
    let pinned = key.public_key();
    let id = pinned.id();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::EconomicAnchor, pinned)])
        .map_err(|_| EconomicStateAnchorError::PinMismatch("test_role"))?;
    EconomicStateAnchorPins::new(
        "anchor-1".to_string(),
        namespace.to_string(),
        id,
        epoch,
        &keys,
    )
}

pub(crate) fn pins() -> Result<EconomicStateAnchorPins, EconomicStateAnchorError> {
    pins_for("economy-prod", &anchor_keypair(), 1)
}

pub(crate) fn digest(label: &str) -> String {
    sha256_hex(label.as_bytes())
}

pub(crate) fn resource_key(resource_id: &str) -> EconomicResourceKeyV1 {
    EconomicResourceKeyV1 {
        resource_family: "clearing_round".to_string(),
        scope_id: "tenant-1".to_string(),
        resource_id: resource_id.to_string(),
    }
}

pub(crate) fn inline_content(value: serde_json::Value) -> EconomicContentV1 {
    EconomicContentV1::Inline { value }
}

pub(crate) fn head(
    key: EconomicResourceKeyV1,
    head_version: u64,
    resource_version: u64,
    predecessor_digest: Option<String>,
) -> Result<EconomicResourceHeadV1, EconomicContinuityError> {
    let state = inline_content(json!({
        "resourceId": key.resource_id,
        "resourceVersion": resource_version,
    }));
    Ok(EconomicResourceHeadV1 {
        schema: CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA.to_string(),
        anchor_id: "anchor-1".to_string(),
        namespace: "economy-prod".to_string(),
        resource_key: key,
        head_version,
        resource_version,
        lifecycle_fence: resource_version,
        lifecycle_state: "open".to_string(),
        state_digest: state.digest()?,
        state,
        operation_id: None,
        effect_idempotency_key: None,
        quorum: None,
        terminal_result: None,
        trusted_clock_high_water: 100 + resource_version,
        predecessor_digest,
    })
}

pub(crate) fn transition(
    next_head: EconomicResourceHeadV1,
    expected_head_digest: Option<String>,
) -> EconomicStateTransitionV1 {
    EconomicStateTransitionV1 {
        resource_key: next_head.resource_key.clone(),
        expected_head_digest,
        next_head,
        transition_proof_digest: digest("transition-proof"),
        prepared_effect: None,
    }
}

pub(crate) fn unsigned_batch(transitions: Vec<EconomicStateTransitionV1>) -> EconomicStateBatchV1 {
    EconomicStateBatchV1 {
        schema: CHIO_ECONOMIC_STATE_BATCH_SCHEMA.to_string(),
        batch_id: String::new(),
        checkpoint_digest: String::new(),
        anchor_id: "anchor-1".to_string(),
        namespace: "economy-prod".to_string(),
        checkpoint_sequence: 1,
        previous_checkpoint_digest: None,
        expected_heads_root: String::new(),
        next_heads_root: String::new(),
        transitions,
        effect_slots: Vec::new(),
        request_replays: Vec::new(),
        operation_id: None,
        issued_at: 110,
        signer_key_id: anchor_keypair().public_key().id(),
        signer_key_epoch: 1,
        anchor_signature: String::new(),
    }
}

fn signed_batch(
    transitions: Vec<EconomicStateTransitionV1>,
) -> Result<EconomicStateBatchV1, EconomicStateAnchorError> {
    let mut batch = unsigned_batch(transitions);
    batch.seal(&anchor_signer(), &pins()?)?;
    Ok(batch)
}

#[test]
fn signed_batch_round_trips_with_stable_canonical_identity(
) -> Result<(), Box<dyn core::error::Error>> {
    let next = head(resource_key("round-1"), 1, 1, None)?;
    let batch = signed_batch(vec![transition(next, None)])?;

    batch.validate()?;
    batch.verify_signature(&pins()?)?;
    let canonical = batch.canonical_bytes()?;
    let decoded: EconomicStateBatchV1 = serde_json::from_slice(&canonical)?;

    assert_eq!(decoded, batch);
    assert_eq!(decoded.recompute_batch_id()?, batch.batch_id);
    assert_eq!(
        decoded.recompute_checkpoint_digest()?,
        batch.checkpoint_digest
    );

    let mut tampered = decoded;
    // Change one base64url character well after the `sig1.` label; the text
    // stays well formed and the decoded signature changes.
    let replacement = if tampered.anchor_signature.get(100..101) == Some("A") {
        "B"
    } else {
        "A"
    };
    tampered
        .anchor_signature
        .replace_range(100..101, replacement);
    assert_eq!(
        tampered.recompute_checkpoint_digest()?,
        batch.checkpoint_digest
    );
    tampered.validate()?;
    assert!(tampered.verify_signature(&pins()?).is_err());
    Ok(())
}

#[test]
fn economic_checkpoint_v2_matches_independent_unsigned_vector(
) -> Result<(), Box<dyn core::error::Error>> {
    // Independently calculated with sorted compact JSON and SHA-256 over
    // ASCII strings and integral values. This fixture tests framing only.
    let next = head(resource_key("round-1"), 1, 1, None)?;
    let mut batch = unsigned_batch(vec![transition(next, None)]);
    batch.signer_key_id = crate::KeyId::from_bytes([0x31; 32]);
    batch.expected_heads_root = expected_heads_root(&batch.transitions)?;
    batch.next_heads_root = next_heads_root(&batch.transitions)?;
    batch.batch_id = batch.recompute_batch_id()?;
    assert_eq!(
        batch.batch_id,
        "ceb99054bb3ad06c232fa4b908c6f71afebc5965b42d425d0c1549a2a44a81b8"
    );
    batch.checkpoint_digest = batch.recompute_checkpoint_digest()?;
    assert_eq!(
        batch.checkpoint_digest,
        "0fa4252a8e68e71e291a00ef519d448812bb08f85b1153c0685c25124d1cc467"
    );
    assert!(batch.validate().is_err());
    Ok(())
}

#[test]
fn economic_checkpoint_v2_uses_the_flat_signing_body_across_resignatures(
) -> Result<(), Box<dyn core::error::Error>> {
    let pins = pins()?;
    let next = head(resource_key("round-1"), 1, 1, None)?;
    let batch = signed_batch(vec![transition(next, None)])?;
    let mut resigned = batch.clone();
    resigned.seal(&anchor_signer(), &pins)?;
    batch.verify_signature(&pins)?;
    resigned.verify_signature(&pins)?;
    assert_ne!(batch.anchor_signature, resigned.anchor_signature);
    assert_ne!(batch.canonical_bytes()?, resigned.canonical_bytes()?);
    assert_eq!(batch.batch_id, resigned.batch_id);
    assert_eq!(batch.checkpoint_digest, resigned.checkpoint_digest);

    // Reconstruct the signed body independently of the internal preimage.
    let mut body = serde_json::to_value(&batch)?;
    let fields = body.as_object_mut().ok_or("batch body")?;
    fields.remove("anchorSignature").ok_or("signature")?;
    fields.remove("checkpointDigest").ok_or("checkpoint")?;
    assert_eq!(fields.get("batchId"), Some(&json!(batch.batch_id)));
    assert_eq!(
        fields.get("signerKeyId"),
        Some(&json!(pins.signer_key_id().to_hex()))
    );
    let mut frame = b"chio.economy.state-batch.checkpoint.v2\0".to_vec();
    frame.extend_from_slice(&crate::canonical_json_bytes(&body)?);
    assert_eq!(batch.checkpoint_digest, sha256_hex(&frame));
    crate::verify_wrapped(
        &anchor_keypair().public_key(),
        CHIO_ECONOMIC_STATE_BATCH_SCHEMA,
        &body,
        &crate::Signature::from_text(&batch.anchor_signature)?,
    )?;

    let mut legacy_frame = b"chio.economy.state-batch.checkpoint.v1\0".to_vec();
    legacy_frame.extend_from_slice(&crate::canonical_json_bytes(&json!({
        "batch": body,
        "anchorSignature": batch.anchor_signature,
    }))?);
    let mut legacy = batch.clone();
    legacy.checkpoint_digest = sha256_hex(&legacy_frame);
    assert_eq!(
        legacy.validate(),
        Err(EconomicContinuityError::BindingMismatch(
            "checkpoint_digest"
        ))
    );
    assert!(legacy.verify_signature(&pins).is_err());

    let mut changed = batch.clone();
    changed.next_heads_root = digest("other-root");
    assert_eq!(
        changed.recompute_checkpoint_digest(),
        Err(EconomicContinuityError::BindingMismatch("next_heads_root"))
    );
    changed = batch.clone();
    changed.batch_id = digest("other-batch");
    assert_eq!(
        changed.recompute_checkpoint_digest(),
        Err(EconomicContinuityError::BindingMismatch("batch_id"))
    );
    Ok(())
}

#[test]
fn economic_anchor_pins_require_a_scoped_exact_resolution(
) -> Result<(), Box<dyn core::error::Error>> {
    struct WrongIdentity(crate::PublicKey);
    impl crate::RoleKeyResolver for WrongIdentity {
        fn resolve(&self, role: AuthorityRole, _: &crate::KeyId) -> Option<crate::PublicKey> {
            assert_eq!(role, AuthorityRole::EconomicAnchor);
            Some(self.0.clone())
        }
    }
    let key = anchor_keypair().public_key();
    let id = key.id();
    let install = |keys: &dyn crate::RoleKeyResolver| {
        EconomicStateAnchorPins::new(
            "anchor-1".to_string(),
            "economy-prod".to_string(),
            id,
            1,
            keys,
        )
    };
    let foreign = WrongIdentity(Keypair::from_seed(&[0x43; 32]).public_key());
    let next = head(resource_key("round-1"), 1, 1, None)?;
    let batch = signed_batch(vec![transition(next, None)])?;
    let verify =
        |resolver: &dyn crate::RoleKeyResolver| batch.verify_signature(&install(resolver)?);
    let refused = Err(EconomicStateAnchorError::PinMismatch("signer_key_id"));
    ANCHOR_SIGNATURE_CHECKS.set(0);
    assert_eq!(verify(&foreign), refused);
    assert_eq!(verify(&DisjointRoleKeys::from_pins([])?), refused);
    for role in AuthorityRole::ALL {
        if role != AuthorityRole::EconomicAnchor {
            let wrong = DisjointRoleKeys::from_pins([(role, key.clone())])?;
            assert_eq!(verify(&wrong), refused);
        }
    }
    assert_eq!(ANCHOR_SIGNATURE_CHECKS.get(), 0);
    let mut active = DisjointRoleKeys::from_pins([(AuthorityRole::EconomicAnchor, key)])?;
    let historical = install(&active)?;
    active.reload([])?;
    assert!(install(&active).is_err());
    assert_eq!(historical, pins()?);
    assert_eq!(historical.anchor_id(), "anchor-1");
    assert_eq!(historical.namespace(), "economy-prod");
    assert_eq!(historical.signer_key_id(), id);
    assert_eq!(historical.signer_key_epoch(), 1);
    batch.verify_signature(&historical)?;
    assert_eq!(ANCHOR_SIGNATURE_CHECKS.get(), 1);
    let mut missing_anchor = batch.clone();
    missing_anchor.anchor_id.clear();
    let mut foreign_anchor = batch;
    foreign_anchor.anchor_id = "anchor-2".to_string();
    for rejected in [missing_anchor, foreign_anchor] {
        assert_eq!(
            rejected.verify_signature(&historical),
            Err(EconomicStateAnchorError::PinMismatch("anchor_id"))
        );
    }
    assert_eq!(ANCHOR_SIGNATURE_CHECKS.get(), 1);
    assert!(pins_for("", &anchor_keypair(), 1).is_err());
    assert!(pins_for("economy-prod", &anchor_keypair(), 0).is_err());
    Ok(())
}

#[test]
fn economic_batch_refuses_a_resigned_foreign_anchor_context(
) -> Result<(), Box<dyn core::error::Error>> {
    let trusted = pins()?;
    for (namespace, seed, epoch, field) in [
        ("staging", 0x41, 1, "namespace"),
        ("economy-prod", 0x42, 1, "signer_key_id"),
        ("economy-prod", 0x41, 2, "signer_key_epoch"),
    ] {
        let key = Keypair::from_seed(&[seed; 32]);
        let foreign = pins_for(namespace, &key, epoch)?;
        let signer = RoleSigner::new(AuthorityRole::EconomicAnchor, Shared::new(key));
        let mut next = head(resource_key("round-1"), 1, 1, None)?;
        next.namespace = namespace.to_string();
        let mut replacement = unsigned_batch(vec![transition(next, None)]);
        replacement.namespace = namespace.to_string();
        replacement.signer_key_id = foreign.signer_key_id();
        replacement.signer_key_epoch = epoch;
        replacement.seal(&signer, &foreign)?;
        replacement.verify_signature(&foreign)?;
        assert_eq!(
            replacement.verify_signature(&trusted),
            Err(EconomicStateAnchorError::PinMismatch(field))
        );
        replacement.anchor_signature.clear();
        assert_eq!(
            replacement.verify_signature(&trusted),
            Err(EconomicStateAnchorError::PinMismatch(field))
        );
    }
    Ok(())
}

#[test]
fn economic_anchor_signing_refuses_the_wrong_role_key_and_rotation(
) -> Result<(), Box<dyn core::error::Error>> {
    use crate::{PublicKey, Signer, SigningMessage, SigningOutcome};
    use core::sync::atomic::{AtomicBool, Ordering};

    struct Rotating {
        changed: AtomicBool,
        original: Keypair,
        next: Keypair,
    }
    impl Signer for Rotating {
        fn public_key(&self) -> crate::Result<PublicKey> {
            if self.changed.load(Ordering::SeqCst) {
                Ok(self.next.public_key())
            } else {
                Ok(self.original.public_key())
            }
        }

        fn sign(&self, message: SigningMessage<'_>) -> crate::Result<SigningOutcome> {
            self.changed.store(true, Ordering::SeqCst);
            self.next.sign(message)
        }
    }

    let pins = pins()?;
    let wrong_role = RoleSigner::new(AuthorityRole::Receipt, Shared::new(anchor_keypair()));
    let wrong_key = RoleSigner::new(
        AuthorityRole::EconomicAnchor,
        Shared::new(Keypair::from_seed(&[0x42; 32])),
    );
    let rotating = RoleSigner::new(
        AuthorityRole::EconomicAnchor,
        Shared::new(Rotating {
            changed: AtomicBool::new(false),
            original: anchor_keypair(),
            next: Keypair::from_seed(&[0x43; 32]),
        }),
    );
    let next = head(resource_key("round-1"), 1, 1, None)?;
    let mut batch = unsigned_batch(vec![transition(next, None)]);
    assert_eq!(
        batch.seal(&wrong_role, &pins),
        Err(EconomicStateAnchorError::PinMismatch("signer_role"))
    );
    assert_eq!(
        batch.seal(&wrong_key, &pins),
        Err(EconomicStateAnchorError::PinMismatch("signer_key_id"))
    );
    assert_eq!(
        batch.seal(&rotating, &pins),
        Err(EconomicStateAnchorError::InvalidSignature)
    );
    assert!(batch.anchor_signature.is_empty());
    assert!(batch.verify_signature(&pins).is_err());
    Ok(())
}

#[test]
fn batch_rejects_unsorted_duplicate_and_tampered_transitions(
) -> Result<(), Box<dyn core::error::Error>> {
    let first = head(resource_key("round-a"), 1, 1, None)?;
    let second = head(resource_key("round-b"), 1, 1, None)?;
    let batch = signed_batch(vec![
        transition(first.clone(), None),
        transition(second.clone(), None),
    ])?;

    let mut unsorted = batch.clone();
    unsorted.transitions.swap(0, 1);
    assert!(unsorted.validate().is_err());

    let mut duplicate = unsigned_batch(vec![
        transition(first.clone(), None),
        transition(first, None),
    ]);
    assert!(duplicate.seal(&anchor_signer(), &pins()?).is_err());

    let mut tampered = batch;
    tampered.transitions[0].next_head.lifecycle_state = "finalized".to_string();
    assert!(tampered.validate().is_err());
    Ok(())
}

#[test]
fn resource_heads_reject_regression_and_wrong_predecessor(
) -> Result<(), Box<dyn core::error::Error>> {
    let current = head(resource_key("round-1"), 1, 3, None)?;
    let current_digest = current.digest()?;
    let next = head(resource_key("round-1"), 2, 4, Some(current_digest.clone()))?;
    current.validate_successor(&next)?;

    let mut regressed = next.clone();
    regressed.resource_version = current.resource_version;
    assert!(current.validate_successor(&regressed).is_err());

    let mut wrong_predecessor = next;
    wrong_predecessor.predecessor_digest = Some(digest("wrong"));
    assert!(current.validate_successor(&wrong_predecessor).is_err());
    Ok(())
}

pub(crate) fn ready_effect_slot() -> Result<EconomicEffectSlotV1, EconomicContinuityError> {
    let mut slot = EconomicEffectSlotV1 {
        schema: CHIO_ECONOMIC_EFFECT_SLOT_SCHEMA.to_string(),
        slot_id: String::new(),
        anchor_id: "anchor-1".to_string(),
        namespace: "economy-prod".to_string(),
        resource_key: resource_key("round-1"),
        operation_id: digest("operation-1"),
        effect_kind: "settlement_dispatch".to_string(),
        request: EconomicRequestBindingV1 {
            request_namespace_digest: digest("request-namespace"),
            request_id: "request-1".to_string(),
            request_binding_digest: digest("request-binding"),
        },
        admission_handoff: EconomicAdmissionHandoffV1 {
            state: EconomicAdmissionHandoffStateV1::MutationSubmitted,
            operation_version: 4,
            lifecycle_fence: 9,
            store_fence: crate::StoreMutationFence {
                store_uuid: "store-1".to_string(),
                lease_id: "lease-1".to_string(),
                owner_epoch: 3,
            },
        },
        target: EconomicEffectTargetV1 {
            target_id: "settlement-rail".to_string(),
            target_key_epoch: 2,
            qualification_digest: digest("target-qualification"),
        },
        action_digest: digest("action"),
        parameters_digest: digest("parameters"),
        resource_head_digest: digest("resource-head"),
        quorum: None,
        idempotency_key: digest("idempotency-key"),
        state: EconomicEffectStateV1::Ready,
        terminal: None,
    };
    slot.slot_id = slot.recompute_slot_id()?;
    Ok(slot)
}

#[test]
fn effect_slots_enforce_closed_transition_graph_and_retained_terminal_bytes(
) -> Result<(), Box<dyn core::error::Error>> {
    let ready = ready_effect_slot()?;
    ready.validate()?;

    let mut dispatched = ready.clone();
    dispatched.state = EconomicEffectStateV1::DispatchCommitted;
    ready.validate_successor(&dispatched)?;

    let result = inline_content(json!({"transactionId": "tx-1"}));
    let mut completed = dispatched.clone();
    completed.state = EconomicEffectStateV1::Completed;
    completed.terminal = Some(EconomicEffectTerminalV1::Completed {
        result_id: "tx-1".to_string(),
        result_digest: result.digest()?,
        result,
    });
    dispatched.validate_successor(&completed)?;

    let mut skipped = ready.clone();
    skipped.state = EconomicEffectStateV1::Completed;
    skipped.terminal = completed.terminal.clone();
    assert!(ready.validate_successor(&skipped).is_err());

    let mut digest_only = completed.clone();
    digest_only.terminal = None;
    assert!(digest_only.validate().is_err());
    assert!(completed.validate_successor(&dispatched).is_err());
    Ok(())
}

#[test]
fn post_dispatch_no_effect_requires_verified_post_commit_proof(
) -> Result<(), Box<dyn core::error::Error>> {
    let ready = ready_effect_slot()?;
    let mut dispatched = ready.clone();
    dispatched.state = EconomicEffectStateV1::DispatchCommitted;
    let proof = inline_content(json!({"targetStatus": "not_accepted"}));

    let mut invalid = dispatched.clone();
    invalid.state = EconomicEffectStateV1::NoEffect;
    invalid.terminal = Some(EconomicEffectTerminalV1::NoEffect {
        kind: EconomicNoEffectKindV1::PreDispatch,
        proof_id: "proof-1".to_string(),
        proof_digest: proof.digest()?,
        proof: proof.clone(),
    });
    assert!(dispatched.validate_successor(&invalid).is_err());

    let mut valid = invalid;
    valid.terminal = Some(EconomicEffectTerminalV1::NoEffect {
        kind: EconomicNoEffectKindV1::VerifiedTransportNotAccepted,
        proof_id: "proof-1".to_string(),
        proof_digest: proof.digest()?,
        proof,
    });
    dispatched.validate_successor(&valid)?;
    Ok(())
}

#[test]
fn permanent_request_replay_mapping_rejects_conflicting_truth(
) -> Result<(), Box<dyn core::error::Error>> {
    let slot = ready_effect_slot()?;
    let retained = EconomicRequestReplayV1 {
        request: slot.request.clone(),
        operation_id: slot.operation_id.clone(),
        effect_slot_ids: vec![slot.slot_id.clone()],
    };
    retained.validate()?;
    retained.ensure_same_replay(&retained.clone())?;

    let mut conflicting = retained.clone();
    conflicting.request.request_binding_digest = digest("different-request");
    assert!(retained.ensure_same_replay(&conflicting).is_err());
    Ok(())
}

#[test]
fn batch_binds_prepared_effect_slot_and_request_replay() -> Result<(), Box<dyn core::error::Error>>
{
    let (mut batch, slot) = unsigned_prepared_effect_batch()?;
    let signer = anchor_signer();
    batch.seal(&signer, &pins()?)?;
    batch.verify_signature(&pins()?)?;

    let mut predecessor_bound = batch.clone();
    let predecessor_digest = digest("prepared-effect-predecessor");
    predecessor_bound.effect_slots[0].resource_head_digest = predecessor_digest.clone();
    let predecessor_slot = predecessor_bound.effect_slots[0].clone();
    let predecessor_slot_digest = predecessor_slot.digest()?;
    let owner_transition = predecessor_bound
        .transitions
        .iter_mut()
        .find(|transition| transition.prepared_effect.is_some())
        .ok_or("prepared effect owner is missing")?;
    owner_transition.expected_head_digest = Some(predecessor_digest.clone());
    owner_transition.next_head.head_version = 2;
    owner_transition.next_head.predecessor_digest = Some(predecessor_digest);
    owner_transition
        .prepared_effect
        .as_mut()
        .ok_or("prepared effect is missing")?
        .effect_slot_digest = predecessor_slot_digest;
    let slot_transition = predecessor_bound
        .transitions
        .iter_mut()
        .find(|transition| transition.resource_key == predecessor_slot.resource_head_key())
        .ok_or("effect slot transition is missing")?;
    let slot_content = inline_content(serde_json::to_value(&predecessor_slot)?);
    slot_transition.next_head.state_digest = slot_content.digest()?;
    slot_transition.next_head.state = slot_content;
    predecessor_bound.seal(&signer, &pins()?)?;
    predecessor_bound.verify_signature(&pins()?)?;

    let mut unrelated_bound = predecessor_bound.clone();
    unrelated_bound.effect_slots[0].resource_head_digest = digest("unrelated-resource-head");
    let unrelated_slot = unrelated_bound.effect_slots[0].clone();
    unrelated_bound
        .transitions
        .iter_mut()
        .find_map(|transition| transition.prepared_effect.as_mut())
        .ok_or("prepared effect is missing")?
        .effect_slot_digest = unrelated_slot.digest()?;
    let slot_transition = unrelated_bound
        .transitions
        .iter_mut()
        .find(|transition| transition.resource_key == unrelated_slot.resource_head_key())
        .ok_or("effect slot transition is missing")?;
    let slot_content = inline_content(serde_json::to_value(&unrelated_slot)?);
    slot_transition.next_head.state_digest = slot_content.digest()?;
    slot_transition.next_head.state = slot_content;
    assert!(unrelated_bound.seal(&signer, &pins()?).is_err());

    let mut already_dispatched = batch.clone();
    already_dispatched.effect_slots[0].state = EconomicEffectStateV1::DispatchCommitted;
    let dispatched_slot = already_dispatched.effect_slots[0].clone();
    already_dispatched.transitions[0]
        .prepared_effect
        .as_mut()
        .ok_or("prepared effect is missing")?
        .effect_slot_digest = dispatched_slot.digest()?;
    let slot_transition = already_dispatched
        .transitions
        .iter_mut()
        .find(|transition| transition.resource_key == dispatched_slot.resource_head_key())
        .ok_or("effect slot transition is missing")?;
    let slot_content = inline_content(serde_json::to_value(&dispatched_slot)?);
    slot_transition.next_head.state_digest = slot_content.digest()?;
    slot_transition.next_head.state = slot_content;
    assert!(already_dispatched.seal(&signer, &pins()?).is_err());

    let mut duplicate_prepared = batch.clone();
    let mut unowned_slot = slot.clone();
    unowned_slot.effect_kind = "settlement_refund".to_string();
    unowned_slot.slot_id = unowned_slot.recompute_slot_id()?;
    let unowned_content = inline_content(serde_json::to_value(&unowned_slot)?);
    let unowned_head = EconomicResourceHeadV1 {
        schema: CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA.to_string(),
        anchor_id: unowned_slot.anchor_id.clone(),
        namespace: unowned_slot.namespace.clone(),
        resource_key: unowned_slot.resource_head_key(),
        head_version: 1,
        resource_version: 1,
        lifecycle_fence: 1,
        lifecycle_state: "ready".to_string(),
        state_digest: unowned_content.digest()?,
        state: unowned_content,
        operation_id: Some(unowned_slot.operation_id.clone()),
        effect_idempotency_key: Some(unowned_slot.idempotency_key.clone()),
        quorum: None,
        terminal_result: None,
        trusted_clock_high_water: 110,
        predecessor_digest: None,
    };
    let mut unowned_transition = transition(unowned_head, None);
    unowned_transition.prepared_effect = duplicate_prepared.transitions[0].prepared_effect.clone();
    duplicate_prepared.transitions.push(unowned_transition);
    duplicate_prepared
        .transitions
        .sort_by(|left, right| left.resource_key.cmp(&right.resource_key));
    duplicate_prepared.effect_slots.push(unowned_slot.clone());
    duplicate_prepared
        .effect_slots
        .sort_by(|left, right| left.slot_id.cmp(&right.slot_id));
    duplicate_prepared.request_replays[0]
        .effect_slot_ids
        .push(unowned_slot.slot_id);
    duplicate_prepared.request_replays[0]
        .effect_slot_ids
        .sort_unstable();
    assert!(duplicate_prepared.seal(&signer, &pins()?).is_err());

    let mut wrong_target = batch.clone();
    let owner = wrong_target
        .transitions
        .iter_mut()
        .find(|transition| transition.prepared_effect.is_some())
        .ok_or("prepared effect owner is missing")?;
    owner.resource_key = resource_key("round-2");
    owner.next_head.resource_key = owner.resource_key.clone();
    wrong_target
        .transitions
        .sort_by(|left, right| left.resource_key.cmp(&right.resource_key));
    assert!(wrong_target.seal(&signer, &pins()?).is_err());

    let mut wrong_head = batch.clone();
    wrong_head
        .transitions
        .iter_mut()
        .find(|transition| transition.prepared_effect.is_some())
        .ok_or("prepared effect owner is missing")?
        .next_head
        .trusted_clock_high_water += 1;
    assert!(wrong_head.seal(&signer, &pins()?).is_err());

    let mut conflicting = batch;
    conflicting.request_replays[0].request.request_id = "request-2".to_string();
    assert!(conflicting.seal(&signer, &pins()?).is_err());
    Ok(())
}

#[test]
fn composite_prepared_effect_batch_accepts_two_exact_operation_owners(
) -> Result<(), Box<dyn core::error::Error>> {
    let (mut batch, _) = unsigned_prepared_effect_batch()?;
    let mut slot = ready_effect_slot()?;
    slot.resource_key = resource_key("round-2");
    slot.operation_id = digest("operation-2");
    slot.effect_kind = "settlement_refund".to_string();
    slot.request.request_id = "request-2".to_string();
    slot.request.request_binding_digest = digest("request-binding-2");
    slot.action_digest = digest("action-2");
    slot.parameters_digest = digest("parameters-2");
    slot.idempotency_key = digest("idempotency-key-2");
    slot.slot_id = slot.recompute_slot_id()?;

    let mut owner_head = head(resource_key("round-2"), 1, 1, None)?;
    owner_head.operation_id = Some(slot.operation_id.clone());
    owner_head.effect_idempotency_key = Some(slot.idempotency_key.clone());
    slot.resource_head_digest = owner_head.digest()?;
    slot.validate()?;
    let mut owner_transition = transition(owner_head, None);
    owner_transition.prepared_effect = Some(EconomicPreparedEffectV1 {
        operation_id: slot.operation_id.clone(),
        action_digest: slot.action_digest.clone(),
        effect_slot_id: slot.slot_id.clone(),
        effect_slot_digest: slot.digest()?,
        authorization: EconomicActionAuthorizationV1::Direct,
    });
    let slot_content = inline_content(serde_json::to_value(&slot)?);
    let slot_head = EconomicResourceHeadV1 {
        schema: CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA.to_string(),
        anchor_id: slot.anchor_id.clone(),
        namespace: slot.namespace.clone(),
        resource_key: slot.resource_head_key(),
        head_version: 1,
        resource_version: 1,
        lifecycle_fence: 1,
        lifecycle_state: "ready".to_string(),
        state_digest: slot_content.digest()?,
        state: slot_content,
        operation_id: Some(slot.operation_id.clone()),
        effect_idempotency_key: Some(slot.idempotency_key.clone()),
        quorum: None,
        terminal_result: None,
        trusted_clock_high_water: 110,
        predecessor_digest: None,
    };
    batch.transitions.push(owner_transition);
    batch.transitions.push(transition(slot_head, None));
    batch
        .transitions
        .sort_by(|left, right| left.resource_key.cmp(&right.resource_key));
    batch.effect_slots.push(slot.clone());
    batch
        .effect_slots
        .sort_by(|left, right| left.slot_id.cmp(&right.slot_id));
    batch.request_replays.push(EconomicRequestReplayV1 {
        request: slot.request.clone(),
        operation_id: slot.operation_id.clone(),
        effect_slot_ids: vec![slot.slot_id.clone()],
    });
    batch.request_replays.sort_by(|left, right| {
        (
            &left.request.request_namespace_digest,
            &left.request.request_id,
        )
            .cmp(&(
                &right.request.request_namespace_digest,
                &right.request.request_id,
            ))
    });
    batch.operation_id = None;

    let signer = anchor_signer();
    batch.seal(&signer, &pins()?)?;
    batch.verify_signature(&pins()?)?;
    let canonical = batch.canonical_bytes()?;
    assert_eq!(
        serde_json::from_slice::<EconomicStateBatchV1>(&canonical)?,
        batch
    );

    let mut terminal_mix = batch.clone();
    let result = inline_content(json!({"status": "completed"}));
    let terminal_transition = terminal_mix
        .transitions
        .iter_mut()
        .find(|transition| transition.prepared_effect.is_some())
        .ok_or("prepared effect owner is missing")?;
    terminal_transition.next_head.lifecycle_state = "completed".to_string();
    terminal_transition.next_head.terminal_result = Some(EconomicTerminalResultV1 {
        result_id: "terminal-result".to_string(),
        result_digest: result.digest()?,
        result,
    });
    assert!(terminal_mix.seal(&signer, &pins()?).is_err());

    let (mut single_owner, _) = unsigned_prepared_effect_batch()?;
    single_owner.operation_id = None;
    assert!(single_owner.seal(&signer, &pins()?).is_err());

    let mut stray_owner = batch;
    stray_owner.request_replays[0].operation_id = digest("operation-3");
    assert!(stray_owner.seal(&signer, &pins()?).is_err());
    Ok(())
}

pub(crate) fn unsigned_prepared_effect_batch(
) -> Result<(EconomicStateBatchV1, EconomicEffectSlotV1), Box<dyn core::error::Error>> {
    let mut slot = ready_effect_slot()?;
    let operation_id = slot.operation_id.clone();
    let idempotency_key = slot.idempotency_key.clone();
    let mut resource_head = head(slot.resource_key.clone(), 1, 1, None)?;
    resource_head.operation_id = Some(operation_id.clone());
    resource_head.effect_idempotency_key = Some(slot.idempotency_key.clone());
    slot.resource_head_digest = resource_head.digest()?;
    slot.validate()?;
    let slot_content = inline_content(serde_json::to_value(&slot)?);
    let slot_key = slot.resource_head_key();
    let slot_head = EconomicResourceHeadV1 {
        schema: CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA.to_string(),
        anchor_id: slot.anchor_id.clone(),
        namespace: slot.namespace.clone(),
        resource_key: slot_key,
        head_version: 1,
        resource_version: 1,
        lifecycle_fence: 1,
        lifecycle_state: "ready".to_string(),
        state_digest: slot_content.digest()?,
        state: slot_content,
        operation_id: Some(operation_id.clone()),
        effect_idempotency_key: Some(idempotency_key),
        quorum: None,
        terminal_result: None,
        trusted_clock_high_water: 110,
        predecessor_digest: None,
    };
    let prepared = EconomicPreparedEffectV1 {
        operation_id: operation_id.clone(),
        action_digest: slot.action_digest.clone(),
        effect_slot_id: slot.slot_id.clone(),
        effect_slot_digest: slot.digest()?,
        authorization: EconomicActionAuthorizationV1::Direct,
    };
    let mut resource_transition = transition(resource_head, None);
    resource_transition.prepared_effect = Some(prepared);
    let mut batch = unsigned_batch(vec![resource_transition, transition(slot_head, None)]);
    batch.operation_id = Some(operation_id.clone());
    batch.effect_slots = vec![slot.clone()];
    batch.request_replays = vec![EconomicRequestReplayV1 {
        request: slot.request.clone(),
        operation_id,
        effect_slot_ids: vec![slot.slot_id.clone()],
    }];
    Ok((batch, slot))
}

#[test]
fn signed_batch_refuses_a_padded_direct_authorization() -> Result<(), Box<dyn core::error::Error>> {
    let (mut batch, _) = unsigned_prepared_effect_batch()?;
    let signer = anchor_signer();
    batch.seal(&signer, &pins()?)?;
    let mut value = serde_json::to_value(&batch)?;
    let authorization = value["transitions"]
        .as_array_mut()
        .and_then(|transitions| {
            transitions
                .iter_mut()
                .find_map(|transition| transition.get_mut("preparedEffect"))
        })
        .and_then(|effect| effect.get_mut("authorization"))
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("prepared effect authorization")?;
    authorization.insert("pad".to_string(), json!(0));
    let refused =
        serde_json::from_value::<EconomicStateBatchV1>(value).map_err(|error| error.to_string());
    assert_eq!(
        refused.err().as_deref(),
        Some(chio_security_types::strict_serde::DROPPED_INPUT)
    );
    Ok(())
}

fn quorum_binding() -> EconomicQuorumBindingV1 {
    EconomicQuorumBindingV1 {
        authorization_slot_id: digest("slot"),
        authorization_id: digest("authorization"),
        action_digest: digest("action"),
        signer_set_digest: digest("signer-set"),
    }
}

#[test]
fn economic_quorum_binding_has_no_envelope_digest() -> Result<(), Box<dyn core::error::Error>> {
    let binding = quorum_binding();
    binding.validate()?;
    let wire = serde_json::to_value(&binding)?;
    assert_eq!(
        wire,
        json!({
            "authorizationSlotId": digest("slot"),
            "authorizationId": digest("authorization"),
            "actionDigest": digest("action"),
            "signerSetDigest": digest("signer-set"),
        })
    );
    assert_eq!(
        serde_json::from_value::<EconomicQuorumBindingV1>(wire.clone())?,
        binding
    );

    let mut extra = wire.clone();
    let members = extra.as_object_mut().ok_or("quorum binding object")?;
    members.insert(
        "signedEnvelopeDigest".to_string(),
        json!(digest("envelope")),
    );
    assert!(serde_json::from_value::<EconomicQuorumBindingV1>(extra.clone()).is_err());
    extra
        .as_object_mut()
        .ok_or("quorum binding object")?
        .remove("signerSetDigest");
    assert!(serde_json::from_value::<EconomicQuorumBindingV1>(extra).is_err());
    assert!(serde_json::from_value::<EconomicQuorumBindingV1>(json!([
        binding.authorization_slot_id,
        binding.authorization_id,
        binding.action_digest,
        binding.signer_set_digest,
    ]))
    .is_err());

    for key in [
        "authorizationSlotId",
        "authorizationId",
        "actionDigest",
        "signerSetDigest",
    ] {
        for invalid in ["AB".repeat(32), "0".repeat(63)] {
            let mut malformed = wire.clone();
            *malformed.get_mut(key).ok_or("quorum field")? = json!(invalid);
            assert!(serde_json::from_value::<EconomicQuorumBindingV1>(malformed).is_err());
        }
    }
    Ok(())
}

#[test]
fn present_quorum_requires_one_complete_object() -> Result<(), Box<dyn core::error::Error>> {
    let binding = quorum_binding();
    let duplicated = serde_json::to_string(&binding)?.replacen(
        '{',
        &alloc::format!(r#"{{"signerSetDigest":"{}", "#, binding.signer_set_digest),
        1,
    );
    assert!(serde_json::from_str::<EconomicQuorumBindingV1>(&duplicated).is_err());

    let mut owner = head(resource_key("owner"), 1, 1, None)?;
    let mut slot = ready_effect_slot()?;
    owner.quorum = Some(binding.clone());
    slot.quorum = Some(binding.clone());
    let mut owner_wire = serde_json::to_value(&owner)?;
    let mut slot_wire = serde_json::to_value(&slot)?;
    for wire in [&mut owner_wire, &mut slot_wire] {
        let present = wire.get_mut("quorum").ok_or("quorum field")?;
        assert_eq!(*present, serde_json::to_value(&binding)?);
        *present = serde_json::Value::Null;
    }
    assert!(serde_json::from_value::<EconomicResourceHeadV1>(owner_wire).is_err());
    assert!(serde_json::from_value::<EconomicEffectSlotV1>(slot_wire).is_err());
    Ok(())
}

#[test]
fn effect_successor_preserves_the_exact_quorum_binding() -> Result<(), Box<dyn core::error::Error>>
{
    let mut ready = ready_effect_slot()?;
    ready.quorum = Some(quorum_binding());
    let mut next = ready.clone();
    next.state = EconomicEffectStateV1::DispatchCommitted;
    ready.validate_successor(&next)?;

    let committed = next.digest()?;
    next.quorum.as_mut().ok_or("quorum")?.signer_set_digest = digest("another-set");
    assert_ne!(committed, next.digest()?);
    assert_eq!(
        ready.validate_successor(&next),
        Err(EconomicContinuityError::BindingMismatch(
            "effect_slot_successor"
        ))
    );
    next.quorum.as_mut().ok_or("quorum")?.action_digest = digest("another-action");
    assert_eq!(
        next.validate(),
        Err(EconomicContinuityError::BindingMismatch(
            "quorum_action_digest"
        ))
    );
    Ok(())
}

#[test]
fn authorization_modes_round_trip_and_refuse_padding() -> Result<(), Box<dyn core::error::Error>> {
    let quorum = EconomicActionAuthorizationV1::NOfM {
        quorum: quorum_binding(),
    };
    for (authorization, refusal) in [
        (
            EconomicActionAuthorizationV1::Direct,
            chio_security_types::strict_serde::DROPPED_INPUT,
        ),
        (quorum, "unknown field `pad`, expected `quorum`"),
    ] {
        let mut value = serde_json::to_value(&authorization)?;
        assert_eq!(
            serde_json::from_value::<EconomicActionAuthorizationV1>(value.clone())?,
            authorization
        );
        value["pad"] = json!(0);
        let refused = serde_json::from_value::<EconomicActionAuthorizationV1>(value)
            .map_err(|error| error.to_string());
        assert_eq!(refused.err().as_deref(), Some(refusal));
    }
    Ok(())
}

#[test]
fn unknown_fields_and_unknown_versions_fail_closed() -> Result<(), Box<dyn core::error::Error>> {
    let next = head(resource_key("round-1"), 1, 1, None)?;
    let batch = signed_batch(vec![transition(next, None)])?;
    let mut value = serde_json::to_value(batch)?;
    value["schema"] = json!("chio.economy.state-batch.v9");
    let decoded: EconomicStateBatchV1 = serde_json::from_value(value)?;
    assert!(decoded.validate().is_err());

    let mut value = serde_json::to_value(decoded)?;
    value["unexpected"] = json!(true);
    assert!(serde_json::from_value::<EconomicStateBatchV1>(value).is_err());
    Ok(())
}

#[test]
#[ignore = "pq-cutover-freeze: spec/schemas/chio-economy/state-batch.v1.json"]
fn wire_schemas_accept_canonical_values_and_reject_one_field_tampering(
) -> Result<(), Box<dyn core::error::Error>> {
    let next = head(resource_key("round-1"), 1, 1, None)?;
    let slot = ready_effect_slot()?;
    let batch = signed_batch(vec![transition(next.clone(), None)])?;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/schemas/chio-economy")
        .canonicalize()?;

    let resource_validator = schema_validator(&root, "resource-head.v1.json")?;
    let effect_validator = schema_validator(&root, "effect-slot.v1.json")?;
    let batch_validator = schema_validator(&root, "state-batch.v1.json")?;
    let resource_json = serde_json::to_value(next)?;
    let effect_json = serde_json::to_value(slot)?;
    let batch_json = serde_json::to_value(batch)?;
    assert!(resource_validator.is_valid(&resource_json));
    assert!(effect_validator.is_valid(&effect_json));
    assert!(batch_validator.is_valid(&batch_json));

    let mut tampered_resource = resource_json;
    tampered_resource["resourceVersion"] = json!(0);
    assert!(!resource_validator.is_valid(&tampered_resource));
    let mut tampered_effect = effect_json;
    tampered_effect["state"] = json!("future_state");
    assert!(!effect_validator.is_valid(&tampered_effect));
    let mut unknown_batch = batch_json;
    unknown_batch["schema"] = json!("chio.economy.state-batch.v9");
    assert!(!batch_validator.is_valid(&unknown_batch));
    Ok(())
}

pub(crate) fn schema_validator(
    root: &std::path::Path,
    name: &str,
) -> Result<jsonschema::Validator, Box<dyn core::error::Error>> {
    let mut schemas = std::collections::BTreeMap::new();
    for schema_name in [
        "resource-head.v1.json",
        "effect-slot.v1.json",
        "state-batch.v1.json",
        "anchor-view.v1.json",
        "effect-dispatch-commit.v1.json",
    ] {
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(root.join(schema_name))?)?;
        let schema_id = schema
            .get("$id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("schema {schema_name} has no $id"))?;
        schemas.insert(schema_id.to_string(), schema);
    }
    let schema_id = match name {
        "resource-head.v1.json" => {
            "https://chio-protocol.dev/schemas/chio-economy/resource-head/v1"
        }
        "effect-slot.v1.json" => "https://chio-protocol.dev/schemas/chio-economy/effect-slot/v1",
        "state-batch.v1.json" => "https://chio-protocol.dev/schemas/chio-economy/state-batch/v1",
        "anchor-view.v1.json" => "https://chio-protocol.dev/schemas/chio-economy/anchor-view/v1",
        "effect-dispatch-commit.v1.json" => {
            "https://chio-protocol.dev/schemas/chio-economy/effect-dispatch-commit/v1"
        }
        _ => return Err(format!("unsupported economic schema {name}").into()),
    };
    let schema = schemas
        .get(schema_id)
        .ok_or_else(|| format!("schema {name} was not loaded"))?;
    Ok(jsonschema::options()
        .with_retriever(EconomicSchemaRetriever {
            schemas: schemas.clone(),
        })
        .build(schema)?)
}

#[derive(Clone)]
struct EconomicSchemaRetriever {
    schemas: std::collections::BTreeMap<String, serde_json::Value>,
}

impl jsonschema::Retrieve for EconomicSchemaRetriever {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<serde_json::Value, Box<dyn core::error::Error + Send + Sync>> {
        self.schemas
            .get(uri.as_str())
            .cloned()
            .ok_or_else(|| format!("schema not found: {uri}").into())
    }
}
