//! Public signed checkpoint contracts. A verified burn only authorizes
//! closing an existing binding. Execution always requires the sealed reader.
use chio_core_types::capability::scope::MonetaryAmount;
use chio_core_types::crypto::{
    sign_wrapped, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner, Signer,
};
use chio_federation::quorum_cert::*;
use serde_json::json;
use std::sync::Arc;

const MAX: u64 = (1_u64 << 53) - 1;
const ZERO: Digest32 = Digest32::new([0; 32]);

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|e| panic!("unexpected checkpoint fixture error {e:?}"))
}

fn action() -> QuorumActionPreimageV1 {
    QuorumActionPreimageV1::ChannelClose(QuorumChannelCloseActionV1 {
        schema: CHIO_QUORUM_CHANNEL_CLOSE_ACTION_SCHEMA.into(),
        close_body_digest: "11".repeat(32),
        effective_close_digest: "33".repeat(32),
        channel_id: "channel.ch-974".into(),
        final_state_digest: "22".repeat(32),
        final_state_sequence: MAX,
        final_cumulative_owed: MonetaryAmount {
            units: MAX,
            currency: "USD".into(),
        },
        channel_state_version: MAX,
        escrow_reservation_version: MAX,
        token_base_unit_release: "0".into(),
        publisher_fence: MAX,
        lifecycle_fence: MAX,
    })
}

fn authorization() -> QuorumAuthorizationBodyV1 {
    let a = action();
    let row = quorum_registration(a.domain());
    let mut b = QuorumAuthorizationBodyV1 {
        schema: CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA.into(),
        authorization_id: ZERO,
        domain: a.domain(),
        ladder_action_class: row.ladder_action_class.into(),
        ladder_contract_digest: ok(row.ladder_contract_digest()),
        quorum_n: row.size.threshold(),
        quorum_m: row.size.members(),
        quorum_scope: row.quorum_scope.into(),
        scope_id: "treaty".into(),
        resource_id: a.resource_id().into(),
        resource_version: a.resource_version(),
        resource_fence: a.resource_fence(),
        action_digest: ok(a.action_digest()),
        roster_digest: Digest32::new([9; 32]),
        key_epoch: MAX,
        issued_at: MAX - 10,
        expires_at: MAX,
    };
    b.authorization_id = ok(b.recompute_authorization_id());
    ok(b.validate_action_preimage(&a));
    b
}

fn anchor() -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::SlotAnchor,
        Arc::new(Keypair::from_seed(&[9; 32])),
    )
}

fn trust() -> QuorumTrustStore {
    let epoch = Keypair::from_seed(&[10; 32]).public_key();
    let slot = ok(anchor().public_key());
    let pins = ok(DisjointRoleKeys::from_pins([
        (AuthorityRole::EpochAnchor, epoch.clone()),
        (AuthorityRole::SlotAnchor, slot.clone()),
    ]));
    ok(QuorumTrustStore::new(
        [("treaty".into(), Digest32::new([8; 32]))],
        &pins,
        vec![epoch.id()],
        vec![slot.id()],
    ))
}

fn signed(body: QuorumSlotCheckpointBodyV1) -> QuorumSlotCheckpointV1 {
    let signature = ok(sign_wrapped(
        &anchor(),
        CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA,
        &body,
    ))
    .0
    .signature;
    QuorumSlotCheckpointV1 { body, signature }
}

fn binding(b: &QuorumAuthorizationBodyV1) -> QuorumSlotCheckpointBodyV1 {
    QuorumSlotCheckpointBodyV1 {
        schema: CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA.into(),
        anchor_id: "slot-anchor".into(),
        slot_id: ok(quorum_authorization_slot_id(b)),
        slot_version: 1,
        predecessor_checkpoint_id: None,
        domain: b.domain,
        scope_id: b.scope_id.clone(),
        resource_id: b.resource_id.clone(),
        resource_version: b.resource_version,
        resource_fence: b.resource_fence,
        ladder_action_class: b.ladder_action_class.clone(),
        authorization_id: b.authorization_id,
        action_digest: b.action_digest,
        roster_digest: b.roster_digest,
        key_epoch: b.key_epoch,
        session_id: ok(quorum_authorization_session_id(b)),
        signing_message_digest: ok(signing_message_digest(b)),
        clock_high_water: MAX - 8,
        anchor_key_id: ok(anchor().public_key()).id(),
        state: QuorumSlotState::Bound,
    }
}

#[test]
fn signed_quorum_numbers_enforce_ijson_boundaries() {
    let original = action();
    ok(original.action_digest());
    for i in 0..7 {
        let mut bad = original.clone();
        let QuorumActionPreimageV1::ChannelClose(ref mut close) = bad else {
            panic!("wrong channel fixture")
        };
        match i {
            0 => close.final_state_sequence = MAX + 1,
            1 => close.final_cumulative_owed.units = MAX + 1,
            2 => close.channel_state_version = MAX + 1,
            3 => close.escrow_reservation_version = MAX + 1,
            4 => close.publisher_fence = MAX + 1,
            5 => close.lifecycle_fence = MAX + 1,
            _ => close.final_cumulative_owed.currency = "usd".into(),
        }
        assert!(bad.action_digest().is_err());
    }
    let b = authorization();
    for field in [
        "resourceVersion",
        "resourceFence",
        "keyEpoch",
        "issuedAt",
        "expiresAt",
    ] {
        let mut invalid = ok(serde_json::to_value(&b));
        invalid[field] = json!(MAX + 1);
        assert!(
            serde_json::from_value::<QuorumAuthorizationBodyV1>(invalid).is_err(),
            "{field}"
        );
    }
    let mut checkpoint = binding(&b);
    checkpoint.clock_high_water = MAX;
    ok(checkpoint.validate());
    for field in [
        "slotVersion",
        "resourceVersion",
        "resourceFence",
        "keyEpoch",
        "clockHighWater",
    ] {
        let mut invalid = ok(serde_json::to_value(&checkpoint));
        invalid[field] = json!(MAX + 1);
        assert!(
            serde_json::from_value::<QuorumSlotCheckpointBodyV1>(invalid).is_err(),
            "{field}"
        );
    }
    let epoch = QuorumEpochCheckpointBodyV1 {
        schema: CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA.into(),
        anchor_id: "epoch-anchor".into(),
        scope_id: b.scope_id.clone(),
        key_epoch: MAX,
        active_roster_digest: b.roster_digest,
        activation_fence: MAX,
        checkpoint_sequence: MAX,
        clock_high_water: MAX,
        anchor_key_id: Keypair::from_seed(&[10; 32]).public_key().id(),
        predecessor_checkpoint_id: Some(Digest32::new([5; 32])),
        rotation_authorization_id: Some(Digest32::new([6; 32])),
        rotation_signer_set_digest: Some(Digest32::new([7; 32])),
    };
    ok(epoch.validate());
    let encoded = ok(serde_json::to_value(&epoch));
    assert_eq!(
        ok(serde_json::from_value::<QuorumEpochCheckpointBodyV1>(
            encoded.clone()
        )),
        epoch
    );
    for field in [
        "keyEpoch",
        "activationFence",
        "checkpointSequence",
        "clockHighWater",
    ] {
        let mut invalid = encoded.clone();
        invalid[field] = json!(MAX + 1);
        assert!(
            serde_json::from_value::<QuorumEpochCheckpointBodyV1>(invalid).is_err(),
            "{field}"
        );
    }
    for field in [
        "predecessorCheckpointId",
        "rotationAuthorizationId",
        "rotationSignerSetDigest",
    ] {
        let mut invalid = encoded.clone();
        assert!(invalid
            .as_object_mut()
            .unwrap_or_else(|| panic!("epoch object"))
            .remove(field)
            .is_some());
        assert!(
            serde_json::from_value::<QuorumEpochCheckpointBodyV1>(invalid).is_err(),
            "{field}"
        );
    }
}

#[test]
fn slot_checkpoint_validation_refuses_each_malformed_shape() {
    let bound = binding(&authorization());
    ok(bound.validate());
    let wire = ok(serde_json::to_value(&bound));
    for (name, invalid) in [
        (
            "schema",
            json!("chio.quorum.authorization-slot-checkpoint.v9"),
        ),
        ("domain", json!(QuorumAuthorizationDomain::SettleCommitment)),
        ("slotId", json!(ZERO)),
        ("sessionId", json!(ZERO)),
        ("slotVersion", json!(2)),
        ("predecessorCheckpointId", json!(ZERO)),
        ("predecessorCheckpointId", json!(null)),
        ("resourceFence", json!(1)),
        ("clockHighWater", json!(MAX + 1)),
        ("anchorKeyId", json!("11")),
        ("anchorId", json!(" broken")),
        ("state", json!({"status":"bound","signerSetDigest":ZERO})),
        (
            "state",
            json!({"status":"completed","availabilityReceipt":"archive"}),
        ),
        (
            "state",
            json!({"status":"burned","availabilityReceipt":"archive"}),
        ),
        ("state", json!("completed")),
    ] {
        let mut changed = wire.clone();
        changed[name] = invalid;
        assert!(
            serde_json::from_value::<QuorumSlotCheckpointBodyV1>(changed).is_err(),
            "{name}"
        );
    }
    let mut terminal = bound.clone();
    terminal.state = QuorumSlotState::Completed {
        signer_set_digest: Digest32::new([3; 32]),
        availability_receipt: "archive".into(),
    };
    terminal.slot_version = 2;
    terminal.predecessor_checkpoint_id = Some(ok(signed(bound).checkpoint_id()));
    ok(terminal.validate());
    for state in [
        json!({"status":"completed","signerSetDigest":ZERO}),
        json!({"status":"completed","signerSetDigest":ZERO,"availabilityReceipt":" padded"}),
        json!({"status":"completed","signerSetDigest":ZERO,"availabilityReceipt":null}),
        json!({"status":"bound"}),
    ] {
        let mut altered = ok(serde_json::to_value(&terminal));
        altered["state"] = state;
        assert!(serde_json::from_value::<QuorumSlotCheckpointBodyV1>(altered).is_err());
    }
}

#[test]
fn signed_burn_preserves_the_original_binding_and_clock() {
    let b = authorization();
    let original = signed(binding(&b));
    let trust = trust();
    assert!(verify_quorum_authorization_slot_burn(&b, &original, &trust, MAX - 9).is_err());
    let request = ok(verify_quorum_authorization_slot_burn(
        &b,
        &original,
        &trust,
        MAX - 4,
    ));
    let mut terminal = original.body.clone();
    terminal.state = QuorumSlotState::Burned;
    terminal.slot_version = 2;
    terminal.predecessor_checkpoint_id = Some(request.expected_bound_checkpoint_id());
    terminal.clock_high_water = request.clock_high_water();
    let current = QuorumAnchoredSlot {
        checkpoint: signed(terminal.clone()),
        bound: Some(original.clone()),
        authorization_blob: None,
        inclusion: None,
    };
    ok(verify_burned_quorum_authorization_slot(
        &b,
        &original,
        &current,
        &trust,
        MAX - 4,
    ));
    for i in 0..8 {
        let mut altered = terminal.clone();
        match i {
            0 => altered.predecessor_checkpoint_id = Some(ZERO),
            1 => altered.anchor_id.push('x'),
            2 => altered.action_digest = ZERO,
            3 => altered.roster_digest = ZERO,
            4 => altered.key_epoch -= 1,
            5 => altered.clock_high_water = MAX - 9,
            6 => altered.clock_high_water = MAX - 3,
            _ => altered.anchor_key_id = Keypair::from_seed(&[10; 32]).public_key().id(),
        }
        let changed = QuorumAnchoredSlot {
            checkpoint: signed(altered),
            ..current.clone()
        };
        assert!(
            verify_burned_quorum_authorization_slot(&b, &original, &changed, &trust, MAX - 4)
                .is_err(),
            "{i}"
        );
    }
    let mut invalid = current;
    invalid.authorization_blob = Some(vec![1]);
    assert!(
        verify_burned_quorum_authorization_slot(&b, &original, &invalid, &trust, MAX - 4).is_err()
    );
}

#[test]
fn burn_summary_requires_unique_sorted_ids_and_the_exact_old_scope() {
    let a = Digest32::new([1; 32]);
    let b = Digest32::new([2; 32]);
    let summary = ok(QuorumSessionBurnSummaryV1::new("scope", 1, vec![b, a]));
    assert_eq!(summary.burned_session_ids, vec![a, b]);
    assert!(QuorumSessionBurnSummaryV1::new("scope", 1, vec![a, a]).is_err());
    let mut changed = summary.clone();
    changed.scope_id.push('x');
    assert!(changed.validate().is_err());
    let mut changed = summary.clone();
    changed.burned_session_ids.reverse();
    assert!(changed.validate().is_err());
    let mut invalid = ok(serde_json::to_value(&summary));
    invalid["liveSessionCount"] = json!(1);
    assert!(serde_json::from_value::<QuorumSessionBurnSummaryV1>(invalid).is_err());
}
