//! Public roster wire, consent and trust configuration checks. Full chain
//! tests stay beside the sealed reader, whose implementation is closed.
use chio_core_types::crypto::{
    ensure_schema_role, verify_wrapped, AuthorityRole, DisjointRoleKeys, KeySet, Keypair,
    RoleSigner, Signer,
};
use chio_federation::quorum_cert::*;
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::Arc};

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|e| panic!("unexpected roster fixture error {e:?}"))
}

fn signer(index: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::QuorumMember,
        Arc::new(Keypair::from_seed(&[index; 32])),
    )
}

fn seat(index: u8) -> MemberId {
    ok(MemberId::try_from(format!("seat-{index}")))
}

fn roster() -> QuorumRosterV1 {
    let members = (1..=3)
        .map(|index| QuorumMemberV1 {
            member_id: seat(index),
            key: ok(signer(index).public_key()).id(),
        })
        .collect::<Vec<_>>();
    let mut roster = QuorumRosterV1 {
        schema: CHIO_QUORUM_ROSTER_SCHEMA.into(),
        roster_digest: Digest32::new([0; 32]),
        authority_scope: "treaty".into(),
        scope_id: "settlement.atlantic.v1".into(),
        rotation_scope_id: "governance.rotation.atlantic.v1".into(),
        allowed_domains: vec![
            QuorumAuthorizationDomain::ChannelClose,
            QuorumAuthorizationDomain::SettleCommitment,
        ],
        key_epoch: 1,
        threshold: 2,
        members: ok(QuorumMembers::try_from(members)),
        predecessor_roster_digest: None,
        retired_member_keys: vec![],
        valid_from: 1_000,
        valid_until: 2_000,
    };
    roster.roster_digest = ok(roster.recompute_roster_digest());
    ok(roster.validate());
    roster
}

fn link() -> QuorumRosterLinkV1 {
    let roster = roster();
    let mut keys = Vec::new();
    let mut signatures = Vec::new();
    for index in 1..=3 {
        let member = signer(index);
        let expected = RosterExpectation {
            roster_digest: roster.roster_digest,
            own_seat: seat(index),
        };
        signatures.push(ok(accept_roster(&roster, &expected, &member)));
        keys.push(ok(member.public_key()));
    }
    let link = QuorumRosterLinkV1 {
        schema: CHIO_QUORUM_ROSTER_LINK_SCHEMA.into(),
        roster,
        keys: ok(KeySet::from_untrusted_keys(keys)),
        acceptances: ok(QuorumSignatures::try_from(signatures)),
        rotation: None,
    };
    let bytes = ok(chio_core_types::canonical_json_bytes(&link));
    assert_eq!(ok(QuorumRosterLinkV1::decode_canonical(&bytes)), link);
    link
}

#[test]
fn roster_requires_each_members_independently_pinned_consent() {
    let link = link();
    for (member, consent) in link.roster.members.iter().zip(&link.acceptances) {
        ok(ensure_schema_role(
            CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA,
            AuthorityRole::QuorumMember,
        ));
        let public = link
            .keys
            .get(&member.key)
            .unwrap_or_else(|| panic!("missing test key"));
        let body = QuorumRosterAcceptanceBodyV1 {
            roster_digest: link.roster.roster_digest,
            member_id: member.member_id.clone(),
        };
        ok(verify_wrapped(
            public,
            CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA,
            &body,
            &consent.signature,
        ));
        let changed = QuorumRosterAcceptanceBodyV1 {
            roster_digest: Digest32::new([7; 32]),
            ..body
        };
        assert!(verify_wrapped(
            public,
            CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA,
            &changed,
            &consent.signature
        )
        .is_err());
    }
    for (own_seat, roster_digest) in [
        (seat(2), link.roster.roster_digest),
        (seat(1), Digest32::new([7; 32])),
    ] {
        let expected = RosterExpectation {
            own_seat,
            roster_digest,
        };
        assert!(matches!(
            accept_roster(&link.roster, &expected, &signer(1)),
            Err(QuorumSignerError::Seat)
        ));
    }
}

#[test]
fn roster_rejects_unknown_shape_and_invalid_contract_fields() {
    let base = roster();
    for (name, value) in [
        ("publicKey", json!(ok(signer(1).public_key()))),
        ("schema", json!("chio.quorum.roster.v9")),
        (
            "allowedDomains",
            json!(["chio.quorum.adjudication-panel-decision.v1"]),
        ),
        ("members", json!([])),
        ("predecessorRosterDigest", json!(null)),
    ] {
        let mut wire = ok(serde_json::to_value(&base));
        wire[name] = value;
        assert!(
            serde_json::from_value::<QuorumRosterV1>(wire).is_err(),
            "{name}"
        );
    }
    let mut stale = base.clone();
    stale.valid_until += 1;
    assert!(stale.validate().is_err());
    for i in 0..12 {
        let mut changed = base.clone();
        match i {
            0 => changed.allowed_domains.reverse(),
            1 => changed.allowed_domains.clear(),
            2 => changed
                .allowed_domains
                .push(QuorumAuthorizationDomain::SettleCommitment),
            3 => {
                changed.members = ok(QuorumMembers::try_from(
                    changed.members.as_slice()[..2].to_vec(),
                ))
            }
            4 => changed.authority_scope = "foreign".into(),
            5 => changed.predecessor_roster_digest = Some(base.roster_digest),
            6 => changed.key_epoch = 2,
            7 => changed
                .retired_member_keys
                .push(ok(signer(4).public_key()).id()),
            8 => changed.threshold = 3,
            9 => changed.scope_id = " padded".into(),
            10 => changed.valid_until = changed.valid_from,
            _ => changed.rotation_scope_id.clear(),
        }
        changed.roster_digest = ok(changed.recompute_roster_digest());
        assert!(changed.validate().is_err(), "case {i}");
    }
}

#[test]
fn two_seats_sharing_one_key_are_refused() {
    let mut members = roster().members.as_slice().to_vec();
    members[1].key = members[0].key;
    assert!(QuorumMembers::try_from(members.clone()).is_err());
    assert!(serde_json::from_value::<QuorumMembers>(json!(members)).is_err());
}

#[test]
fn missing_acceptance_is_refused() {
    let mut candidate = link();
    candidate.acceptances = ok(QuorumSignatures::try_from(
        candidate.acceptances.as_slice()[..2].to_vec(),
    ));
    assert!(candidate.validate().is_err());
}

#[test]
fn acceptance_by_a_non_member_is_refused() {
    let mut candidate = link();
    let mut outsider = candidate.acceptances.as_slice().to_vec();
    outsider[2].member_id = seat(4);
    candidate.acceptances = ok(QuorumSignatures::try_from(outsider));
    assert!(candidate.validate().is_err());
    let expected = RosterExpectation {
        roster_digest: candidate.roster.roster_digest,
        own_seat: seat(3),
    };
    assert!(accept_roster(&candidate.roster, &expected, &signer(4)).is_err());
}

#[test]
fn mislabelled_key_in_side_table_is_refused() {
    let original = link();
    let mut wire = ok(serde_json::to_value(&original));
    let key = ok(signer(1).public_key());
    wire["keys"][key.id().to_hex()] = json!(ok(signer(2).public_key()));
    assert!(serde_json::from_value::<QuorumRosterLinkV1>(wire).is_err());
    let pair = format!(r#""{}":"{}""#, key.id().to_hex(), key.to_text());
    let duplicate = format!("{{{pair},{pair}}}");
    assert!(serde_json::from_str::<KeySet>(&duplicate).is_err());
}

#[test]
fn roster_threshold_below_the_registry_is_refused() {
    for threshold in [0, 1, 256] {
        let mut changed = roster();
        changed.threshold = threshold;
        changed.roster_digest = ok(changed.recompute_roster_digest());
        assert!(changed.validate().is_err());
    }
}

#[test]
fn roster_longer_than_max_lifetime_is_refused() {
    let mut proposal = roster();
    proposal.valid_until = proposal.valid_from + MAX_ROSTER_LIFETIME_SECS;
    proposal.roster_digest = ok(proposal.recompute_roster_digest());
    ok(proposal.validate());
    proposal.valid_until += 1;
    proposal.roster_digest = ok(proposal.recompute_roster_digest());
    assert!(proposal.validate().is_err());
}

#[test]
fn signed_roster_numbers_enforce_ijson_boundaries() {
    let max = (1_u64 << 53) - 1;
    let mut late = roster();
    late.key_epoch = max;
    late.predecessor_roster_digest = Some(late.roster_digest);
    late.valid_from = max - 1;
    late.valid_until = max;
    late.roster_digest = ok(late.recompute_roster_digest());
    ok(late.validate());
    for field in ["keyEpoch", "validFrom", "validUntil"] {
        let mut wire = ok(serde_json::to_value(&late));
        wire[field] = json!(max + 1);
        assert!(serde_json::from_value::<QuorumRosterV1>(wire).is_err());
    }
}

#[test]
fn genesis_and_anchor_pins_are_not_interchangeable() {
    let genesis = roster();
    let epoch = Keypair::from_seed(&[42; 32]).public_key();
    let slot = Keypair::from_seed(&[43; 32]).public_key();
    let pins = ok(DisjointRoleKeys::from_pins([
        (AuthorityRole::EpochAnchor, epoch.clone()),
        (AuthorityRole::SlotAnchor, slot.clone()),
    ]));
    let scope = (genesis.scope_id, genesis.roster_digest);
    ok(QuorumTrustStore::new(
        [scope.clone()],
        &pins,
        vec![epoch.id()],
        vec![slot.id()],
    ));
    assert!(
        QuorumTrustStore::new([scope.clone()], &pins, vec![slot.id()], vec![epoch.id()]).is_err()
    );
    assert!(QuorumTrustStore::new(
        [scope.clone(), scope],
        &pins,
        vec![epoch.id()],
        vec![slot.id()]
    )
    .is_err());
}

#[test]
fn roster_registry_has_one_exact_row_for_every_ladder_quorum_action() {
    let ladder = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/CHIO_LADDER.md"
    ));
    let mut rows = Vec::new();
    for fragment in ladder.split("```json\n").skip(1) {
        let (block, _) = fragment
            .split_once("\n```")
            .unwrap_or_else(|| panic!("unclosed ladder JSON block"));
        let value: Value = ok(serde_json::from_str(block));
        if let Some(actions) = value.get("action_classes").and_then(Value::as_array) {
            rows.extend(
                actions
                    .iter()
                    .filter(|row| row["co_sign"] == "n_of_m")
                    .cloned(),
            );
        }
    }
    let registrations = registered_quorum_actions();
    assert_eq!(rows.len(), registrations.len());
    let mut classes = BTreeSet::new();
    for row in &rows {
        let id = row["id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing ladder action id"));
        assert!(classes.insert(id));
        let registration = registrations
            .iter()
            .find(|entry| entry.ladder_action_class == id)
            .unwrap_or_else(|| panic!("missing registration for {id}"));
        assert_eq!(row["consistency_anchor"], "quorum-certificate", "{id}");
        if registration.domain == QuorumAuthorizationDomain::RosterRotate {
            assert_eq!(row["title"], "Quorum roster rotation");
        }
        assert_eq!(
            row["co_sign_quorum"],
            json!({"n":registration.size.threshold(),"m":registration.size.members(),"scope":registration.quorum_scope})
        );
        let actual = chio_core_types::sha256_hex(&ok(chio_core_types::canonical_json_bytes(row)));
        assert_eq!(
            actual,
            ok(registration.ladder_contract_digest()).to_hex(),
            "{id}"
        );
    }
}
