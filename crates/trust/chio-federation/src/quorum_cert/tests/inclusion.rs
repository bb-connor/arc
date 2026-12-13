use super::*;
use chio_keyring::verify_key_log_leaf_inclusion;
use serde_json::json;
use sha2::{Digest, Sha256};

struct UnavailableSealedLog;
impl log::sealed::Reader for UnavailableSealedLog {
    fn sealed_snapshot(&self) -> Result<Digest32, QuorumLogError> {
        Err(QuorumLogError::Unsealed)
    }
    fn sealed_leaf(&self, _: usize, _: usize) -> Result<(KeyLogLeafKind, Hash), QuorumLogError> {
        Err(QuorumLogError::Unsealed)
    }
    fn preceding_roster(
        &self,
        _: &str,
        _: LogPosition,
    ) -> Result<(Digest32, usize), QuorumLogError> {
        Err(QuorumLogError::Unsealed)
    }
    fn first_roster_index(&self, _: &str, _: Digest32) -> Result<usize, QuorumLogError> {
        Err(QuorumLogError::Unsealed)
    }
}

#[test]
fn leaf_of_one_kind_presented_as_another_fails_inclusion() {
    let canonical = br#"{"x":1}"#;
    let domains: [&[u8]; 4] = [
        b"chio.key-log.leaf.key-event.v1\0",
        b"chio.key-log.leaf.quorum-roster-link.v1\0",
        b"chio.key-log.leaf.quorum-epoch-checkpoint.v1\0",
        b"chio.key-log.leaf.quorum-completed-slot.v1\0",
    ];
    for (kind, domain) in KeyLogLeafKind::ALL.into_iter().zip(domains) {
        assert_eq!(kind.domain(), domain);
        let tree = ok(MerkleTree::from_leaves(&[ok(kind.leaf_input(canonical))]));
        let proof = ok(tree.inclusion_proof(0));
        let expected: [u8; 32] = Sha256::new()
            .chain_update([0])
            .chain_update(domain)
            .chain_update(canonical)
            .finalize()
            .into();
        assert_eq!(tree.root().as_bytes(), &expected);
        for claimed in KeyLogLeafKind::ALL {
            assert_eq!(
                verify_key_log_leaf_inclusion(claimed, canonical, &proof, &tree.root()).is_ok(),
                kind == claimed
            );
        }
    }
}

#[test]
fn interior_node_presented_as_a_leaf_fails_inclusion() {
    let inputs = [b"a", b"b"];
    let root = ok(MerkleTree::from_leaves(&inputs)).root();
    let proof = ok(ok(MerkleTree::from_leaves(&[root.as_bytes()])).inclusion_proof(0));
    for kind in KeyLogLeafKind::ALL {
        assert!(verify_key_log_leaf_inclusion(kind, root.as_bytes(), &proof, &root).is_err());
    }
}

#[test]
fn earlier_leaf_proven_in_a_larger_tree_still_precedes() {
    let f = Fixture::new();
    let first = f.log.proof(QuorumLogLeafKind::RosterLink, 0);
    let epoch = &f.epoch.inclusion;
    assert!(first.proof.tree_size > epoch.proof.tree_size);
    let earlier = ok(f
        .log
        .verify_inclusion(ok(f.roster.leaf_hash()).as_bytes(), &first));
    let later = ok(f
        .log
        .verify_inclusion(ok(f.epoch.checkpoint.body.leaf_hash()).as_bytes(), epoch));
    assert!(earlier < later);
    assert_eq!(earlier.get(), 1);
    assert_eq!(later.get(), 2);
}

#[test]
fn inclusion_against_an_unsealed_root_is_refused() {
    let f = Fixture::new();
    let result = verify_roster_chain(
        &f.roster.roster_digest,
        &f.links,
        &UnavailableSealedLog,
        &f.trust,
        &mut VerifiedRosterCache::new(),
    );
    assert!(matches!(
        result,
        Err(QuorumVerificationError::Log(QuorumLogError::Unsealed))
    ));
    let mut evidence = f.links.0[&f.roster.roster_digest].inclusion.clone();
    evidence.leaf_kind = QuorumLogLeafKind::CompletedSlot;
    assert!(f
        .log
        .verify_inclusion(ok(f.roster.leaf_hash()).as_bytes(), &evidence)
        .is_err());
}

#[test]
fn roster_link_leaf_is_the_roster_alone_and_ignores_acceptance_bytes() {
    let f = Fixture::new();
    let repeated = link(f.roster.clone(), &[1, 2, 3], None);
    let expected: [u8; 32] = Sha256::new()
        .chain_update([0])
        .chain_update(b"chio.key-log.leaf.quorum-roster-link.v1\0")
        .chain_update(ok(wire::canonical(&f.roster)))
        .finalize()
        .into();
    assert_eq!(ok(repeated.roster.leaf_hash()).as_bytes(), &expected);
    let changed = genesis(SCOPE, CLEARING, &[1, 2, 4]);
    assert_ne!(ok(changed.leaf_hash()).as_bytes(), &expected);
    let mut stale = changed;
    stale.roster_digest = f.roster.roster_digest;
    assert!(stale.leaf_hash().is_err());
}

#[test]
fn roster_and_link_tags_are_required_and_not_interchangeable() {
    let f = Fixture::new();
    let original = &f.links.0[&f.roster.roster_digest].link;
    assert_eq!(
        ok(QuorumRosterLinkV1::decode_canonical(&ok(wire::canonical(
            original
        )))),
        *original
    );
    let original = ok(serde_json::to_value(original));
    for tag in ["schema", "roster"] {
        for bad in [
            "",
            "future",
            if tag == "schema" {
                CHIO_QUORUM_ROSTER_SCHEMA
            } else {
                CHIO_QUORUM_ROSTER_LINK_SCHEMA
            },
        ] {
            let mut value = original.clone();
            let target = if tag == "schema" {
                &mut value
            } else {
                &mut value["roster"]
            };
            if bad.is_empty() {
                if let Some(map) = target.as_object_mut() {
                    map.remove("schema");
                }
            } else {
                target["schema"] = json!(bad);
            }
            assert!(serde_json::from_value::<QuorumRosterLinkV1>(value).is_err());
        }
    }
    let mut value = original.clone();
    value["rotation"] = json!(null);
    assert!(serde_json::from_value::<QuorumRosterLinkV1>(value).is_err());
    let mut value = original.clone();
    value["roster"]["predecessorRosterDigest"] = json!(null);
    assert!(serde_json::from_value::<QuorumRosterLinkV1>(value).is_err());
    let mut value = original;
    value["roster"]["validFrom"] = json!(1_u64 << 53);
    assert!(serde_json::from_value::<QuorumRosterLinkV1>(value).is_err());
}

#[test]
fn key_side_table_with_an_extra_or_missing_key_is_refused() {
    let f = Fixture::new();
    let mut link = f.links.0[&f.roster.roster_digest].link.clone();
    for seeds in [&[1, 2][..], &[1, 2, 3, 4], &[1, 2, 4]] {
        link.keys = ok(KeySet::from_untrusted_keys(
            seeds.iter().copied().map(public),
        ));
        assert!(link.validate().is_err());
    }
    assert!(KeySet::from_untrusted_entries([(public(2).id(), public(1))]).is_err());
    let mut keys = ok(serde_json::to_value(&link.keys));
    keys[public(2).id().to_hex()] = json!(public(1));
    assert!(serde_json::from_value::<KeySet>(keys).is_err());
}

#[test]
fn trust_store_with_an_empty_anchor_role_is_refused() {
    let f = Fixture::new();
    let pins = ok(DisjointRoleKeys::from_pins([
        (AuthorityRole::EpochAnchor, public(EPOCH)),
        (AuthorityRole::SlotAnchor, public(SLOT)),
    ]));
    let genesis = [(SCOPE.to_owned(), f.roster.roster_digest)];
    let epoch = public(EPOCH).id();
    let slot = public(SLOT).id();
    for (epochs, slots) in [
        (vec![], vec![slot]),
        (vec![epoch], vec![]),
        (vec![epoch], vec![epoch]),
        (vec![epoch, epoch], vec![slot]),
        (vec![slot], vec![epoch]),
    ] {
        assert!(QuorumTrustStore::new(genesis.clone(), &pins, epochs, slots).is_err());
    }
    assert!(QuorumTrustStore::new(
        genesis.clone().into_iter().chain(genesis),
        &pins,
        vec![epoch],
        vec![slot]
    )
    .is_err());
}

#[test]
fn anchor_key_equal_to_a_member_key_is_refused() {
    let f = Fixture::new();
    for (e, s) in [(1, SLOT), (EPOCH, 2)] {
        let pins = ok(DisjointRoleKeys::from_pins([
            (AuthorityRole::EpochAnchor, public(e)),
            (AuthorityRole::SlotAnchor, public(s)),
        ]));
        let store = ok(QuorumTrustStore::new(
            [(SCOPE.to_owned(), f.roster.roster_digest)],
            &pins,
            vec![public(e).id()],
            vec![public(s).id()],
        ));
        let result = verify_roster_chain(
            &f.roster.roster_digest,
            &f.links,
            &f.log,
            &store,
            &mut VerifiedRosterCache::new(),
        );
        assert!(matches!(
            result,
            Err(QuorumVerificationError::Trust(
                QuorumTrustError::RoleOverlap
            ))
        ));
    }
}

#[test]
fn unpinned_genesis_is_refused() {
    let f = Fixture::new();
    for pins in [
        vec![(SCOPE.into(), ZERO)],
        vec![("unrelated".into(), f.roster.roster_digest)],
    ] {
        assert!(verify_roster_chain(
            &f.roster.roster_digest,
            &f.links,
            &f.log,
            &trust(pins),
            &mut VerifiedRosterCache::new()
        )
        .is_err());
    }
}

#[test]
fn every_seat_must_accept_exactly_once_and_only_genesis_omits_rotation() {
    let f = Fixture::new();
    let target = f.roster.roster_digest;
    let mut cache = VerifiedRosterCache::new();
    ok(verify_roster_chain(
        &target, &f.links, &f.log, &f.trust, &mut cache,
    ));
    let original = &f.links.0[&target];
    let consents = original.link.acceptances.as_slice();
    let mut duplicate = consents.to_vec();
    duplicate.push(consents[2].clone());
    assert!(QuorumSignatures::try_from(duplicate).is_err());
    for change in 0..4 {
        let mut altered = original.clone();
        let mut entries = consents.to_vec();
        match change {
            0 => {
                let mut extra = entries[2].clone();
                extra.member_id = seat(3);
                entries.push(extra);
            }
            1 => entries[0].signature = entries[1].signature.clone(),
            2 => entries[2].member_id = seat(3),
            _ => altered.link.rotation = Some(f.proof.clone()),
        }
        altered.link.acceptances = ok(QuorumSignatures::try_from(entries));
        let mut links = Links::default();
        links.0.insert(target, altered);
        assert!(verify_roster_chain(&target, &links, &f.log, &f.trust, &mut cache).is_err());
    }
}

#[test]
fn anchor_evidence_is_checked_independently_of_the_leaf() {
    let mut f = Fixture::new();
    let member_signature = f.proof.signatures.as_slice()[0].signature.clone();
    let original = f.epoch.clone();
    f.epoch.checkpoint.signature = member_signature.clone();
    assert!(f.execute().is_err());
    f.epoch = original;
    let genuine = f.slot.clone();
    f.slot.checkpoint.signature = member_signature.clone();
    assert!(f.execute().is_err());
    f.slot = genuine.clone();
    let original = bound(&f.proof.body);
    f.slot.bound = Some(QuorumSlotCheckpointV1 {
        signature: member_signature,
        ..original.clone()
    });
    assert!(
        verify_historical_completed_authorization(&f.proof, &original, &f.slot, &f.history())
            .is_err()
    );
    f.slot = genuine;
    f.slot.inclusion = None;
    assert!(f.execute().is_err());
}
