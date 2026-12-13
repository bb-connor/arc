use super::*;
use std::collections::BTreeSet;

const OLD: [u8; 5] = [1, 2, 3, 4, 5];
const NEW: [u8; 5] = [6, 2, 3, 4, 5];

fn successor(previous: &QuorumRosterV1, seeds: &[u8], start: u64) -> QuorumRosterV1 {
    let new_members = members(seeds);
    let old: BTreeSet<_> = previous.members.iter().map(|m| m.key).collect();
    let new: BTreeSet<_> = new_members.iter().map(|m| m.key).collect();
    let mut roster = QuorumRosterV1 {
        key_epoch: previous.key_epoch + 1,
        predecessor_roster_digest: Some(previous.roster_digest),
        members: new_members,
        retired_member_keys: old.difference(&new).copied().collect(),
        valid_from: start,
        valid_until: start + 200,
        ..previous.clone()
    };
    roster.roster_digest = ok(roster.recompute_roster_digest());
    roster
}

fn rotation(
    old: &QuorumRosterV1,
    next: &QuorumRosterV1,
    authority: &QuorumRosterV1,
    seeds: &[u8],
    issued: u64,
) -> (
    QuorumAuthorizationV1,
    QuorumRosterRotateActionV1,
    QuorumSessionBurnSummaryV1,
) {
    let previous = epoch(old, &mut TestLog::default());
    let burns = ok(QuorumSessionBurnSummaryV1::new(
        &old.scope_id,
        old.key_epoch,
        vec![Digest32::new([7; 32])],
    ));
    let action = QuorumRosterRotateActionV1 {
        schema: CHIO_QUORUM_ROSTER_ROTATE_ACTION_SCHEMA.into(),
        predecessor_roster_digest: old.roster_digest.to_hex(),
        new_roster_digest: next.roster_digest.to_hex(),
        scope_id: old.scope_id.clone(),
        current_key_epoch: old.key_epoch,
        new_key_epoch: next.key_epoch,
        current_checkpoint_sequence: 1,
        current_checkpoint_digest: ok(previous.checkpoint.checkpoint_id()).to_hex(),
        activation_fence: 2,
        old_session_burn_root: burns.burn_root.to_hex(),
    };
    let mut auth = body(
        authority,
        ROTATE,
        Some(&QuorumActionPreimageV1::RosterRotate(action.clone())),
    );
    auth.issued_at = issued;
    auth.expires_at = issued + 100;
    auth.authorization_id = ok(auth.recompute_authorization_id());
    (certificate(auth, seeds), action, burns)
}

fn rotating() -> (
    Fixture,
    QuorumRosterV1,
    QuorumRosterRotateActionV1,
    QuorumSessionBurnSummaryV1,
) {
    let old = genesis(SCOPE, ROTATE, &OLD);
    let next = successor(&old, &NEW, 120);
    let (proof, action, burns) = rotation(&old, &next, &old, &OLD, 100);
    let mut f = Fixture::with_proof(old, proof.clone(), &OLD);
    f.log.insert_link(
        &mut f.links,
        link(next.clone(), &NEW, Some(proof)),
        Some(action.clone()),
    );
    (f, next, action, burns)
}

#[test]
fn epoch_advance_reads_quorum_size_from_registry() {
    let (f, next, action, burns) = rotating();
    let advance = ok(verify_quorum_epoch_advance(
        &f.epoch,
        &next,
        ok(f.execute()),
        &action,
        &burns,
        &f.history(),
        120,
    ));
    assert_eq!(advance.expected_checkpoint_sequence(), 2);
    assert_eq!(
        advance.rotation_authorization_id(),
        f.proof.body.authorization_id
    );
    assert_eq!(
        advance.rotation_signer_set_digest(),
        ok(f.proof.signatures.signer_set_digest())
    );
    let changed = ok(QuorumSessionBurnSummaryV1::new(SCOPE, 1, vec![]));
    assert!(verify_quorum_epoch_advance(
        &f.epoch,
        &next,
        ok(f.execute()),
        &action,
        &changed,
        &f.history(),
        120
    )
    .is_err());
    assert!(QuorumSessionBurnSummaryV1::new(SCOPE, 1, vec![ZERO, ZERO]).is_err());
    let mut forged = action;
    forged.activation_fence += 1;
    assert!(verify_quorum_epoch_advance(
        &f.epoch,
        &next,
        ok(f.execute()),
        &forged,
        &burns,
        &f.history(),
        120
    )
    .is_err());
}

#[test]
fn cached_roster_cannot_bypass_link_evidence() {
    let (f, next, _, _) = rotating();
    let mut cache = VerifiedRosterCache::new();
    let target = next.roster_digest;
    let verify = |links: &Links, cache: &mut VerifiedRosterCache| {
        verify_roster_chain(&target, links, &f.log, &f.trust, cache)
    };
    ok(verify_roster_chain(
        &f.roster.roster_digest,
        &f.links,
        &f.log,
        &f.trust,
        &mut cache,
    ));
    ok(verify(&f.links, &mut cache));
    roster::CHECKS.with(|counts| counts.set((0, 0)));
    ok(verify(&f.links, &mut cache));
    assert_eq!(roster::CHECKS.with(Cell::get), (5, 1));
    let original = &f.links.0[&target];
    for change in 0..10 {
        let mut bad = original.clone();
        match change {
            0..=4 => {
                let mut consents = bad.link.acceptances.as_slice().to_vec();
                consents[change].signature = f.proof.signatures.as_slice()[0].signature.clone();
                bad.link.acceptances = ok(QuorumSignatures::try_from(consents));
            }
            5 => bad.link.keys = ok(KeySet::from_untrusted_keys(OLD.map(public))),
            6 => bad.link.rotation = None,
            7 => bad.rotation_action = None,
            8 => bad.inclusion.proof.leaf_index = 0,
            _ => {
                let mut certificate = f.proof.clone();
                certificate.signatures = ok(QuorumSignatures::try_from(votes(
                    &certificate.body,
                    &[1, 2, 9],
                )));
                bad.link.rotation = Some(certificate);
            }
        }
        let mut links = f.links.clone();
        links.0.insert(target, bad);
        assert!(verify(&links, &mut cache).is_err(), "mutation {change}");
    }
    let other = trust(vec![(SCOPE.into(), f.roster.roster_digest)]);
    assert!(verify_roster_chain(&target, &f.links, &f.log, &other, &mut cache).is_err());
    let mut changed = f.log.clone();
    changed.push(QuorumLogLeafKind::EpochCheckpoint, &f.epoch.checkpoint.body);
    assert!(verify_roster_chain(&target, &f.links, &changed, &f.trust, &mut cache).is_err());
}

#[test]
fn retired_key_reseated_in_a_later_roster_is_refused() {
    let (mut f, next, _, _) = rotating();
    let verified = ok(f.history().roster(&next.roster_digest));
    assert_eq!(verified.retired(), &BTreeSet::from([public(1).id()]));
    let bad = successor(&next, &OLD, 160);
    let (proof, action, _) = rotation(&next, &bad, &next, &NEW, 140);
    f.log.insert_link(
        &mut f.links,
        link(bad.clone(), &OLD, Some(proof)),
        Some(action),
    );
    assert!(f.history().roster(&bad.roster_digest).is_err());
}

#[test]
fn removed_members_signature_completed_after_the_rotation_position_is_refused() {
    let (mut f, _, _, _) = rotating();
    let original = bound(&f.proof.body);
    let earlier = ok(verify_historical_completed_authorization(
        &f.proof,
        &original,
        &f.slot,
        &f.history(),
    ));
    assert_eq!(earlier.completed_at(), 110);
    let late = completed(&f.proof, &mut f.log);
    assert!(
        verify_historical_completed_authorization(&f.proof, &original, &late, &f.history())
            .is_err()
    );
    f.log.missing = Some(1);
    assert!(
        verify_historical_completed_authorization(&f.proof, &original, &f.slot, &f.history())
            .is_err()
    );
}

#[test]
fn retired_rotation_roster_backdating_issued_at_cannot_rotate() {
    let governance = genesis("governance", ROTATE, &OLD);
    let rotated = successor(&governance, &NEW, 120);
    let mut old = genesis(SCOPE, CLEARING, &[21, 22, 23]);
    old.rotation_scope_id = governance.scope_id.clone();
    old.roster_digest = ok(old.recompute_roster_digest());
    let next = successor(&old, &[21, 22, 24], 160);
    let store = trust(vec![
        (SCOPE.into(), old.roster_digest),
        ("governance".into(), governance.roster_digest),
    ]);
    for (signer, seeds, time, expected) in
        [(&governance, &OLD, 100, false), (&rotated, &NEW, 130, true)]
    {
        let mut links = Links::default();
        let mut log = TestLog::default();
        log.insert_link(&mut links, link(governance.clone(), &OLD, None), None);
        log.insert_link(&mut links, link(old.clone(), &[21, 22, 23], None), None);
        let (proof, action, _) = rotation(&governance, &rotated, &governance, &OLD, 100);
        log.insert_link(
            &mut links,
            link(rotated.clone(), &NEW, Some(proof)),
            Some(action),
        );
        let (proof, action, _) = rotation(&old, &next, signer, seeds, time);
        log.insert_link(
            &mut links,
            link(next.clone(), &[21, 22, 24], Some(proof)),
            Some(action),
        );
        let result = verify_roster_chain(
            &next.roster_digest,
            &links,
            &log,
            &store,
            &mut VerifiedRosterCache::new(),
        );
        assert_eq!(result.is_ok(), expected);
    }
}

#[test]
fn skipped_epoch_or_changed_bindings_or_invalid_window_is_refused() {
    let old = genesis(SCOPE, ROTATE, &OLD);
    let store = trust(vec![(old.scope_id.clone(), old.roster_digest)]);
    for change in 0..10 {
        let mut next = successor(&old, &NEW, 120);
        let mut issued = 100;
        match change {
            0 => next.key_epoch += 1,
            1 => next.scope_id = "other".into(),
            2 => next.rotation_scope_id = "other".into(),
            3 => {
                next.allowed_domains = vec![
                    QuorumAuthorizationDomain::GovernanceCaseEnforceSanction,
                    ROTATE,
                ]
            }
            4 => next.retired_member_keys.clear(),
            5 => issued = 89,
            6 => {
                issued = 300;
                next.valid_from = 300;
            }
            7 => next.valid_from = 99,
            8 => next.valid_until = next.valid_from + MAX_ROSTER_LIFETIME_SECS + 1,
            _ => next.key_epoch = 4097,
        }
        next.roster_digest = ok(next.recompute_roster_digest());
        if change == 8 {
            assert!(next.validate().is_err());
            continue;
        }
        let mut log = TestLog::default();
        let mut links = Links::default();
        log.insert_link(&mut links, link(old.clone(), &OLD, None), None);
        // For a skipped epoch, the action itself may advance only one step.
        let mut action_target = next.clone();
        action_target.key_epoch = old.key_epoch + 1;
        let (proof, action, _) = rotation(&old, &action_target, &old, &OLD, issued);
        log.insert_link(
            &mut links,
            link(next.clone(), &NEW, Some(proof)),
            Some(action),
        );
        assert!(
            verify_roster_chain(
                &next.roster_digest,
                &links,
                &log,
                &store,
                &mut VerifiedRosterCache::new()
            )
            .is_err(),
            "mutation {change}"
        );
    }
}

#[test]
fn successor_link_positioned_before_its_predecessor_is_refused() {
    let (f, next, action, _) = rotating();
    let mut log = TestLog::default();
    let mut links = Links::default();
    log.insert_link(
        &mut links,
        link(next.clone(), &NEW, Some(f.proof)),
        Some(action),
    );
    log.insert_link(&mut links, link(f.roster, &OLD, None), None);
    assert!(verify_roster_chain(
        &next.roster_digest,
        &links,
        &log,
        &f.trust,
        &mut VerifiedRosterCache::new()
    )
    .is_err());
}

#[test]
fn cross_scope_recursion_beyond_two_is_refused() {
    // A -> B -> C -> D. A valid B chain is exactly two changes of
    // authority. Its cache entry cannot make A admissible.
    let mut links = Links::default();
    let mut log = TestLog::default();
    let mut chain = Vec::new();
    let mut pins = Vec::new();
    for (scope, rotation_scope) in [("D", "D"), ("C", "D"), ("B", "C"), ("A", "B")] {
        let mut old = genesis(scope, ROTATE, &OLD);
        old.rotation_scope_id = rotation_scope.into();
        old.roster_digest = ok(old.recompute_roster_digest());
        pins.push((scope.into(), old.roster_digest));
        log.insert_link(&mut links, link(old.clone(), &OLD, None), None);
        chain.push(old);
    }
    let store = trust(pins);
    let mut authority = chain[0].clone();
    let mut seeds = &OLD;
    let mut digests = Vec::new();
    for old in chain.iter().skip(1) {
        let next = successor(old, &NEW, 110);
        let (proof, action, _) = rotation(old, &next, &authority, seeds, 110);
        log.insert_link(
            &mut links,
            link(next.clone(), &NEW, Some(proof)),
            Some(action),
        );
        digests.push(next.roster_digest);
        authority = next;
        seeds = &NEW;
    }
    let mut cache = VerifiedRosterCache::new();
    ok(verify_roster_chain(
        &digests[1],
        &links,
        &log,
        &store,
        &mut cache,
    ));
    assert!(verify_roster_chain(&digests[2], &links, &log, &store, &mut cache).is_err());
    assert!(verify_roster_chain(
        &digests[2],
        &links,
        &log,
        &store,
        &mut VerifiedRosterCache::new()
    )
    .is_err());
}

#[test]
fn certificate_for_epoch_k_is_refused_against_epoch_k_plus_one_with_the_same_keys() {
    let old = genesis(SCOPE, ROTATE, &OLD);
    let next = successor(&old, &OLD, 120);
    let (proof, action, _) = rotation(&old, &next, &old, &OLD, 100);
    let mut f = Fixture::with_proof(old, proof.clone(), &OLD);
    f.log.insert_link(
        &mut f.links,
        link(next.clone(), &OLD, Some(proof.clone())),
        Some(action),
    );
    let verified = ok(f.history().roster(&next.roster_digest));
    ok(verify::verify_quorum_signatures(&proof, &f.verify()));
    assert!(verify::verify_quorum_signatures(&proof, &verified).is_err());
    let mut replaced = proof;
    replaced.body.key_epoch = next.key_epoch;
    replaced.body.roster_digest = next.roster_digest;
    replaced.body.issued_at = 120;
    replaced.body.authorization_id = ok(replaced.body.recompute_authorization_id());
    assert!(verify::verify_quorum_signatures(&replaced, &verified).is_err());
}

#[test]
fn fork_two_successors_execution_follows_the_anchor_and_refuses_the_other() {
    let governance = genesis("governance", ROTATE, &OLD);
    let mut old = genesis(SCOPE, CLEARING, &[11, 12, 13]);
    old.rotation_scope_id = governance.scope_id.clone();
    old.roster_digest = ok(old.recompute_roster_digest());
    let mut f = Fixture::with_proof(
        old.clone(),
        certificate(body(&old, CLEARING, Some(&clearing())), &[11, 12, 13]),
        &[11, 12, 13],
    );
    f.trust = trust(vec![
        (SCOPE.into(), old.roster_digest),
        ("governance".into(), governance.roster_digest),
    ]);
    f.log
        .insert_link(&mut f.links, link(governance.clone(), &OLD, None), None);
    let fork = successor(&old, &[11, 12, 14], 100);
    let next = successor(&old, &[11, 12, 15], 100);
    let (other_action, action, _) = rotation(&old, &fork, &governance, &OLD, 100);
    f.log.insert_link(
        &mut f.links,
        link(fork.clone(), &[11, 12, 14], Some(other_action)),
        Some(action),
    );
    let (selected_action, action, _) = rotation(&old, &next, &governance, &OLD, 100);
    f.log.insert_link(
        &mut f.links,
        link(next.clone(), &[11, 12, 15], Some(selected_action.clone())),
        Some(action),
    );
    let mut anchored = f.epoch.checkpoint.body.clone();
    anchored.active_roster_digest = next.roster_digest;
    anchored.key_epoch = next.key_epoch;
    anchored.clock_high_water = 101;
    anchored.checkpoint_sequence = 2;
    anchored.activation_fence = 2;
    anchored.predecessor_checkpoint_id = Some(ok(f.epoch.checkpoint.checkpoint_id()));
    anchored.rotation_authorization_id = Some(selected_action.body.authorization_id);
    anchored.rotation_signer_set_digest = Some(ok(selected_action.signatures.signer_set_digest()));
    f.epoch.inclusion = f.log.push(QuorumLogLeafKind::EpochCheckpoint, &anchored);
    f.epoch.checkpoint = QuorumEpochCheckpointV1 {
        signature: sign(
            &signer(AuthorityRole::EpochAnchor, EPOCH),
            CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA,
            &anchored,
        ),
        body: anchored,
    };
    let other = certificate(body(&fork, CLEARING, Some(&clearing())), &[11, 12, 14]);
    f.proof = certificate(body(&next, CLEARING, Some(&clearing())), &[11, 12, 15]);
    f.slot = completed(&f.proof, &mut f.log);
    ok(verify::verify_quorum_signatures(
        &other,
        &ok(f.history().roster(&fork.roster_digest)),
    ));
    let selected = ok(f.execute());
    assert_eq!(selected.roster_digest(), next.roster_digest);
    let before = f.slot_reads.get();
    assert!(verify_for_execution(&other, &f.expected(), &f.context(), 120).is_err());
    assert_eq!(f.slot_reads.get(), before);
}
