use super::super::verify::verify_quorum_signatures;
use super::*;
use serde_json::json;

#[test]
fn slot_cardinality_and_member_keys_are_distinct() {
    // Exercise every registered domain once and enumerate every t-subset.
    let actions = registered_quorum_actions();
    let mut seen = std::collections::HashSet::new();
    assert_eq!(actions.len(), 7);
    for row in actions {
        assert!(seen.insert(row.domain));
        let seeds: Vec<u8> = (1..=ok(u8::try_from(row.size.members()))).collect();
        let roster = genesis(SCOPE, row.domain, &seeds);
        let body = body(&roster, row.domain, None);
        let proof = certificate(body.clone(), &seeds);
        let fixture = Fixture::with_proof(roster.clone(), proof.clone(), &seeds);
        check_roster_acceptances(&fixture, &seeds);
        let t = usize::from(row.size.threshold());
        let pool = votes(&body, &seeds);
        let mut cache = VerifiedRosterCache::new();
        for _ in 0..2 {
            let verified = ok(verify_roster_chain(
                &roster.roster_digest,
                &fixture.links,
                &fixture.log,
                &fixture.trust,
                &mut cache,
            ));
            for mask in 0usize..(1usize << seeds.len()) {
                let subset: Vec<_> = pool
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1usize << *i) != 0)
                    .map(|(_, s)| s.clone())
                    .collect();
                let count = subset.len();
                match QuorumSignatures::try_from(subset) {
                    Ok(signatures) => {
                        let candidate = QuorumAuthorizationV1 {
                            signatures,
                            ..proof.clone()
                        };
                        assert_eq!(
                            verify_quorum_signatures(&candidate, &verified).is_ok(),
                            count == t
                        );
                    }
                    Err(_) => assert!(count < 2),
                }
            }
            let mut duplicate = pool[..t].to_vec();
            duplicate.push(votes(&body, &seeds).remove(0));
            assert!(assemble_certificate(body.clone(), duplicate, &verified).is_err());
            let mut another = body.clone();
            another.resource_fence += 1;
            another.authorization_id = ok(another.recompute_authorization_id());
            let mut mixed = pool[..t].to_vec();
            mixed[0] = votes(&another, &seeds).remove(0);
            let candidate = QuorumAuthorizationV1 {
                signatures: ok(QuorumSignatures::try_from(mixed)),
                ..proof.clone()
            };
            assert!(verify_quorum_signatures(&candidate, &verified).is_err());
        }
    }
}

fn check_roster_acceptances(f: &Fixture, seeds: &[u8]) {
    use QuorumVerificationError::{MemberSignature, Roster};

    let target = f.roster.roster_digest;
    let original = &f.links.0[&target];
    let entries = original.link.acceptances.as_slice();
    let domain = f.proof.body.domain;
    assert_eq!(entries.len(), seeds.len());

    // A second signed acceptance for the same seat cannot enter a typed link.
    let mut duplicate = entries.to_vec();
    duplicate[1] = ok(accept_roster(
        &f.roster,
        &RosterExpectation {
            roster_digest: target,
            own_seat: seat(0),
        },
        &member(seeds[0]),
    ));
    assert_eq!(
        QuorumSignatures::try_from(duplicate),
        Err(QuorumAuthorizationError::ContractMismatch(
            "member count or order"
        )),
        "{domain:?} duplicate seat"
    );

    let missing = entries[..entries.len() - 1].to_vec();
    let mut extra = entries.to_vec();
    let outsider = QuorumRosterAcceptanceBodyV1 {
        roster_digest: target,
        member_id: seat(entries.len()),
    };
    let outsider = QuorumMemberSignatureV1 {
        signature: sign(&member(77), CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA, &outsider),
        member_id: outsider.member_id,
    };
    let mut wrong_seat = missing.clone();
    wrong_seat.push(outsider.clone());
    extra.push(outsider);
    // Keep n ordered IDs so a repeated signature reaches cryptographic verification.
    let mut copied = entries.to_vec();
    copied[1].signature = entries[0].signature.clone();

    let verify = |links: &Links, cache: &mut VerifiedRosterCache| {
        verify_roster_chain(&target, links, &f.log, &f.trust, cache)
    };
    for (case, acceptances, expected, checks) in [
        ("missing", missing, Roster("link tag or cardinality"), 0),
        ("extra", extra, Roster("link tag or cardinality"), 0),
        ("wrong seat", wrong_seat, Roster("seat or key table"), 0),
        ("copied", copied, MemberSignature, entries.len()),
    ] {
        let mut entry = original.clone();
        entry.link.acceptances = ok(QuorumSignatures::try_from(acceptances));
        let mut bad = Links::default();
        bad.0.insert(target, entry);
        let mut cache = VerifiedRosterCache::new();
        let refusal = Some(expected);
        roster::CHECKS.with(|counts| counts.set((0, 0)));
        assert_eq!(
            verify(&bad, &mut cache).err(),
            refusal,
            "{domain:?} cold {case}"
        );
        assert_eq!(roster::CHECKS.with(Cell::get), (checks, 0));
        let verified = ok(verify(&f.links, &mut cache));
        ok(verify_quorum_signatures(&f.proof, &verified));
        assert_eq!(roster::CHECKS.with(Cell::get), (checks + entries.len(), 0));
        roster::CHECKS.with(|counts| counts.set((0, 0)));
        assert_eq!(
            verify(&bad, &mut cache).err(),
            refusal,
            "{domain:?} warm {case}"
        );
        assert_eq!(roster::CHECKS.with(Cell::get), (checks, 0));
    }
}

#[test]
fn registered_sizes_bind_threshold_and_members() {
    for domain in [CLEARING, ROTATE] {
        let row = quorum_registration(domain);
        let all = [1, 2, 3, 4, 5];
        let seeds = &all[..usize::from(row.size.members())];
        let roster = genesis(SCOPE, domain, seeds);
        let authorization = body(&roster, domain, None);
        ok(authorization.validate());
        for bad in [1, 2, 3, 5, 256] {
            if bad != row.size.threshold() {
                let mut lower = roster.clone();
                lower.threshold = bad;
                lower.roster_digest = ok(lower.recompute_roster_digest());
                assert!(lower.validate().is_err());
                let mut lower = authorization.clone();
                lower.quorum_n = bad;
                lower.authorization_id = ok(lower.recompute_authorization_id());
                assert!(lower.validate().is_err());
            }
            if bad != row.size.members() {
                let mut lower = authorization.clone();
                lower.quorum_m = bad;
                lower.authorization_id = ok(lower.recompute_authorization_id());
                assert!(lower.validate().is_err());
            }
        }
        let mut mixed = roster;
        mixed.allowed_domains = vec![CLEARING, ROTATE];
        mixed.roster_digest = ok(mixed.recompute_roster_digest());
        assert!(mixed.validate().is_err());
        mixed.allowed_domains = vec![domain];
        mixed.members = members(&[1, 2]);
        mixed.roster_digest = ok(mixed.recompute_roster_digest());
        assert!(mixed.validate().is_err());
    }
}

#[test]
fn assembly_keeps_the_t_lowest_valid_member_ids() {
    let f = Fixture::new();
    let roster = f.verify();
    let mut received = votes(&f.proof.body, &[1, 2, 3]);
    received.reverse();
    let proof = ok(assemble_certificate(
        f.proof.body.clone(),
        received.clone(),
        &roster,
    ));
    assert_eq!(proof.signatures.as_slice()[0].member_id, seat(0));
    assert_eq!(proof.signatures.as_slice()[1].member_id, seat(1));
    received[2].signature = received[0].signature.clone();
    let proof = ok(assemble_certificate(
        f.proof.body.clone(),
        received,
        &roster,
    ));
    assert_eq!(proof.signatures.as_slice()[0].member_id, seat(1));
    assert_eq!(proof.signatures.as_slice()[1].member_id, seat(2));
}

#[test]
fn duplicate_and_descending_member_ids_are_refused_at_decode() {
    let f = Fixture::new();
    let p = ok(serde_json::to_value(&f.proof));
    let a = &p["signatures"][0];
    let b = &p["signatures"][1];
    for bad in [
        json!([a, a]),
        json!([b, a]),
        json!([a]),
        json!([[a["memberId"], a["signature"]], b]),
    ] {
        assert!(serde_json::from_value::<QuorumSignatures>(bad).is_err());
    }
    let mut bad = p.clone();
    bad["signatures"][0]["signature"] = json!("sig1.AA");
    assert!(serde_json::from_value::<QuorumAuthorizationV1>(bad).is_err());
    assert!(serde_json::from_value::<QuorumAuthorizationDomain>(
        json!({"chio.quorum.channel-close.v1":null})
    )
    .is_err());
    for text in [
        "AA".repeat(32),
        "0x".to_owned() + &"11".repeat(32),
        "1".repeat(63),
    ] {
        assert!(serde_json::from_value::<Digest32>(json!(text)).is_err());
    }
}

#[test]
fn one_bad_signature_in_any_position_refuses_with_the_same_error() {
    let f = Fixture::new();
    let roster = f.verify();
    let original = f.proof.signatures.as_slice();
    let consents = &f.links.0[&f.roster.roster_digest].link.acceptances;
    let outside = signer(AuthorityRole::QuorumMember, 77);
    for i in 0..original.len() {
        let mut bits = original[i].signature.as_bytes().to_vec();
        bits[0] ^= 1;
        for sig in [
            original[1 - i].signature.clone(),
            sign(&outside, CHIO_QUORUM_AUTHORIZATION_SCHEMA, &f.proof.body),
            consents.as_slice()[i].signature.clone(),
            ok(Signature::from_bytes(&bits)),
        ] {
            let mut altered = original.to_vec();
            altered[i].signature = sig;
            let proof = QuorumAuthorizationV1 {
                signatures: ok(QuorumSignatures::try_from(altered)),
                ..f.proof.clone()
            };
            assert_eq!(
                verify_quorum_signatures(&proof, &roster),
                Err(QuorumVerificationError::MemberSignature)
            );
        }
    }
    let mut altered = original.to_vec();
    altered[1].member_id = seat(99);
    let proof = QuorumAuthorizationV1 {
        signatures: ok(QuorumSignatures::try_from(altered)),
        ..f.proof.clone()
    };
    assert_eq!(
        verify_quorum_signatures(&proof, &roster),
        Err(QuorumVerificationError::MemberSignature)
    );
}

#[test]
fn body_field_flip_refuses() {
    let f = Fixture::new();
    let roster = f.verify();
    let original = ok(serde_json::to_value(&f.proof));
    for (name, value) in [
        ("schema", json!("wrong")),
        ("authorizationId", json!(ZERO)),
        ("domain", json!(ROTATE)),
        ("ladderActionClass", json!("wrong")),
        ("ladderContractDigest", json!(ZERO)),
        ("quorumN", json!(1)),
        ("quorumM", json!(4)),
        ("quorumScope", json!("other")),
        ("scopeId", json!("other")),
        ("resourceId", json!("other")),
        ("resourceVersion", json!(2)),
        ("resourceFence", json!(2)),
        ("actionDigest", json!(ZERO)),
        ("rosterDigest", json!(ZERO)),
        ("keyEpoch", json!(2)),
        ("issuedAt", json!(101)),
        ("expiresAt", json!(201)),
    ] {
        let mut altered = original.clone();
        altered["body"][name] = value;
        assert!(
            serde_json::from_value::<QuorumAuthorizationV1>(altered).is_err(),
            "{name}"
        );
    }
    let mut proof = f.proof.clone();
    proof.body.action_digest = ZERO;
    proof.body.authorization_id = ok(proof.body.recompute_authorization_id());
    assert!(verify_quorum_signatures(&proof, &roster).is_err());
    let mut raw = ok(f.proof.canonical_bytes());
    assert_eq!(ok(QuorumAuthorizationV1::decode_canonical(&raw)), f.proof);
    raw.push(b' ');
    assert!(QuorumAuthorizationV1::decode_canonical(&raw).is_err());
    assert!(QuorumAuthorizationV1::decode_canonical(&vec![0; 4 * 1024 * 1024 + 1]).is_err());
}

#[test]
fn anchor_keys_cannot_sign_member_schemas() {
    let f = Fixture::new();
    for role in [AuthorityRole::EpochAnchor, AuthorityRole::SlotAnchor] {
        let anchor = signer(role, 1);
        let expectation = RosterExpectation {
            roster_digest: f.roster.roster_digest,
            own_seat: seat(0),
        };
        assert!(accept_roster(&f.roster, &expectation, &anchor).is_err());
        assert!(sign_wrapped(&anchor, CHIO_QUORUM_AUTHORIZATION_SCHEMA, &f.proof.body).is_err());
        assert!(
            sign_wrapped(&anchor, CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA, &f.proof.body).is_err()
        );
    }
    for schema in [
        CHIO_QUORUM_ROSTER_LINK_SCHEMA,
        CHIO_QUORUM_ROSTER_SCHEMA,
        CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA,
        CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA,
    ] {
        assert!(sign_wrapped(&member(1), schema, &f.proof.body).is_err());
    }
}

#[test]
fn no_identifier_depends_on_signature_bytes() {
    let f = Fixture::new();
    let resigned = certificate(f.proof.body.clone(), &[1, 2, 3]);
    let mut log = TestLog::default();
    let epoch = epoch(&f.roster, &mut log);
    let slot = completed(&resigned, &mut log);
    assert_eq!(ok(resigned.reference()), ok(f.proof.reference()));
    assert_eq!(
        ok(epoch.checkpoint.checkpoint_id()),
        ok(f.epoch.checkpoint.checkpoint_id())
    );
    assert_eq!(
        ok(slot.checkpoint.checkpoint_id()),
        ok(f.slot.checkpoint.checkpoint_id())
    );
    assert_eq!(
        ok(quorum_authorization_session_id(&resigned.body)),
        ok(quorum_authorization_session_id(&f.proof.body))
    );
    ok(verify_for_execution(
        &resigned,
        &f.expected(),
        &f.context(),
        120,
    ));
}

#[test]
fn signature_relabelled_for_a_different_scope_or_domain_is_refused() {
    let seeds = [1, 2, 3];
    let mut source = genesis(SCOPE, CLEARING, &seeds);
    source.allowed_domains = vec![QuorumAuthorizationDomain::ChannelClose, CLEARING];
    source.roster_digest = ok(source.recompute_roster_digest());
    let original = certificate(body(&source, CLEARING, None), &seeds);
    let fixture = Fixture::with_proof(source.clone(), original.clone(), &seeds);
    let altered = QuorumAuthorizationV1 {
        body: body(&source, QuorumAuthorizationDomain::ChannelClose, None),
        ..original.clone()
    };
    ok(altered.validate());
    assert!(verify_quorum_signatures(&altered, &fixture.verify()).is_err());
    let mut other = source;
    other.scope_id = "other".into();
    other.roster_digest = ok(other.recompute_roster_digest());
    let transplanted = QuorumAuthorizationV1 {
        body: body(&other, CLEARING, None),
        ..original
    };
    let f = Fixture::with_proof(other, transplanted.clone(), &seeds);
    ok(transplanted.validate());
    assert!(verify_quorum_signatures(&transplanted, &f.verify()).is_err());
}

// The public certificate decoder has no trusted sealed reader. Keep the
// randomized property on the actual member verifier, alongside the exhaustive
// subset walk above.
proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config {
        cases: 32,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    })]
    #[test]
    fn exactly_t_signatures_verify(selection in proptest::prop_oneof![
        proptest::collection::btree_set(0usize..3, 2),
        proptest::collection::btree_set(0usize..5, 3),
    ]) {
        let (domain, seeds) = if selection.len() == 2 {
            (CLEARING, &[1, 2, 3][..])
        } else {
            (ROTATE, &[1, 2, 3, 4, 5][..])
        };
        let roster = genesis(SCOPE, domain, seeds);
        let body = body(&roster, domain, None);
        let signed = votes(&body, seeds);
        let subset = selection.into_iter().map(|i| signed[i].clone()).collect::<Vec<_>>();
        let proof = QuorumAuthorizationV1 {
            schema: CHIO_QUORUM_AUTHORIZATION_SCHEMA.into(),
            body,
            signatures: ok(QuorumSignatures::try_from(subset)),
        };
        let f = Fixture::with_proof(roster, proof, seeds);
        proptest::prop_assert!(verify_quorum_signatures(&f.proof, &f.verify()).is_ok());
        proptest::prop_assert!(f.execute().is_ok());
    }
}

fn reject_vote(mutate: impl FnOnce(&Fixture, &mut Vec<QuorumMemberSignatureV1>)) {
    let f = Fixture::new();
    let verified = f.verify();
    ok(verify_quorum_signatures(&f.proof, &verified));
    let mut entries = f.proof.signatures.as_slice().to_vec();
    mutate(&f, &mut entries);
    let forged = QuorumAuthorizationV1 {
        signatures: ok(QuorumSignatures::try_from(entries)),
        ..f.proof.clone()
    };
    assert_eq!(
        verify_quorum_signatures(&forged, &verified),
        Err(QuorumVerificationError::MemberSignature)
    );
}

#[test]
fn signature_copied_under_another_member_id_is_refused() {
    reject_vote(|_, entries| entries[1].signature = entries[0].signature.clone());
}

#[test]
fn non_member_id_is_refused() {
    reject_vote(|_, entries| entries[1].member_id = seat(3));
}

#[test]
fn valid_signature_by_a_key_outside_the_roster_is_refused() {
    reject_vote(|f, entries| {
        entries[1].signature = sign(&member(77), CHIO_QUORUM_AUTHORIZATION_SCHEMA, &f.proof.body)
    });
}

#[test]
fn roster_acceptance_signature_offered_as_an_authorization_is_refused() {
    reject_vote(|f, entries| {
        entries[0].signature = f.links.0[&f.roster.roster_digest]
            .link
            .acceptances
            .as_slice()[0]
            .signature
            .clone()
    });
}

#[test]
fn signature_bit_flip_refuses() {
    for i in 0..2 {
        reject_vote(|_, entries| {
            let mut bytes = entries[i].signature.as_bytes().to_vec();
            bytes[0] ^= 1;
            entries[i].signature = ok(Signature::from_bytes(&bytes));
        });
    }
}

#[test]
fn rogue_key_has_nothing_to_aggregate() {
    // Give the final member a key selected after seeing the honest keys.
    // Its one valid vote cannot fill a second seat on the same statement.
    let mut seed_input = public(1).as_bytes().to_vec();
    seed_input.extend_from_slice(public(2).as_bytes());
    let derived = Digest32::hash(&seed_input);
    let rogue = RoleSigner::new(
        AuthorityRole::QuorumMember,
        Arc::new(Keypair::from_seed(derived.as_bytes())),
    );
    let key = ok(rogue.public_key());
    let mut roster = genesis(SCOPE, CLEARING, &[1, 2, 3]);
    let mut seats = roster.members.as_slice().to_vec();
    seats[2].key = key.id();
    roster.members = ok(QuorumMembers::try_from(seats));
    roster.roster_digest = ok(roster.recompute_roster_digest());
    let mut log = TestLog::default();
    let mut links = Links::default();
    let owners = [member(1), member(2), rogue];
    let consents = owners
        .iter()
        .enumerate()
        .map(|(i, owner)| {
            ok(accept_roster(
                &roster,
                &RosterExpectation {
                    roster_digest: roster.roster_digest,
                    own_seat: seat(i),
                },
                owner,
            ))
        })
        .collect::<Vec<_>>();
    log.insert_link(
        &mut links,
        QuorumRosterLinkV1 {
            schema: CHIO_QUORUM_ROSTER_LINK_SCHEMA.into(),
            roster: roster.clone(),
            keys: ok(KeySet::from_untrusted_keys([public(1), public(2), key])),
            acceptances: ok(QuorumSignatures::try_from(consents)),
            rotation: None,
        },
        None,
    );
    let pins = trust(vec![(SCOPE.to_owned(), roster.roster_digest)]);
    let verified = ok(verify_roster_chain(
        &roster.roster_digest,
        &links,
        &log,
        &pins,
        &mut VerifiedRosterCache::new(),
    ));
    let b = body(&roster, CLEARING, Some(&clearing()));
    let mut votes = vec![
        QuorumMemberSignatureV1 {
            member_id: seat(0),
            signature: sign(&owners[0], CHIO_QUORUM_AUTHORIZATION_SCHEMA, &b),
        },
        QuorumMemberSignatureV1 {
            member_id: seat(2),
            signature: sign(&owners[2], CHIO_QUORUM_AUTHORIZATION_SCHEMA, &b),
        },
    ];
    ok(assemble_certificate(b.clone(), votes.clone(), &verified));
    votes[0].signature = votes[1].signature.clone();
    assert!(assemble_certificate(b, votes, &verified).is_err());
}

#[test]
fn verifier_reads_t_from_the_registry_not_the_roster() {
    let mut weakened = genesis(SCOPE, CLEARING, &[1, 2, 3]);
    weakened.threshold = 1;
    weakened.roster_digest = ok(weakened.recompute_roster_digest());
    let mut downgrade = body(&weakened, CLEARING, Some(&clearing()));
    downgrade.quorum_n = 1;
    downgrade.authorization_id = ok(downgrade.recompute_authorization_id());
    assert!(weakened.validate().is_err());
    assert!(downgrade.validate().is_err());
    let expected = RosterExpectation {
        roster_digest: weakened.roster_digest,
        own_seat: seat(0),
    };
    assert!(accept_roster(&weakened, &expected, &member(1)).is_err());
}

fn check_certificate_replay(mut replacement: QuorumRosterV1) {
    let original = Fixture::new();
    ok(original.execute());
    replacement.roster_digest = ok(replacement.recompute_roster_digest());
    let rebound = body(&replacement, CLEARING, Some(&clearing()));
    let new_proof = certificate(rebound.clone(), &[1, 2, 3]);
    let current = Fixture::with_proof(replacement, new_proof, &[1, 2, 3]);
    ok(current.execute());
    let verified = current.verify();
    assert!(matches!(
        verify_quorum_signatures(&original.proof, &verified),
        Err(QuorumVerificationError::Roster("authorization binding"))
    ));
    let forged = QuorumAuthorizationV1 {
        body: rebound,
        ..original.proof
    };
    ok(forged.validate());
    assert_eq!(
        verify_quorum_signatures(&forged, &verified),
        Err(QuorumVerificationError::MemberSignature)
    );
}

#[test]
fn certificate_replayed_against_another_scope_is_refused() {
    let mut other = genesis(SCOPE, CLEARING, &[1, 2, 3]);
    other.scope_id = "other".into();
    check_certificate_replay(other);
}

#[test]
fn certificate_replayed_against_another_roster_digest_is_refused() {
    let mut later = genesis(SCOPE, CLEARING, &[1, 2, 3]);
    later.valid_until += 1;
    check_certificate_replay(later);
}

#[test]
fn signatures_reattached_to_another_domain_or_action_digest_are_refused() {
    let channel = QuorumAuthorizationDomain::ChannelClose;
    let seeds = [1, 2, 3];
    let mut roster = genesis(SCOPE, CLEARING, &seeds);
    roster.allowed_domains = vec![channel, CLEARING];
    roster.roster_digest = ok(roster.recompute_roster_digest());
    let proof = certificate(body(&roster, CLEARING, None), &seeds);
    let other_domain = body(&roster, channel, None);
    let mut other_action = proof.body.clone();
    other_action.action_digest = ok(clearing().action_digest());
    other_action.authorization_id = ok(other_action.recompute_authorization_id());
    let f = Fixture::with_proof(roster, proof, &seeds);
    let result = f.verify();
    for statement in [other_domain, other_action] {
        ok(verify_quorum_signatures(
            &certificate(statement.clone(), &seeds),
            &result,
        ));
        let transplanted = QuorumAuthorizationV1 {
            body: statement,
            ..f.proof.clone()
        };
        assert_eq!(
            verify_quorum_signatures(&transplanted, &result),
            Err(QuorumVerificationError::MemberSignature)
        );
    }
}
