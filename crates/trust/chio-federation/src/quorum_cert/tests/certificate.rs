use super::super::verify::verify_quorum_signatures;
use super::*;
use serde_json::json;

#[test]
fn slot_cardinality_and_member_keys_are_distinct() {
    // All seven domains. Enumerate every t-subset, not just one sample.
    for row in registered_quorum_actions() {
        let seeds: Vec<u8> = (1..=ok(u8::try_from(row.size.members()))).collect();
        let roster = genesis(SCOPE, row.domain, &seeds);
        let body = body(&roster, row.domain, None);
        let proof = certificate(body.clone(), &seeds);
        let fixture = Fixture::with_proof(roster.clone(), proof.clone(), &seeds);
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
            let mut bad = fixture.links.clone();
            let mut missing = bad.0[&roster.roster_digest]
                .link
                .acceptances
                .as_slice()
                .to_vec();
            let _ = missing.pop();
            let mut entry = bad.0[&roster.roster_digest].clone();
            entry.link.acceptances = ok(QuorumSignatures::try_from(missing));
            bad.0.insert(roster.roster_digest, entry);
            assert!(verify_roster_chain(
                &roster.roster_digest,
                &bad,
                &fixture.log,
                &fixture.trust,
                &mut cache
            )
            .is_err());
        }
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
