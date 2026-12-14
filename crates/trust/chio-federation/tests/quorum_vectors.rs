//! Independent preimage and public wire checks. Signatures are fresh and
//! never byte-compared. These checks do not produce or replace KAT fixtures.
use chio_core_types::{
    canonical_json_bytes,
    crypto::{
        ensure_schema_role, sign_wrapped, verify_wrapped, AuthorityRole, Keypair, RoleSigner,
        Signer,
    },
};
use chio_federation::quorum_cert::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::{path::PathBuf, sync::Arc};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|error| panic!("quorum vector check failed {error:?}"))
}

fn digest(domain: &[u8], body: &Value) -> Digest32 {
    Digest32::new(
        Sha256::new()
            .chain_update(domain)
            .chain_update(ok(canonical_json_bytes(body)))
            .finalize()
            .into(),
    )
}

#[test]
fn ladder_contract_digests_match_all_seven_canonical_entries() {
    // Independent SHA-256 calculation over the seven ladder objects with
    // the ruled consistency anchor and rotation title.
    use QuorumAuthorizationDomain::*;
    let expected = [
        (
            PouncerRevokeCredential,
            "c103442da7da8b724c3a353a9bc7af56116c122bc4de4042c44b8a988336e09b",
        ),
        (
            ClearingRoundFinalize,
            "a127ec5b1b6390afddfeed48c93c70e459f8fd5beedefa9e5b5fed1f02dd1c06",
        ),
        (
            ChannelClose,
            "daa668d327c4cbb04c7b77b2e27354deb15eec99edb310008e977ff49285f9ab",
        ),
        (
            SettleCommitment,
            "50845740396f62f519b1daa41c8ee47d86d992214453e89e3f3e1db7bf10154e",
        ),
        (
            GovernanceCaseEnforceSanction,
            "964f41fe3087cfecac93075d71567a381d1faf76198b5f6daa58b0b3824ca16f",
        ),
        (
            RosterRotate,
            "71bfe3a6169955b51aa8fe351b6fd80d4f9a18991b016d18fbcb3d42d2e779d7",
        ),
        (
            CredentialsPassportRevoke,
            "efd274e070d0ec32c21f2dd59984abcd2229a00ac5dd6f27df4daaf59d310899",
        ),
    ];
    for (domain, expected) in expected {
        assert_eq!(
            ok(quorum_registration(domain).ladder_contract_digest()).to_hex(),
            expected,
            "{}",
            domain.as_str()
        );
    }
}

fn exercise(domain: QuorumAuthorizationDomain, t: u16, n: u16) {
    let registration = quorum_registration(domain);
    let owners = (1..=n)
        .map(|i| {
            RoleSigner::new(
                AuthorityRole::QuorumMember,
                Arc::new(Keypair::from_seed(&[ok(u8::try_from(i)); 32])),
            )
        })
        .collect::<Vec<_>>();
    let keys = owners
        .iter()
        .map(|owner| ok(owner.public_key()))
        .collect::<Vec<_>>();
    let seats = keys
        .iter()
        .enumerate()
        .map(|(i, key)| QuorumMemberV1 {
            member_id: ok(MemberId::try_from(format!("s{i}"))),
            key: key.id(),
        })
        .collect::<Vec<_>>();
    let unsigned = json!({
        "schema":"chio.quorum.roster.v1","authorityScope":"treaty","scopeId":"alpha","rotationScopeId":"governance",
        "allowedDomains":[domain],"keyEpoch":1,"threshold":t,"members":seats,"retiredMemberKeys":[],
        "validFrom":100,"validUntil":999,
    });
    let roster_digest = digest(b"chio.quorum.roster.digest.v1\0", &unsigned);
    let mut wire = unsigned;
    wire["rosterDigest"] = json!(roster_digest);
    let roster: QuorumRosterV1 = ok(serde_json::from_value(wire));
    assert_eq!(ok(roster.recompute_roster_digest()), roster_digest);
    let mut body = json!({
        "schema":"chio.quorum.authorization-body.v1","domain":domain,
        "ladderActionClass":registration.ladder_action_class,
        "ladderContractDigest":ok(registration.ladder_contract_digest()),
        "quorumN":t,"quorumM":n,"quorumScope":"treaty","scopeId":"alpha",
        "resourceId":"item","resourceVersion":1,"resourceFence":2,
        "actionDigest":"44".repeat(32),"rosterDigest":roster_digest,"keyEpoch":1,"issuedAt":110,"expiresAt":120,
    });
    let authorization_id = digest(b"chio.quorum.authorization.id.v1\0", &body);
    body["authorizationId"] = json!(authorization_id);
    let typed: QuorumAuthorizationBodyV1 = ok(serde_json::from_value(body.clone()));
    assert_eq!(ok(typed.recompute_authorization_id()), authorization_id);
    let mut wrapper = b"chio.signing-wrapper.v2\0".to_vec();
    wrapper.extend_from_slice(&Sha512::digest(b"chio.quorum.authorization.v1"));
    wrapper.extend_from_slice(&Sha512::digest(ok(canonical_json_bytes(&body))));
    assert_eq!(wrapper.len(), 152);
    assert_eq!(ok(typed.signing_bytes()), wrapper);
    let message = Digest32::new(Sha256::digest(&wrapper).into());
    assert_eq!(ok(signing_message_digest(&typed)), message);
    let slot_id = digest(
        b"chio.quorum.authorization.slot.id.v1\0",
        &json!({
            "domain":domain,"scopeId":"alpha","resourceId":"item","resourceVersion":1,"resourceFence":2,
        }),
    );
    let session_id = digest(
        b"chio.quorum.authorization.session.id.v1\0",
        &json!({
            "authorizationId":authorization_id,"signingMessageDigest":message,"rosterDigest":roster_digest,
        }),
    );
    assert_eq!(ok(quorum_authorization_slot_id(&typed)), slot_id);
    assert_eq!(ok(quorum_authorization_session_id(&typed)), session_id);
    let mut votes = Vec::new();
    let mut ids = Vec::new();
    for (owner, seat) in owners.iter().zip(&roster.members).take(usize::from(t)) {
        let signature = ok(sign_wrapped(
            owner,
            CHIO_QUORUM_AUTHORIZATION_SCHEMA,
            &typed,
        ))
        .0
        .signature;
        ids.push(seat.member_id.clone());
        votes.push(QuorumMemberSignatureV1 {
            member_id: seat.member_id.clone(),
            signature,
        });
    }
    let proof = QuorumAuthorizationV1 {
        schema: CHIO_QUORUM_AUTHORIZATION_SCHEMA.into(),
        body: typed,
        signatures: ok(QuorumSignatures::try_from(votes)),
    };
    let decoded = ok(QuorumAuthorizationV1::decode_canonical(&ok(
        proof.canonical_bytes()
    )));
    let signer_set = digest(b"chio.quorum.signer-set.v1\0", &json!(ids));
    assert_eq!(ok(decoded.signatures.signer_set_digest()), signer_set);
    for (key, vote) in keys.iter().zip(&decoded.signatures) {
        ok(ensure_schema_role(
            CHIO_QUORUM_AUTHORIZATION_SCHEMA,
            AuthorityRole::QuorumMember,
        ));
        ok(verify_wrapped(
            key,
            CHIO_QUORUM_AUTHORIZATION_SCHEMA,
            &decoded.body,
            &vote.signature,
        ));
    }
}

#[test]
fn two_of_three_body_wrapper_and_identifiers() {
    exercise(QuorumAuthorizationDomain::SettleCommitment, 2, 3);
}

#[test]
fn three_of_five_body_wrapper_and_identifiers() {
    exercise(
        QuorumAuthorizationDomain::GovernanceCaseEnforceSanction,
        3,
        5,
    );
}

#[test]
#[ignore = "pq-cutover-wave-8: spec/schemas/chio-wire/v1/quorum/"]
fn published_quorum_schemas_validate_examples() {
    // The freeze owns these examples. Schema-shaped signatures do not
    // authenticate an example and never enter the execution verifier.
    let family =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../spec/schemas/chio-wire/v1/quorum");
    for stem in [
        "quorum-authorization-body.settle-commitment",
        "quorum-authorization.three-of-five",
        "quorum-roster.genesis",
        "quorum-roster.epoch-2",
        "quorum-roster-acceptance-body",
        "quorum-roster-link.genesis",
        "quorum-roster-link.rotation",
        "quorum-epoch-checkpoint-body.first",
        "quorum-epoch-checkpoint-body.after-rotation",
        "quorum-epoch-checkpoint",
        "quorum-slot-checkpoint-body.bound",
        "quorum-slot-checkpoint-body.completed",
        "quorum-slot-checkpoint-body.burned",
        "quorum-slot-checkpoint",
    ] {
        let schema = stem.split_once('.').map_or(stem, |(schema, _)| schema);
        ok(chio_spec_validate::validate(
            &family.join(format!("{schema}.schema.json")),
            &family.join(format!("examples/valid/{stem}.json")),
        ));
    }
    // Validate every published rejection, with the minimum counts from
    // f1-quorum section 8. The freeze checker separately pins the affected
    // paths and JSON Schema keywords. A missing file is never a rejection.
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut examples = ok(std::fs::read_dir(family.join("examples/invalid")))
        .map(|entry| ok(entry).path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect::<Vec<_>>();
    examples.sort();
    for doc in examples {
        let (schema, _) = doc
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| stem.split_once('.'))
            .unwrap_or_else(|| panic!("unexpected quorum example path {doc:?}"));
        let rejection =
            chio_spec_validate::validate(&family.join(format!("{schema}.schema.json")), &doc);
        assert!(
            matches!(
                rejection,
                Err(chio_spec_validate::ValidateError::SchemaViolation(..))
            ),
            "{doc:?} must fail schema validation"
        );
        *counts.entry(schema.to_owned()).or_default() += 1;
    }
    for (schema, minimum) in [
        ("quorum-authorization", 3),
        ("quorum-authorization-body", 3),
        ("quorum-roster", 8),
        ("quorum-roster-acceptance-body", 1),
        ("quorum-roster-link", 4),
        ("quorum-epoch-checkpoint-body", 2),
        ("quorum-epoch-checkpoint", 1),
        ("quorum-slot-checkpoint-body", 3),
    ] {
        assert!(
            counts.get(schema).copied().unwrap_or_default() >= minimum,
            "missing negative examples for {schema}"
        );
    }
}
