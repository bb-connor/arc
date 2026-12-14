//! Public contract checks. Decoding a certificate never confers authority.
//! The private verifier's threshold and live-anchor controls run in the crate.
use std::sync::Arc;

use chio_core_types::crypto::{
    ensure_schema_role, sign_wrapped, verify_wrapped, AuthorityRole, Keypair, RoleSigner, Signer,
};
use chio_federation::quorum_cert::*;
use serde_json::{json, Value};

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|e| panic!("unexpected fixture error {e:?}"))
}

fn action() -> QuorumActionPreimageV1 {
    QuorumActionPreimageV1::SettleCommitment(QuorumSettleCommitmentActionV1 {
        schema: CHIO_QUORUM_SETTLE_COMMITMENT_ACTION_SCHEMA.into(),
        settlement_body_digest: "55".repeat(32),
        payer_id: "did:chio:payer-1".into(),
        payee_id: "did:chio:payee-1".into(),
        amount_base_units: "12500".into(),
        asset_id: "usdc:base".into(),
        operation_id: "settlement.set-974".into(),
        rail_idempotency_key: "rail.set-974.v7".into(),
        resource_version: 7,
        resource_fence: 11,
    })
}

fn body() -> QuorumAuthorizationBodyV1 {
    let action = action();
    let row = quorum_registration(action.domain());
    let mut value = QuorumAuthorizationBodyV1 {
        schema: CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA.into(),
        authorization_id: Digest32::new([0; 32]),
        domain: row.domain,
        ladder_action_class: row.ladder_action_class.into(),
        ladder_contract_digest: ok(row.ladder_contract_digest()),
        quorum_n: row.size.threshold(),
        quorum_m: row.size.members(),
        quorum_scope: row.quorum_scope.into(),
        scope_id: "treaty.atlantic.v1".into(),
        resource_id: action.resource_id().into(),
        resource_version: action.resource_version(),
        resource_fence: action.resource_fence(),
        action_digest: ok(action.action_digest()),
        roster_digest: Digest32::new([0x33; 32]),
        key_epoch: 5,
        issued_at: 1_752_000_000,
        expires_at: 1_752_000_300,
    };
    value.authorization_id = ok(value.recompute_authorization_id());
    ok(value.validate_action_preimage(&action));
    value
}

fn member(seed: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::QuorumMember,
        Arc::new(Keypair::from_seed(&[seed; 32])),
    )
}

fn vote(b: &QuorumAuthorizationBodyV1, seed: u8) -> QuorumMemberSignatureV1 {
    let key = member(seed);
    let signature = ok(sign_wrapped(&key, CHIO_QUORUM_AUTHORIZATION_SCHEMA, b))
        .0
        .signature;
    ok(ensure_schema_role(
        CHIO_QUORUM_AUTHORIZATION_SCHEMA,
        AuthorityRole::QuorumMember,
    ));
    ok(verify_wrapped(
        &ok(key.public_key()),
        CHIO_QUORUM_AUTHORIZATION_SCHEMA,
        b,
        &signature,
    ));
    QuorumMemberSignatureV1 {
        member_id: ok(MemberId::try_from(format!("seat-{seed}"))),
        signature,
    }
}

fn certificate() -> QuorumAuthorizationV1 {
    let body = body();
    let proof = QuorumAuthorizationV1 {
        schema: CHIO_QUORUM_AUTHORIZATION_SCHEMA.into(),
        signatures: ok(QuorumSignatures::try_from(vec![
            vote(&body, 1),
            vote(&body, 2),
        ])),
        body,
    };
    let encoded = ok(proof.canonical_bytes());
    assert_eq!(ok(QuorumAuthorizationV1::decode_canonical(&encoded)), proof);
    proof
}

#[test]
fn action_registry_is_closed_and_covers_every_current_n_of_m_class() {
    use QuorumAuthorizationDomain::*;
    let rows = registered_quorum_actions();
    let expected = [
        (SettleCommitment, "settle.commitment", 2, 3),
        (ClearingRoundFinalize, "clearing.round_finalize", 2, 3),
        (ChannelClose, "channel.close", 2, 3),
        (PouncerRevokeCredential, "pouncer.revoke_credential", 2, 3),
        (
            GovernanceCaseEnforceSanction,
            "governance.case_enforce_sanction",
            3,
            5,
        ),
        (
            CredentialsPassportRevoke,
            "credentials.passport_revoke",
            2,
            3,
        ),
        (RosterRotate, "governance.roster_rotate", 3, 5),
    ];
    assert_eq!(rows.len(), expected.len());
    for (domain, name, t, n) in expected {
        let row = quorum_registration(domain);
        assert_eq!(
            (
                row.ladder_action_class,
                row.size.threshold(),
                row.size.members()
            ),
            (name, t, n)
        );
        assert_eq!(row.quorum_scope, "treaty");
        assert_eq!(rows.iter().filter(|r| r.domain == domain).count(), 1);
        assert_eq!(
            ok(serde_json::from_value::<QuorumAuthorizationDomain>(json!(
                domain.as_str()
            ))),
            domain
        );
    }
    assert!(serde_json::from_value::<QuorumAuthorizationDomain>(json!(
        "chio.quorum.adjudication-panel-decision.v1"
    ))
    .is_err());
}

#[test]
fn authorization_id_and_signing_bytes_bind_the_complete_execution_slot() {
    let b = body();
    let signature = vote(&b, 1).signature;
    let public = ok(member(1).public_key());
    for i in 0..7 {
        let mut changed = b.clone();
        match i {
            0 => {
                let row = quorum_registration(QuorumAuthorizationDomain::ClearingRoundFinalize);
                changed.domain = row.domain;
                changed.ladder_action_class = row.ladder_action_class.into();
                changed.ladder_contract_digest = ok(row.ladder_contract_digest());
            }
            1 => changed.resource_id.push('x'),
            2 => changed.resource_version += 1,
            3 => changed.resource_fence += 1,
            4 => changed.scope_id.push('x'),
            5 => changed.action_digest = Digest32::new([4; 32]),
            _ => changed.roster_digest = Digest32::new([5; 32]),
        }
        changed.authorization_id = ok(changed.recompute_authorization_id());
        ok(changed.validate());
        assert_ne!(b.authorization_id, changed.authorization_id);
        assert_ne!(ok(b.signing_bytes()), ok(changed.signing_bytes()));
        assert_ne!(
            ok(quorum_authorization_session_id(&b)),
            ok(quorum_authorization_session_id(&changed))
        );
        assert_eq!(
            ok(quorum_authorization_slot_id(&b)) != ok(quorum_authorization_slot_id(&changed)),
            i < 5
        );
        ok(ensure_schema_role(
            CHIO_QUORUM_AUTHORIZATION_SCHEMA,
            AuthorityRole::QuorumMember,
        ));
        assert!(verify_wrapped(
            &public,
            CHIO_QUORUM_AUTHORIZATION_SCHEMA,
            &changed,
            &signature
        )
        .is_err());
    }
}

#[test]
fn validation_rejects_contract_drift_and_a_stale_stored_id() {
    let original = body();
    for i in 0..7 {
        let mut b = original.clone();
        match i {
            0 => b.ladder_action_class = "channel.close".into(),
            1 => b.quorum_n = 3,
            2 => b.quorum_m = 4,
            3 => b.ladder_contract_digest = Digest32::new([1; 32]),
            4 => b.schema = "chio.quorum.authorization-body.v9".into(),
            5 => b.expires_at = b.issued_at,
            _ => b.quorum_scope = "other".into(),
        }
        b.authorization_id = ok(b.recompute_authorization_id());
        assert!(b.validate().is_err());
        assert!(b.signing_bytes().is_err());
    }
    let mut stale = original;
    stale.resource_fence += 1;
    assert_eq!(
        stale.validate(),
        Err(QuorumAuthorizationError::AuthorizationIdMismatch)
    );
}

#[test]
fn decoding_rejects_unknown_fields_and_noncanonical_identifiers() {
    let original = ok(serde_json::to_value(certificate()));
    for (name, value) in [
        ("extra", json!(true)),
        ("scopeId", json!(" padded ")),
        ("actionDigest", json!("AB".repeat(32))),
        ("rosterDigest", json!(format!("0x{}", "33".repeat(32)))),
        ("resourceId", json!("x".repeat(129))),
    ] {
        let mut altered = original.clone();
        altered["body"][name] = value;
        assert!(serde_json::from_value::<QuorumAuthorizationV1>(altered).is_err());
    }
    let mut altered = original.clone();
    altered["extra"] = json!(true);
    assert!(serde_json::from_value::<QuorumAuthorizationV1>(altered).is_err());
    let array = json!([original["schema"], original["body"], original["signatures"]]);
    assert!(serde_json::from_value::<QuorumAuthorizationV1>(array).is_err());
    let duplicated = format!(
        r#"{{"schema":"{}","schema":"{}","body":{},"signatures":{}}}"#,
        CHIO_QUORUM_AUTHORIZATION_SCHEMA,
        CHIO_QUORUM_AUTHORIZATION_SCHEMA,
        original["body"],
        original["signatures"]
    );
    assert!(serde_json::from_str::<QuorumAuthorizationV1>(&duplicated).is_err());
}

#[test]
fn typed_action_preimage_dispatch_binds_the_registered_domain_and_resource() {
    let original = action();
    let b = body();
    let request = QuorumSignRequestV1 {
        body: b.clone(),
        action_preimage: original.clone(),
    };
    assert_eq!(
        ok(serde_json::from_value::<QuorumSignRequestV1>(ok(
            serde_json::to_value(&request)
        ))),
        request
    );
    for i in 0..7 {
        let mut changed = original.clone();
        let QuorumActionPreimageV1::SettleCommitment(ref mut settlement) = changed else {
            panic!("wrong action fixture")
        };
        match i {
            0 => settlement.amount_base_units = "12501".into(),
            1 => settlement.operation_id.push('x'),
            2 => settlement.resource_version += 1,
            3 => settlement.resource_fence += 1,
            4 => settlement.payee_id.clone_from(&settlement.payer_id),
            5 => settlement.amount_base_units = "01".into(),
            _ => settlement.schema = "chio.quorum.action.settle-commitment.v2".into(),
        }
        assert!(b.validate_action_preimage(&changed).is_err());
        if i == 0 {
            assert!(matches!(
                b.validate_action_preimage(&changed),
                Err(QuorumAuthorizationError::ActionDigestMismatch)
            ));
        }
    }
}

fn invalid_signatures(edit: impl FnOnce(&mut Vec<Value>)) {
    let original = certificate();
    let mut signatures = ok(serde_json::to_value(&original.signatures));
    edit(
        signatures
            .as_array_mut()
            .unwrap_or_else(|| panic!("signatures must be an array")),
    );
    let mut wire = ok(serde_json::to_value(original));
    wire["signatures"] = signatures;
    assert!(serde_json::from_value::<QuorumAuthorizationV1>(wire).is_err());
}

#[test]
fn t_minus_one_signatures_are_refused() {
    invalid_signatures(|votes| {
        assert!(votes.pop().is_some());
    });
}

#[test]
fn t_plus_one_signatures_are_refused() {
    let third = vote(&body(), 3);
    invalid_signatures(|votes| votes.push(json!(third)));
}

#[test]
fn duplicate_member_id_is_refused_at_decode() {
    let independent = vote(&body(), 1);
    invalid_signatures(|votes| votes[1] = json!(independent));
}

#[test]
fn descending_member_ids_are_refused_at_decode() {
    invalid_signatures(|votes| votes.reverse());
}

#[test]
fn wrong_length_sig1_text_is_refused() {
    invalid_signatures(|votes| votes[0]["signature"] = json!("sig1.AA"));
}

#[test]
fn body_quorum_n_below_the_registry_is_refused() {
    let mut lowered = body();
    lowered.quorum_n = 1;
    lowered.authorization_id = ok(lowered.recompute_authorization_id());
    assert_eq!(
        lowered.validate(),
        Err(QuorumAuthorizationError::ContractMismatch(
            "registered quorum"
        ))
    );
}

#[test]
fn member_role_signer_refuses_other_schemas() {
    let signer = member(1);
    for schema in [
        CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA,
        CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA,
        CHIO_QUORUM_ROSTER_SCHEMA,
        CHIO_QUORUM_ROSTER_LINK_SCHEMA,
        CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA,
    ] {
        assert!(sign_wrapped(&signer, schema, &body()).is_err());
    }
}
