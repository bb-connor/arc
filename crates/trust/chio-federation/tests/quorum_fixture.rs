//! Quorum authorizations over a sealed key log, end to end through the
//! production verifiers: `verify_for_execution`, historical completion,
//! anchored epochs and single member signatures, all reading a
//! `SealedQuorumLog` over a `SealedKeyLog` with a real SLH-DSA seal.

use chio_test_support::prelude::*;
use chio_test_support::stack::on_big_stack;

use chio_federation::quorum_cert::*;
use chio_federation::test_support::{
    QuorumFixture, QuorumFixtureError, QuorumSlotFixture, QUORUM_FIXTURE_COMPLETED_AT,
    QUORUM_FIXTURE_NOW,
};

const SCOPE: &str = "treaty-governance";

fn clearing() -> QuorumActionPreimageV1 {
    QuorumActionPreimageV1::ClearingRoundFinalize(QuorumClearingRoundFinalizeActionV1 {
        schema: CHIO_QUORUM_CLEARING_ROUND_FINALIZE_ACTION_SCHEMA.into(),
        round_finalization_body_digest: "11".repeat(32),
        output_manifest_root: "22".repeat(32),
        acceptance_root: "33".repeat(32),
        round_id: "round-1".into(),
        resource_version: 1,
        resource_fence: 1,
    })
}

fn sanction() -> QuorumActionPreimageV1 {
    QuorumActionPreimageV1::GovernanceCaseEnforceSanction(
        QuorumGovernanceCaseEnforceSanctionActionV1 {
            schema: CHIO_QUORUM_GOVERNANCE_CASE_ENFORCE_SANCTION_ACTION_SCHEMA.into(),
            case_body_digest: "44".repeat(32),
            case_id: "case-1".into(),
            subject_operator_id: "operator-1".into(),
            sanction_body_digest: "55".repeat(32),
            evidence_root: "66".repeat(32),
            enforcement_target: "listing-1".into(),
            resource_version: 1,
            resource_fence: 1,
        },
    )
}

fn issued(domain: QuorumAuthorizationDomain, action: &QuorumActionPreimageV1) -> QuorumFixture {
    let fixture = QuorumFixture::new(domain).test_unwrap();
    fixture.completed_evidence(action, SCOPE).test_unwrap();
    fixture
}

fn execute(
    fixture: &QuorumFixture,
    proof: &QuorumAuthorizationV1,
    action: &QuorumActionPreimageV1,
    scope_id: &str,
) -> Result<VerifiedQuorumAuthorization, QuorumVerificationError> {
    verify_for_execution(
        proof,
        &fixture.expected(action, scope_id).test_unwrap(),
        &fixture.execution(QUORUM_FIXTURE_NOW).test_unwrap(),
        QUORUM_FIXTURE_NOW,
    )
}

fn anchored_slot(fixture: &QuorumFixture, action: &QuorumActionPreimageV1) -> QuorumAnchoredSlot {
    let evidence = fixture.completed_evidence(action, SCOPE).test_unwrap();
    QuorumAnchoredSlot {
        checkpoint: evidence.completed_slot,
        bound: None,
        authorization_blob: Some(evidence.authorization.canonical_bytes().test_unwrap()),
        inclusion: Some(QuorumLogInclusion {
            proof: evidence.completed_slot_inclusion,
            leaf_kind: QuorumLogLeafKind::CompletedSlot,
        }),
    }
}

#[test]
fn live_and_historical_authorizations_verify_over_the_sealed_log() {
    on_big_stack(|| {
        let action = clearing();
        let fixture =
            QuorumFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize).test_unwrap();
        let verified = fixture.verified_authorization(&action, SCOPE).test_unwrap();
        assert_eq!(
            verified.domain(),
            QuorumAuthorizationDomain::ClearingRoundFinalize
        );
        assert_eq!(
            verified.action_digest(),
            action.action_digest().test_unwrap()
        );
        assert!(verified.verify_action_preimage(&action).is_ok());

        let evidence = fixture.completed_evidence(&action, SCOPE).test_unwrap();
        let slot = anchored_slot(&fixture, &action);
        for history in [
            fixture.history().test_unwrap(),
            fixture.quorum_history().test_unwrap().context(),
        ] {
            let historical = verify_historical_completed_authorization(
                &evidence.authorization,
                &evidence.bound_slot,
                &slot,
                &history,
            )
            .test_unwrap();
            assert_eq!(historical.completed_at(), QUORUM_FIXTURE_COMPLETED_AT);
            assert_eq!(historical.body(), &evidence.authorization.body);
        }
    });
}

#[test]
fn anchored_epoch_and_member_signatures_verify() {
    on_big_stack(|| {
        let action = clearing();
        let fixture = issued(QuorumAuthorizationDomain::ClearingRoundFinalize, &action);
        let history = fixture.history().test_unwrap();
        let epoch = fixture.resolve_epoch_checkpoint(SCOPE).test_unwrap();
        let roster = epoch.verify(&history).test_unwrap();
        let proof = fixture
            .completed_evidence(&action, SCOPE)
            .test_unwrap()
            .authorization;
        for signature in &proof.signatures {
            verify_quorum_member_signature(&proof.body, &roster, signature).test_unwrap();
        }
        // A signature presented under another seat does not verify.
        let mut moved = proof.signatures.as_slice()[0].clone();
        moved.member_id = proof.signatures.as_slice()[1].member_id.clone();
        assert!(matches!(
            verify_quorum_member_signature(&proof.body, &roster, &moved),
            Err(QuorumVerificationError::MemberSignature)
        ));
        // A signature over another body does not verify.
        let mut other = proof.body.clone();
        other.expires_at += 1;
        other.authorization_id = other.recompute_authorization_id().test_unwrap();
        assert!(
            verify_quorum_member_signature(&other, &roster, &proof.signatures.as_slice()[0])
                .is_err()
        );
        // An epoch whose inclusion names the roster leaf does not verify.
        let mut misplaced = epoch.clone();
        assert_eq!(misplaced.inclusion.proof.leaf_index, 2);
        misplaced.inclusion.proof.leaf_index = 1;
        assert!(misplaced.verify(&history).is_err());
    });
}

#[test]
fn under_quorum_certificate_is_refused() {
    on_big_stack(|| {
        let action = sanction();
        let fixture = issued(
            QuorumAuthorizationDomain::GovernanceCaseEnforceSanction,
            &action,
        );
        let mut proof = fixture
            .completed_evidence(&action, SCOPE)
            .test_unwrap()
            .authorization;
        assert_eq!(proof.signatures.len(), 3);
        execute(&fixture, &proof, &action, SCOPE).test_unwrap();
        let two = proof.signatures.as_slice()[..2].to_vec();
        proof.signatures = QuorumSignatures::try_from(two).test_unwrap();
        assert!(matches!(
            execute(&fixture, &proof, &action, SCOPE),
            Err(QuorumVerificationError::Certificate)
        ));
    });
}

#[test]
fn duplicate_member_is_refused() {
    on_big_stack(|| {
        let action = sanction();
        let fixture = issued(
            QuorumAuthorizationDomain::GovernanceCaseEnforceSanction,
            &action,
        );
        let proof = fixture
            .completed_evidence(&action, SCOPE)
            .test_unwrap()
            .authorization;
        let signatures = proof.signatures.as_slice();
        let repeated = vec![
            signatures[0].clone(),
            signatures[1].clone(),
            signatures[1].clone(),
        ];
        assert!(QuorumSignatures::try_from(repeated).is_err());
        // The same set on the wire is refused at decode.
        let mut value = serde_json::to_value(&proof).test_unwrap();
        let wire = value["signatures"].as_array_mut().test_unwrap();
        let second = wire[1].clone();
        wire[2] = second;
        let bytes = chio_core_types::canonical_json_bytes(&value).test_unwrap();
        assert!(QuorumAuthorizationV1::decode_canonical(&bytes).is_err());
    });
}

#[test]
fn wrong_scope_is_refused() {
    on_big_stack(|| {
        let action = clearing();
        let fixture = issued(QuorumAuthorizationDomain::ClearingRoundFinalize, &action);
        let proof = fixture
            .completed_evidence(&action, SCOPE)
            .test_unwrap()
            .authorization;
        assert!(matches!(
            execute(&fixture, &proof, &action, "other-scope"),
            Err(QuorumVerificationError::ExpectedMismatch)
        ));
        assert!(matches!(
            fixture.verified_authorization(&action, "other-scope"),
            Err(QuorumFixtureError::Request(_))
        ));
    });
}

#[test]
fn completed_slot_must_be_in_the_sealed_log() {
    on_big_stack(|| {
        let action = clearing();
        let fixture = issued(QuorumAuthorizationDomain::ClearingRoundFinalize, &action);
        let evidence = fixture.completed_evidence(&action, SCOPE).test_unwrap();
        let history = fixture.history().test_unwrap();
        let mut slot = anchored_slot(&fixture, &action);
        if let Some(inclusion) = slot.inclusion.as_mut() {
            inclusion.proof.leaf_index -= 1;
        }
        assert!(verify_historical_completed_authorization(
            &evidence.authorization,
            &evidence.bound_slot,
            &slot,
            &history,
        )
        .is_err());
        let mut slot = anchored_slot(&fixture, &action);
        if let Some(inclusion) = slot.inclusion.as_mut() {
            inclusion.leaf_kind = QuorumLogLeafKind::EpochCheckpoint;
        }
        assert!(verify_historical_completed_authorization(
            &evidence.authorization,
            &evidence.bound_slot,
            &slot,
            &history,
        )
        .is_err());
    });
}

#[test]
fn fixture_refuses_history_before_issue_and_other_actions() {
    on_big_stack(|| {
        let fixture =
            QuorumFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize).test_unwrap();
        assert!(fixture.history().is_err());
        assert!(fixture.sealed_log().is_err());
        assert!(matches!(
            fixture.completed_evidence(&sanction(), SCOPE),
            Err(QuorumFixtureError::Request(_))
        ));
        fixture.completed_evidence(&clearing(), SCOPE).test_unwrap();
        let QuorumActionPreimageV1::ClearingRoundFinalize(mut other) = clearing() else {
            panic!("clearing action");
        };
        other.resource_version = 2;
        assert!(matches!(
            fixture
                .completed_evidence(&QuorumActionPreimageV1::ClearingRoundFinalize(other), SCOPE),
            Err(QuorumFixtureError::Request(_))
        ));
    });
}

#[test]
fn fresh_slot_binds_collects_completes_and_executes() {
    on_big_stack(|| {
        let action = clearing();
        let fixture =
            QuorumSlotFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize, SCOPE)
                .test_unwrap();
        let body = fixture.authorization_body(&action).test_unwrap();
        let ctx = fixture.execution(QUORUM_FIXTURE_NOW);
        // Nothing is bound yet.
        assert!(verify_bound_quorum_authorization_slot(&body, &ctx, QUORUM_FIXTURE_NOW).is_err());

        let bind =
            verify_quorum_authorization_slot_bind(&body, &ctx, QUORUM_FIXTURE_NOW).test_unwrap();
        let anchored = fixture
            .slot_anchor()
            .compare_and_swap_bind(bind)
            .test_unwrap();
        let bound =
            verify_bound_quorum_authorization_slot(&body, &ctx, QUORUM_FIXTURE_NOW).test_unwrap();
        assert_eq!(
            bound.checkpoint().checkpoint_id().test_unwrap(),
            anchored.checkpoint.checkpoint_id().test_unwrap()
        );
        // The same session binds again idempotently.
        let again =
            verify_quorum_authorization_slot_bind(&body, &ctx, QUORUM_FIXTURE_NOW).test_unwrap();
        assert_eq!(
            fixture
                .slot_anchor()
                .compare_and_swap_bind(again)
                .test_unwrap()
                .checkpoint,
            anchored.checkpoint
        );

        let roster = fixture
            .resolve_epoch_checkpoint(SCOPE)
            .test_unwrap()
            .verify(&fixture.history())
            .test_unwrap();
        let signatures = fixture.member_signatures(&body).test_unwrap();
        for signature in &signatures {
            verify_quorum_member_signature(&body, &roster, signature).test_unwrap();
        }
        let proof = assemble_certificate(body.clone(), signatures, &roster).test_unwrap();
        let completion = verify_quorum_authorization_slot_completion(
            &anchored.checkpoint,
            &proof,
            &ctx,
            "archive",
            QUORUM_FIXTURE_NOW,
        )
        .test_unwrap();
        fixture
            .slot_anchor()
            .compare_and_swap_complete(completion)
            .test_unwrap();
        verify_completed_quorum_authorization_slot(
            &proof,
            &anchored.checkpoint,
            &ctx,
            QUORUM_FIXTURE_NOW,
        )
        .test_unwrap();
        let verified = verify_for_execution(
            &proof,
            &fixture.expected(&action).test_unwrap(),
            &ctx,
            QUORUM_FIXTURE_NOW,
        )
        .test_unwrap();
        assert!(verified.verify_action_preimage(&action).is_ok());
        // A completed slot cannot be burned.
        let burn = verify_quorum_authorization_slot_burn(
            &body,
            &anchored.checkpoint,
            fixture.trust_store().as_ref(),
            QUORUM_FIXTURE_NOW,
        )
        .test_unwrap();
        assert!(fixture.slot_anchor().compare_and_swap_burn(burn).is_err());
    });
}

#[test]
fn fresh_slot_burn_is_terminal_and_a_rival_bind_is_refused() {
    on_big_stack(|| {
        let action = clearing();
        let fixture =
            QuorumSlotFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize, SCOPE)
                .test_unwrap();
        let body = fixture.authorization_body(&action).test_unwrap();
        let ctx = fixture.execution(QUORUM_FIXTURE_NOW);
        let bind =
            verify_quorum_authorization_slot_bind(&body, &ctx, QUORUM_FIXTURE_NOW).test_unwrap();
        let anchored = fixture
            .slot_anchor()
            .compare_and_swap_bind(bind)
            .test_unwrap();

        // Another authorization for the same resource slot loses the race.
        let mut rival = body.clone();
        rival.expires_at -= 1;
        rival.authorization_id = rival.recompute_authorization_id().test_unwrap();
        let rival_bind =
            verify_quorum_authorization_slot_bind(&rival, &ctx, QUORUM_FIXTURE_NOW).test_unwrap();
        assert!(fixture
            .slot_anchor()
            .compare_and_swap_bind(rival_bind)
            .is_err());

        let burn = verify_quorum_authorization_slot_burn(
            &body,
            &anchored.checkpoint,
            fixture.trust_store().as_ref(),
            QUORUM_FIXTURE_NOW,
        )
        .test_unwrap();
        let burned = fixture
            .slot_anchor()
            .compare_and_swap_burn(burn)
            .test_unwrap();
        verify_burned_quorum_authorization_slot(
            &body,
            &anchored.checkpoint,
            &burned,
            fixture.trust_store().as_ref(),
            QUORUM_FIXTURE_NOW,
        )
        .test_unwrap();

        // A burned slot cannot complete.
        let roster = fixture
            .resolve_epoch_checkpoint(SCOPE)
            .test_unwrap()
            .verify(&fixture.history())
            .test_unwrap();
        let proof = assemble_certificate(
            body.clone(),
            fixture.member_signatures(&body).test_unwrap(),
            &roster,
        )
        .test_unwrap();
        assert!(verify_quorum_authorization_slot_completion(
            &anchored.checkpoint,
            &proof,
            &ctx,
            "archive",
            QUORUM_FIXTURE_NOW,
        )
        .and_then(|completion| fixture.slot_anchor().compare_and_swap_complete(completion))
        .is_err());
    });
}
