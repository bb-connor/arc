//! Clearing lifecycle projection tests that need no authority: pure
//! composition of the round and obligation heads. Projections that a verifier
//! must authorize live in `clearing.rs` (through `Finalizing` and abort) and in
//! `clearing_post_finalize.rs` (pending L8's sealed quorum fixture).

#[path = "support/clearing_projection.rs"]
mod projection_support;

use projection_support::*;

#[test]
fn aborted_round_releases_every_reservation_in_the_winning_batch() -> TestResult {
    let inputs = vec![reserved_obligation(1)?, reserved_obligation(2)?];
    let core = core(&inputs)?;
    let reserved = ClearingRoundLifecycleRecordV1::reserved(&core)?;
    let reserved_head = round_head(&reserved)?;
    let mut anchored = inputs
        .iter()
        .map(|input| {
            Ok(AnchoredClearingObligationV1 {
                input: input.clone(),
                head: obligation_head(input, &core.governance_scope_id)?,
            })
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let abort_digest = digest("signed-abort");
    let zero_dispatch_proof_digest = digest("zero-dispatch");
    let authority_digest = digest("abort-authority");
    let aborting = compose_clearing_lifecycle_transition(
        &reserved_head,
        &anchored,
        ClearingRoundTransitionV1::BeginAbort {
            abort_digest: abort_digest.clone(),
            zero_dispatch_proof_digest: zero_dispatch_proof_digest.clone(),
            authority_digest: authority_digest.clone(),
            quorum_burn_checkpoint_digest: None,
        },
        501,
    )?;
    let aborting_heads = next_heads(&aborting);
    let aborting_head = aborting_heads[0].clone();
    anchored = anchored_obligations(&inputs, &aborting_heads)
        .ok_or("projection omitted an obligation head")?;
    let aborted = compose_clearing_lifecycle_transition(
        &aborting_head,
        &anchored,
        ClearingRoundTransitionV1::Abort {
            abort_digest,
            zero_dispatch_proof_digest,
            authority_digest,
        },
        502,
    )?;
    assert_eq!(aborted.transitions().len(), inputs.len() + 1);
    for transition in aborted
        .transitions()
        .iter()
        .filter(|transition| transition.resource_key.resource_family == "obligation_disposition")
    {
        let EconomicContentV1::Inline { value } = &transition.next_head.state else {
            return Err("released disposition is not inline".into());
        };
        let disposition: ObligationDispositionRecordV1 = serde_json::from_value(value.clone())?;
        assert!(matches!(
            disposition.disposition(),
            ObligationDispositionV1::PerCall
        ));
    }
    Ok(())
}

#[test]
fn finalizing_round_records_are_bounded_and_abort_requires_a_burn() -> TestResult {
    let inputs = vec![reserved_obligation(1)?];
    let core = core(&inputs)?;
    let reserved = ClearingRoundLifecycleRecordV1::reserved(&core)?;
    let reserved_head = round_head(&reserved)?;
    let mut anchored = vec![AnchoredClearingObligationV1 {
        input: inputs[0].clone(),
        head: obligation_head(&inputs[0], &core.governance_scope_id)?,
    }];
    let proposed = compose_clearing_lifecycle_transition(
        &reserved_head,
        &anchored,
        ClearingRoundTransitionV1::Propose {
            output_manifest_digest: digest("output-manifest"),
            authority_digest: digest("proposal-authority"),
        },
        501,
    )?;
    let proposed_heads = next_heads(&proposed);
    let proposed_head = proposed_heads[0].clone();
    anchored = anchored_obligations(&inputs, &proposed_heads)
        .ok_or("projection omitted an obligation head")?;
    let finalizing = compose_clearing_lifecycle_transition(
        &proposed_head,
        &anchored,
        ClearingRoundTransitionV1::BeginFinalization {
            acceptance_root: digest("acceptances"),
            acceptance_count: 1,
            authority_digest: digest("finalization-authority"),
        },
        502,
    )?;
    let finalizing_heads = next_heads(&finalizing);
    let finalizing_head = finalizing_heads[0].clone();
    let EconomicContentV1::Inline { value } = &finalizing_head.state else {
        return Err("finalizing head did not contain inline state".into());
    };
    let control_record: ClearingRoundLifecycleRecordV1 = serde_json::from_value(value.clone())?;
    control_record.validate()?;
    validate_schema("clearing-round-lifecycle.v1.json", &control_record)?;
    let mut impossible_record = value.clone();
    impossible_record["participantAcceptanceCount"] = serde_json::json!(1025);
    let impossible_record: ClearingRoundLifecycleRecordV1 =
        serde_json::from_value(impossible_record)?;
    assert!(matches!(
        impossible_record.validate(),
        Err(ClearingError::InvalidField("participant_acceptance_count"))
    ));
    let violations = schema_violations(validate_schema(
        "clearing-round-lifecycle.v1.json",
        &impossible_record,
    ))?;
    assert_eq!(
        violations,
        vec!["1025 is greater than the maximum of 1024".to_owned()]
    );
    anchored = anchored_obligations(&inputs, &finalizing_heads)
        .ok_or("projection omitted an obligation head")?;
    assert!(matches!(
        compose_clearing_lifecycle_transition(
            &finalizing_head,
            &anchored,
            ClearingRoundTransitionV1::BeginAbort {
                abort_digest: digest("abort"),
                zero_dispatch_proof_digest: digest("zero-dispatch"),
                authority_digest: digest("abort-authority"),
                quorum_burn_checkpoint_digest: None,
            },
            503,
        ),
        Err(ClearingError::IllegalLifecycleTransition)
    ));
    Ok(())
}
