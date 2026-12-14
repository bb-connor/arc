//! Clearing round integration tests through `Finalizing` and abort. Every
//! artifact is signed with real ML-DSA-87 keys and verified through the
//! public replay verifiers. The quorum-authorized steps after `Finalizing`
//! live in `clearing_post_finalize.rs`, pending L8's sealed quorum fixture.

#[path = "support/clearing_flow.rs"]
mod flow_support;

use flow_support::*;

#[test]
fn acyclic_chain_reduces_to_one_direct_intent() -> TestResult {
    let participant_authority = Keypair::from_seed(&[1; 32]);
    let obligation_authority = Keypair::from_seed(&[2; 32]);
    let obligations = vec![
        reserved_obligation(1, "A", "B", "USD", 100)?,
        reserved_obligation(2, "B", "C", "USD", 100)?,
    ];
    let request = signed_request(
        obligations.clone(),
        &participant_authority,
        &obligation_authority,
    )?;
    let output = compute_netting_round(
        &request,
        &trust(&participant_authority, &obligation_authority)?,
    )?;

    assert_eq!(output.intents.len(), 1);
    assert_eq!(output.intents[0].debtor_participant_id, "A");
    assert_eq!(output.intents[0].creditor_participant_id, "C");
    assert_eq!(output.intents[0].amount.units, 100);
    verify_netting_round(
        &request,
        &trust(&participant_authority, &obligation_authority)?,
        &output,
    )?;
    let mut tampered = output.clone();
    tampered.intents[0].amount.units = 101;
    assert!(matches!(
        verify_netting_round(
            &request,
            &trust(&participant_authority, &obligation_authority)?,
            &tampered,
        )
        .err(),
        Some(ClearingError::InvalidField("round_output"))
    ));
    let authority_trust = trust(&participant_authority, &obligation_authority)?;
    assert!(matches!(
        sign_netting_round(
            &request,
            &tampered,
            &authority_trust,
            &subject(&participant_authority),
        )
        .err(),
        Some(ClearingError::InvalidField("round_output"))
    ));
    let signed = sign_netting_round(
        &request,
        &output,
        &authority_trust,
        &subject(&participant_authority),
    )?;
    validate_schema(
        "clearing-participant-snapshot.v1.json",
        &request.participant_snapshot,
    )?;
    for acknowledgement in &request.participant_acknowledgements {
        validate_schema(
            "clearing-participant-snapshot-acknowledgement.v1.json",
            acknowledgement,
        )?;
    }
    validate_schema("clearing-input-manifest.v1.json", &request.input_manifest)?;
    validate_schema("clearing-netting-round-core.v1.json", &signed.core)?;
    for statement in &signed.participant_statements {
        validate_schema("clearing-participant-statement.v1.json", statement)?;
    }
    for intent in &signed.intents {
        validate_schema("clearing-settlement-intent.v1.json", intent)?;
    }
    for transformation in &signed.transformations {
        validate_schema("clearing-atom-transformation.v1.json", transformation)?;
    }
    validate_schema("clearing-output-manifest.v1.json", &signed.output_manifest)?;
    assert_eq!(
        verify_signed_netting_round(&request, &authority_trust, &signed)?,
        output
    );
    let mut tampered_signed = signed;
    tampered_signed.intents[0].body.amount.units = 101;
    assert!(matches!(
        verify_signed_netting_round(&request, &authority_trust, &tampered_signed).err(),
        Some(ClearingError::AuthorityVerification)
    ));
    let mut unknown_field = serde_json::to_value(&tampered_signed.core)?;
    unknown_field["unexpected"] = serde_json::Value::Bool(true);
    assert!(
        serde_json::from_value::<SignedNettingRoundCoreV1>(unknown_field)
            .err()
            .is_some_and(|error| error.to_string().contains("unknown field `unexpected`"))
    );

    let mut missing_acknowledgement = request.clone();
    missing_acknowledgement.participant_acknowledgements.pop();
    assert!(matches!(
        compute_netting_round(&missing_acknowledgement, &authority_trust).err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let mut shuffled = request;
    shuffled.obligations.reverse();
    let shuffled_output = compute_netting_round(
        &shuffled,
        &trust(&participant_authority, &obligation_authority)?,
    )?;
    assert_eq!(output, shuffled_output);
    Ok(())
}

#[test]
fn participant_acceptances_bind_every_affected_statement_after_the_dispute_window() -> TestResult {
    let round = finalizing_round()?;
    let FinalizingRound {
        request,
        output,
        signed_output,
        acceptances,
        dispute_window: closed_dispute_window,
        verified,
        proposed_head,
        finalizing_head,
        finalizing_obligations,
        finalization_body,
        signed_finalization,
        replay_pins,
        begin_replay,
        ..
    } = &round;
    let mut finalization_trust = round.finalization_trust.clone();
    assert_eq!(verified.acceptance_count(), 3);
    assert_eq!(verified.round_id(), "round-1");
    assert_eq!(
        verified.output_manifest_digest(),
        output.output_manifest.digest()?
    );
    for acceptance in acceptances {
        validate_schema("clearing-participant-acceptance.v1.json", acceptance)?;
    }
    assert!(matches!(
        verified.begin_finalization_transition(),
        ClearingRoundTransitionV1::BeginFinalization {
            acceptance_count: 3,
            ..
        }
    ));
    validate_schema("clearing-round-finalization.v1.json", signed_finalization)?;
    let action = finalization_body.quorum_action_preimage()?;
    assert_eq!(action.resource_id(), "round-1");
    assert_eq!(action.resource_version(), finalizing_head.resource_version);
    assert_eq!(action.resource_fence(), finalizing_head.lifecycle_fence);

    assert_eq!(
        verify_clearing_lifecycle_replay_authority(
            proposed_head,
            begin_replay,
            replay_pins,
            None,
            Some(closed_dispute_window),
        )?,
        ClearingReplayResultV1::Direct
    );
    let mut forged_dispute_replay = begin_replay.clone();
    let ClearingLifecycleReplayEvidenceV1::BeginFinalization {
        acceptances: replay_acceptances,
    } = &mut forged_dispute_replay.evidence
    else {
        return Err("begin-finalization replay used the wrong evidence".into());
    };
    replay_acceptances.dispute_status.checkpoint_digest = digest("forged-dispute-checkpoint");
    assert!(matches!(
        verify_clearing_lifecycle_replay_authority(
            proposed_head,
            &forged_dispute_replay,
            replay_pins,
            None,
            Some(closed_dispute_window),
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    // Finalize needs a verified quorum authorization. The generic composer
    // refuses it, so no caller can finalize on a claimed binding.
    assert!(matches!(
        compose_clearing_lifecycle_transition(
            finalizing_head,
            finalizing_obligations,
            ClearingRoundTransitionV1::Finalize {
                finalization_digest: signed_finalization.body_ref()?.to_hex(),
                quorum: EconomicQuorumBindingV1 {
                    authorization_slot_id: digest("claimed-slot"),
                    authorization_id: digest("claimed-authorization"),
                    action_digest: action.action_digest()?.to_hex(),
                    signer_set_digest: digest("claimed-signer-set"),
                },
            },
            560,
        )
        .err(),
        Some(ClearingError::IllegalLifecycleTransition)
    ));

    let mut alternate_acceptances = acceptances.clone();
    alternate_acceptances[0] = SignedClearingParticipantAcceptanceV1::sign(
        ClearingParticipantAcceptanceBodyV1 {
            accepted_at_unix_ms: 511,
            ..alternate_acceptances[0].body.clone()
        },
        &subject(&participant_key("A")),
    )?;
    let alternate_verified = verify_clearing_participant_acceptances(
        request,
        signed_output,
        &alternate_acceptances,
        closed_dispute_window,
        &finalization_trust,
    )?;
    assert!(matches!(
        prepare_clearing_round_finalization(
            finalizing_head,
            &alternate_verified,
            &finalization_trust,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let mut expired_finalization_trust = finalization_trust.clone();
    expired_finalization_trust.trusted_time_unix_ms = 250_000;
    assert!(matches!(
        prepare_clearing_round_finalization(
            finalizing_head,
            verified,
            &expired_finalization_trust,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let mut incomplete = acceptances.clone();
    incomplete.pop();
    assert!(matches!(
        verify_clearing_participant_acceptances(
            request,
            signed_output,
            &incomplete,
            closed_dispute_window,
            &finalization_trust,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let mut wrong_statement = acceptances.clone();
    wrong_statement[0] = SignedClearingParticipantAcceptanceV1::sign(
        ClearingParticipantAcceptanceBodyV1 {
            participant_statement_digest: output.participant_statements[1].digest()?,
            ..wrong_statement[0].body.clone()
        },
        &subject(&participant_key("A")),
    )?;
    assert!(matches!(
        verify_clearing_participant_acceptances(
            request,
            signed_output,
            &wrong_statement,
            closed_dispute_window,
            &finalization_trust,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let mut expired = acceptances.clone();
    expired[0] = SignedClearingParticipantAcceptanceV1::sign(
        ClearingParticipantAcceptanceBodyV1 {
            expires_at_unix_ms: 550,
            ..expired[0].body.clone()
        },
        &subject(&participant_key("A")),
    )?;
    assert!(matches!(
        verify_clearing_participant_acceptances(
            request,
            signed_output,
            &expired,
            closed_dispute_window,
            &finalization_trust,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    finalization_trust.trusted_time_unix_ms = 499;
    assert!(matches!(
        verify_clearing_participant_acceptances(
            request,
            signed_output,
            &acceptances,
            closed_dispute_window,
            &finalization_trust,
        )
        .err(),
        Some(ClearingError::InvalidField("dispute_window"))
    ));
    finalization_trust.trusted_time_unix_ms = 550;
    assert!(matches!(
        verify_clearing_participant_acceptances(
            request,
            signed_output,
            &acceptances,
            &DisputeWindow {
                unresolved_dispute_count: 1,
            },
            &finalization_trust,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));
    Ok(())
}

#[test]
fn finalization_and_abort_compete_on_one_complete_external_projection() -> TestResult {
    let round = finalizing_round()?;
    let admission_authority = Keypair::from_seed(&[23; 32]);
    let mut clearing_trust = round.finalization_trust.clone();
    clearing_trust.trusted_time_unix_ms = 520;
    let proof_trust = ClearingZeroDispatchTrustV1 {
        authority_id: "admission-authority".to_owned(),
        authority_key: admission_authority.public_key(),
        authority_key_epoch: 1,
        admission_store_id: "admission-store-primary".to_owned(),
        admission_commit_sequence: 12,
        admission_commit_digest: digest("admission-commit"),
        trusted_time_unix_ms: 520,
    };
    let statuses = round
        .output
        .intents
        .iter()
        .map(ClearingIntentDispatchStatusV1::absent)
        .collect::<Result<Vec<_>, _>>()?;
    let signed_proof = sign_clearing_zero_dispatch_proof(
        prepare_clearing_zero_dispatch_proof(
            &round.proposed_head,
            &round.request,
            Some(&round.signed_output),
            statuses,
            &clearing_trust,
            &proof_trust,
            560,
        )?,
        &proof_trust,
        &subject(&admission_authority),
    )?;
    let verified_proof = verify_clearing_zero_dispatch_proof(
        &round.proposed_head,
        &round.request,
        Some(&round.signed_output),
        &signed_proof,
        &clearing_trust,
        &proof_trust,
    )?;
    clearing_trust.trusted_time_unix_ms = 525;
    let signed_abort = sign_clearing_round_abort(
        prepare_clearing_round_abort(
            &round.proposed_head,
            &verified_proof,
            ClearingRoundAbortReasonV1::OperatorCancelled,
            digest("abort-authority"),
            None,
            &clearing_trust,
        )?,
        &clearing_trust,
        &subject(&round.obligation_authority),
    )?;
    let verified_abort = verify_clearing_round_abort(
        &round.proposed_head,
        &verified_proof,
        &signed_abort,
        None,
        &clearing_trust,
    )?;
    let aborting = compose_clearing_lifecycle_transition(
        &round.proposed_head,
        &round.proposed_obligations,
        verified_abort.begin_abort_transition(),
        525,
    )?;
    validate_schema("clearing-round-transition-proof.v1.json", aborting.proof())?;
    assert_eq!(round.finalizing.transitions().len(), 3);
    assert_eq!(aborting.transitions().len(), 3);
    assert_eq!(
        round.finalizing.transitions()[0].expected_head_digest,
        aborting.transitions()[0].expected_head_digest
    );

    let abort_replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: aborting.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::BeginAbort {
            abort: Box::new(ClearingAbortReplayV1 {
                request: round.request.clone(),
                signed_output: Some(round.signed_output.clone()),
                zero_dispatch_proof: signed_proof,
                abort: signed_abort,
                finalization_burn: None,
            }),
        },
    };
    let abort_pins = ClearingLifecycleAuthorityPinsV1 {
        trusted_time_unix_ms: 525,
        acceptance_time_unix_ms: None,
        abort_time_unix_ms: Some(525),
        admission_checkpoint: Some((
            proof_trust.admission_commit_sequence,
            proof_trust.admission_commit_digest.clone(),
        )),
        ..round.replay_pins.clone()
    };

    let current_view = signed_anchor_view(next_heads_of(&round.proposed), 550)?;
    let verified_current = verify_economic_state_view(current_view.clone(), &state_anchor_pins()?)?;
    let finalizing_batch = signed_projection_batch(&round.finalizing, &current_view)?;
    let aborting_batch = signed_projection_batch(&aborting, &current_view)?;
    let finalizing_verifier = ClearingLifecycleReplayBatchVerifier::new(
        round.begin_replay.clone(),
        round.replay_pins.clone(),
        None,
        Some(Arc::new(DisputeWindow {
            unresolved_dispute_count: 0,
        })),
    )?;
    let aborting_verifier =
        ClearingLifecycleReplayBatchVerifier::new(abort_replay, abort_pins, None, None)?;
    let finalizing_advance = verify_economic_state_batch_advance(
        &verified_current,
        finalizing_batch,
        &state_anchor_pins()?,
        &finalizing_verifier,
    )?;
    verify_economic_state_batch_advance(
        &verified_current,
        aborting_batch.clone(),
        &state_anchor_pins()?,
        &aborting_verifier,
    )?;
    // Each verifier authorizes only the transition its replay proves.
    assert_clearing_round_proof_rejected(verify_economic_state_batch_advance(
        &verified_current,
        aborting_batch.clone(),
        &state_anchor_pins()?,
        &finalizing_verifier,
    ));

    let mut committed_view = signed_anchor_view(
        finalizing_advance
            .batch()
            .transitions
            .iter()
            .map(|transition| transition.next_head.clone())
            .collect(),
        551,
    )?;
    committed_view.checkpoint_sequence = finalizing_advance.batch().checkpoint_sequence;
    committed_view.checkpoint_digest = finalizing_advance.batch().checkpoint_digest.clone();
    committed_view.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    let verified_committed = verify_economic_state_view(committed_view, &state_anchor_pins()?)?;
    verify_economic_state_batch_commit(
        &finalizing_advance,
        &verified_committed,
        &state_anchor_pins()?,
    )?;
    assert!(matches!(
        verify_economic_state_batch_advance(
            &verified_committed,
            aborting_batch,
            &state_anchor_pins()?,
            &aborting_verifier,
        ),
        Err(EconomicStateAnchorError::InvalidView(
            "batch checkpoint predecessor mismatch"
        ))
    ));

    let mut omitted = signed_projection_batch(&aborting, &current_view)?;
    omitted.transitions.pop();
    omitted.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    assert!(matches!(
        verify_economic_state_batch_advance(
            &verified_current,
            omitted,
            &state_anchor_pins()?,
            &aborting_verifier,
        ),
        Err(EconomicStateAnchorError::TransitionProofRejected(_))
    ));
    Ok(())
}

#[test]
fn signed_abort_releases_only_after_complete_zero_dispatch_and_the_winning_fence() -> TestResult {
    let participant_authority = Keypair::from_seed(&[31; 32]);
    let obligation_authority = Keypair::from_seed(&[32; 32]);
    let admission_authority = Keypair::from_seed(&[33; 32]);
    let request = signed_request(
        vec![
            reserved_obligation(1, "A", "B", "USD", 100)?,
            reserved_obligation(2, "B", "C", "USD", 100)?,
        ],
        &participant_authority,
        &obligation_authority,
    )?;
    let mut clearing_trust = trust(&participant_authority, &obligation_authority)?;
    let output = compute_netting_round(&request, &clearing_trust)?;
    let signed_output = sign_netting_round(
        &request,
        &output,
        &clearing_trust,
        &subject(&participant_authority),
    )?;
    let reserved = ClearingRoundLifecycleRecordV1::reserved(&output.core)?;
    let reserved_head = clearing_head(&reserved)?;
    let anchored = anchored_obligations(&request.obligations, &output.core.governance_scope_id)?;
    let proposed = compose_clearing_lifecycle_transition(
        &reserved_head,
        &anchored,
        ClearingRoundTransitionV1::Propose {
            output_manifest_digest: output.output_manifest.digest()?,
            authority_digest: signed_output.output_manifest.body_ref()?.to_hex(),
        },
        501,
    )?;
    let proposed_heads = proposed
        .transitions()
        .iter()
        .map(|transition| transition.next_head.clone())
        .collect::<Vec<_>>();
    let proposed_head = proposed_heads
        .iter()
        .find(|head| head.resource_key.resource_family == "clearing_round")
        .ok_or("missing proposed round head")?;
    let proposed_obligations = advance_anchored_obligations(&request.obligations, &proposed_heads)?;

    clearing_trust.trusted_time_unix_ms = 520;
    let proof_trust = ClearingZeroDispatchTrustV1 {
        authority_id: "admission-authority".to_owned(),
        authority_key: admission_authority.public_key(),
        authority_key_epoch: 9,
        admission_store_id: "admission-store-primary".to_owned(),
        admission_commit_sequence: 12,
        admission_commit_digest: digest("admission-commit"),
        trusted_time_unix_ms: 520,
    };
    let statuses = output
        .intents
        .iter()
        .map(ClearingIntentDispatchStatusV1::absent)
        .collect::<Result<Vec<_>, _>>()?;
    let proof_body = prepare_clearing_zero_dispatch_proof(
        proposed_head,
        &request,
        Some(&signed_output),
        statuses.clone(),
        &clearing_trust,
        &proof_trust,
        560,
    )?;
    let signed_proof = sign_clearing_zero_dispatch_proof(
        proof_body,
        &proof_trust,
        &subject(&admission_authority),
    )?;
    validate_schema("clearing-zero-dispatch-proof.v1.json", &signed_proof)?;
    let verified_proof = verify_clearing_zero_dispatch_proof(
        proposed_head,
        &request,
        Some(&signed_output),
        &signed_proof,
        &clearing_trust,
        &proof_trust,
    )?;
    let mut advanced_checkpoint = proof_trust.clone();
    advanced_checkpoint.admission_commit_sequence += 1;
    advanced_checkpoint.admission_commit_digest = digest("advanced-admission-commit");
    assert!(matches!(
        verify_clearing_zero_dispatch_proof(
            proposed_head,
            &request,
            Some(&signed_output),
            &signed_proof,
            &clearing_trust,
            &advanced_checkpoint,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    clearing_trust.trusted_time_unix_ms = 525;
    let abort_body = prepare_clearing_round_abort(
        proposed_head,
        &verified_proof,
        ClearingRoundAbortReasonV1::OperatorCancelled,
        digest("abort-authority"),
        None,
        &clearing_trust,
    )?;
    let signed_abort =
        sign_clearing_round_abort(abort_body, &clearing_trust, &subject(&obligation_authority))?;
    validate_schema("clearing-round-abort.v1.json", &signed_abort)?;
    let verified_abort = verify_clearing_round_abort(
        proposed_head,
        &verified_proof,
        &signed_abort,
        None,
        &clearing_trust,
    )?;
    let aborting = compose_clearing_lifecycle_transition(
        proposed_head,
        &proposed_obligations,
        verified_abort.begin_abort_transition(),
        525,
    )?;
    let aborting_heads = aborting
        .transitions()
        .iter()
        .map(|transition| transition.next_head.clone())
        .collect::<Vec<_>>();
    let aborting_head = aborting_heads
        .iter()
        .find(|head| head.resource_key.resource_family == "clearing_round")
        .ok_or("missing aborting round head")?;
    let aborting_obligations = advance_anchored_obligations(&request.obligations, &aborting_heads)?;
    let aborted = compose_clearing_lifecycle_transition(
        aborting_head,
        &aborting_obligations,
        verified_abort.abort_transition(aborting_head, aborting.proof())?,
        526,
    )?;
    let aborted_round = aborted
        .transitions()
        .iter()
        .find(|transition| transition.resource_key.resource_family == "clearing_round")
        .ok_or("missing aborted round head")?;
    assert_eq!(aborted_round.next_head.lifecycle_state, "aborted");
    let replay_pins = ClearingLifecycleAuthorityPinsV1 {
        trusted_time_unix_ms: 501,
        zero_dispatch_authority_id: proof_trust.authority_id.clone(),
        zero_dispatch_authority_key: proof_trust.authority_key.clone(),
        zero_dispatch_authority_key_epoch: proof_trust.authority_key_epoch,
        admission_store_id: proof_trust.admission_store_id.clone(),
        ..lifecycle_pins(&clearing_trust)
    };
    let abort_pins = |trusted_time_unix_ms| ClearingLifecycleAuthorityPinsV1 {
        trusted_time_unix_ms,
        abort_time_unix_ms: Some(525),
        admission_checkpoint: Some((
            proof_trust.admission_commit_sequence,
            proof_trust.admission_commit_digest.clone(),
        )),
        ..replay_pins.clone()
    };
    let proposal_replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: proposed.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::Proposal {
            request: Box::new(request.clone()),
            signed_output: Box::new(signed_output.clone()),
        },
    };
    assert_eq!(
        verify_clearing_lifecycle_replay_authority(
            &reserved_head,
            &proposal_replay,
            &replay_pins,
            None,
            None,
        )?,
        ClearingReplayResultV1::Direct
    );
    let abort_replay = ClearingAbortReplayV1 {
        request: request.clone(),
        signed_output: Some(signed_output.clone()),
        zero_dispatch_proof: signed_proof.clone(),
        abort: signed_abort.clone(),
        finalization_burn: None,
    };
    let begin_replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: aborting.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::BeginAbort {
            abort: Box::new(abort_replay.clone()),
        },
    };
    assert_eq!(
        verify_clearing_lifecycle_replay_authority(
            proposed_head,
            &begin_replay,
            &abort_pins(525),
            None,
            None,
        )?,
        ClearingReplayResultV1::Direct
    );
    assert_eq!(
        begin_replay.claimed_admission_checkpoint(),
        Some((
            proof_trust.admission_store_id.as_str(),
            proof_trust.admission_commit_sequence,
            proof_trust.admission_commit_digest.as_str(),
        ))
    );
    let completion_replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: aborted.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::Abort {
            preabort_round_head: Box::new(proposed_head.clone()),
            begin_abort_proof: Box::new(aborting.proof().clone()),
            abort: Box::new(abort_replay),
        },
    };
    assert_eq!(
        verify_clearing_lifecycle_replay_authority(
            aborting_head,
            &completion_replay,
            &abort_pins(526),
            None,
            None,
        )?,
        ClearingReplayResultV1::Direct
    );
    let canonical_replay = canonical_json_bytes(&completion_replay)?;
    let decoded_replay: ClearingLifecycleReplayV1 = serde_json::from_slice(&canonical_replay)?;
    assert_eq!(decoded_replay, completion_replay);
    let mut substituted_replay = completion_replay;
    let ClearingLifecycleReplayEvidenceV1::Abort {
        begin_abort_proof, ..
    } = &mut substituted_replay.evidence
    else {
        return Err("completion replay used the wrong evidence".into());
    };
    begin_abort_proof.source_round_head_digest = digest("substituted-source");
    assert!(matches!(
        verify_clearing_lifecycle_replay_authority(
            aborting_head,
            &substituted_replay,
            &abort_pins(526),
            None,
            None,
        )
        .err(),
        Some(ClearingError::IllegalLifecycleTransition)
    ));
    for transition in aborted
        .transitions()
        .iter()
        .filter(|transition| transition.resource_key.resource_family == "obligation_disposition")
    {
        let EconomicContentV1::Inline { value } = &transition.next_head.state else {
            return Err("released obligation did not contain inline state".into());
        };
        let disposition: ObligationDispositionRecordV1 = serde_json::from_value(value.clone())?;
        assert_eq!(disposition.disposition(), &ObligationDispositionV1::PerCall);
    }

    let mut incomplete = statuses;
    incomplete.pop();
    assert!(matches!(
        prepare_clearing_zero_dispatch_proof(
            proposed_head,
            &request,
            Some(&signed_output),
            incomplete,
            &clearing_trust,
            &proof_trust,
            560,
        )
        .err(),
        Some(ClearingError::IncompleteLifecycleProjection)
    ));
    assert!(matches!(
        sign_clearing_round_abort(
            signed_abort.body.clone(),
            &clearing_trust,
            &subject(&participant_authority),
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));
    assert!(matches!(
        verified_abort
            .abort_transition(proposed_head, aborting.proof())
            .err(),
        Some(ClearingError::IllegalLifecycleTransition)
    ));
    let mut substituted_proof = aborting.proof().clone();
    let ClearingRoundTransitionV1::BeginAbort {
        zero_dispatch_proof_digest,
        ..
    } = &mut substituted_proof.transition
    else {
        return Err("aborting proof used the wrong transition".into());
    };
    *zero_dispatch_proof_digest = digest("substituted-zero-dispatch");
    assert!(matches!(
        verified_abort
            .abort_transition(aborting_head, &substituted_proof)
            .err(),
        Some(ClearingError::IllegalLifecycleTransition)
    ));
    let mut expired_trust = clearing_trust;
    expired_trust.trusted_time_unix_ms = 560;
    assert!(matches!(
        prepare_clearing_round_abort(
            proposed_head,
            &verified_proof,
            ClearingRoundAbortReasonV1::OperatorCancelled,
            digest("abort-authority"),
            None,
            &expired_trust,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));
    Ok(())
}

#[path = "clearing/netting_edge_cases.rs"]
mod netting_edge_cases;
