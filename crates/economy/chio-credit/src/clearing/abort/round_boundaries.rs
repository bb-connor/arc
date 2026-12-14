//! Signed clearing inputs and anchored slot burns. The lifecycle projection
//! exercises the Finalizing boundary without creating a live quorum permit.
use super::*;
use crate::obligation::{
    derive_obligation_payee_binding_digest, ObligationAtomInputV1, ObligationCreditElectionV1,
    ObligationDispositionTransitionV1,
};
use chio_core_types::crypto::{sign_wrapped, DisjointRoleKeys, Keypair};
use chio_core_types::economic_continuity::{
    EconomicContentV1, EconomicResourceKeyV1, CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA,
};
use chio_federation::quorum_cert::{
    quorum_authorization_session_id, quorum_authorization_slot_id, signing_message_digest,
    verify_burned_quorum_authorization_slot, Digest32, QuorumAnchoredSlot,
    QuorumAuthorizationBodyV1, QuorumSlotCheckpointBodyV1, QuorumSlotCheckpointV1,
    QuorumTrustStore, CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA, CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA,
};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ADMISSION: u64 = 8_000;
const HEAD_FLOOR: u64 = 10_000;
const BURNED: u64 = 11_000;
const LATER: u64 = 12_000;
const EXPIRY: u64 = 20_000;

fn signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

fn reserve(round_id: &str) -> Result<ClearingObligationInputV1, ObligationError> {
    let atom = ObligationAtomV1::new(ObligationAtomInputV1 {
        economic_intent_digest: "01".repeat(32),
        source_receipt_id: "receipt".into(),
        source_receipt_digest: "02".repeat(32),
        debtor_id: "alice".into(),
        original_creditor_id: "bob".into(),
        original_settlement_destination_ref: "acct:bob".into(),
        payee_binding_digest: derive_obligation_payee_binding_digest("bob", "acct:bob")?,
        amount: MonetaryAmount {
            currency: "USD".into(),
            units: 10,
        },
        credit_election: ObligationCreditElectionV1::NotCredit,
        pre_action_authority_digest: "03".repeat(32),
        created_at_unix_ms: 1_000,
        due_at_unix_ms: EXPIRY,
    })?;
    let disposition = ObligationDispositionRecordV1::produced(&atom)?.advance(
        &atom,
        ObligationDispositionTransitionV1::ReserveClearing {
            round_id: round_id.into(),
            authority_digest: "04".repeat(32),
        },
    )?;
    Ok(ClearingObligationInputV1 {
        source_sequence: 1,
        atom,
        disposition,
    })
}

#[test]
fn clearing_obligation_rejects_unusable_round_id_before_reserving() -> TestResult {
    let valid = "r".repeat(123) + ".-:/_";
    let input = reserve(&valid)?;
    assert!(matches!(
        input.disposition.disposition(),
        ObligationDispositionV1::ClearingReserved { round_id } if round_id == &valid
    ));
    for id in ["r".repeat(129), "r?".into(), "r r".into(), "é".into()] {
        assert!(matches!(
            reserve(&id),
            Err(ObligationError::InvalidField("round_id"))
        ));
    }
    Ok(())
}

struct Round {
    request: ClearingRoundRequestV1,
    trust: ClearingAuthorityTrustV1,
    clearing: RoleSigner,
    obligation: RoleSigner,
    alice: RoleSigner,
    bob: RoleSigner,
}

fn round() -> TestResult<Round> {
    round_with_observer(None)
}

fn round_with_observer(observer: Option<(&RoleSigner, u64)>) -> TestResult<Round> {
    let clearing = signer(AuthorityRole::Subject);
    let obligation = signer(AuthorityRole::Subject);
    let registry = signer(AuthorityRole::Subject);
    let alice = signer(AuthorityRole::Subject);
    let bob = signer(AuthorityRole::Subject);
    let mut participants = vec![("alice", &alice, EXPIRY), ("bob", &bob, EXPIRY)];
    let mut keys = vec![alice.public_key()?, bob.public_key()?];
    if let Some((key, expires)) = observer {
        participants.push(("carol", key, expires));
        keys.push(key.public_key()?);
    }
    let trust = ClearingAuthorityTrustV1 {
        governance_scope_id: "s".repeat(128),
        participant_keys: KeySet::from_untrusted_keys(keys)?,
        admission_time_unix_ms: ADMISSION,
        clearing_authority_id: "clearing".into(),
        clearing_authority_key: clearing.public_key()?,
        clearing_authority_key_epoch: 1,
        participant_authority_id: "registry".into(),
        participant_authority_key: registry.public_key()?,
        participant_key_epoch: 1,
        obligation_authority_id: "obligation".into(),
        obligation_authority_key: obligation.public_key()?,
        obligation_key_epoch: 1,
        trusted_time_unix_ms: HEAD_FLOOR,
    };
    let mut snapshot = ClearingParticipantSnapshotBodyV1 {
        schema: CLEARING_PARTICIPANT_SNAPSHOT_SCHEMA.into(),
        authority_id: trust.participant_authority_id.clone(),
        key_epoch: 1,
        algorithm_version: CLEARING_ALGORITHM_V1.into(),
        valid_from_unix_ms: 1_000,
        expires_at_unix_ms: EXPIRY,
        participants: Vec::new(),
    };
    for &(id, key, _) in &participants {
        snapshot.participants.push(ClearingParticipantBindingV1 {
            participant_id: id.into(),
            identities: vec![id.into()],
            settlement_destination: format!("acct:{id}"),
            acknowledgement_key: key.public_key()?.id(),
            acknowledgement_key_epoch: 1,
        });
    }
    let mut participant_acknowledgements = Vec::new();
    for (id, key, expires_at_unix_ms) in participants {
        participant_acknowledgements.push(sign_subject(
            ClearingParticipantSnapshotAcknowledgementBodyV1 {
                schema: CLEARING_PARTICIPANT_SNAPSHOT_ACKNOWLEDGEMENT_SCHEMA.into(),
                participant_snapshot_digest: snapshot.digest()?,
                participant_id: id.into(),
                algorithm_version: CLEARING_ALGORITHM_V1.into(),
                key_epoch: 1,
                accepted_at_unix_ms: ADMISSION,
                expires_at_unix_ms,
            },
            key,
            &key.public_key()?,
        )?);
    }
    let round_id = "r".repeat(128);
    let input = reserve(&round_id)?;
    let manifest = ClearingInputManifestBodyV1 {
        schema: CLEARING_INPUT_MANIFEST_SCHEMA.into(),
        authority_id: trust.obligation_authority_id.clone(),
        key_epoch: 1,
        source_id: "source".into(),
        epoch: 1,
        range_start_sequence: 1,
        range_end_sequence: 1,
        start_checkpoint_digest: "05".repeat(32),
        end_checkpoint_digest: "06".repeat(32),
        entries: vec![ClearingInputManifestEntryV1::from_reserved(&input)?],
        has_more: false,
        next_cursor: None,
        issued_at_unix_ms: ADMISSION,
        expires_at_unix_ms: EXPIRY,
    };
    let request = ClearingRoundRequestV1 {
        round_id,
        epoch: 1,
        governance_scope_id: trust.governance_scope_id.clone(),
        currency: "USD".into(),
        algorithm_version: CLEARING_ALGORITHM_V1.into(),
        participant_snapshot: sign_subject(snapshot, &registry, &trust.participant_authority_key)?,
        participant_acknowledgements,
        input_manifest: sign_subject(manifest, &obligation, &trust.obligation_authority_key)?,
        obligations: vec![input],
        dispute_window_ends_at_unix_ms: 9_000,
        generated_at_unix_ms: ADMISSION,
    };
    Ok(Round {
        request,
        trust,
        clearing,
        obligation,
        alice,
        bob,
    })
}

#[test]
fn clearing_round_signing_and_reverification_agree_on_acknowledgement_time() -> TestResult {
    let Round {
        mut request,
        trust,
        clearing,
        alice,
        ..
    } = round()?;
    let admission = trust.at_admission()?;
    let output = compute_netting_round(&request, &trust)?;
    let signed = sign_netting_round(&request, &output, &trust, &clearing)?;
    assert_eq!(
        verify_signed_netting_round(&request, &admission, &signed)?,
        output
    );
    // Re-sign so that failure cannot come from a stale signature.
    let ack = request
        .participant_acknowledgements
        .first_mut()
        .ok_or("missing acknowledgement")?;
    let mut body = ack.body.clone();
    body.accepted_at_unix_ms = ADMISSION + 1;
    *ack = sign_subject(body, &alice, &alice.public_key()?)?;
    for clock in [&trust, &admission] {
        assert!(matches!(
            sign_netting_round(&request, &output, clock, &clearing),
            Err(ClearingError::AuthorityVerification)
        ));
        assert!(matches!(
            verify_signed_netting_round(&request, clock, &signed),
            Err(ClearingError::AuthorityVerification)
        ));
    }
    let ack = request
        .participant_acknowledgements
        .first_mut()
        .ok_or("missing acknowledgement")?;
    let mut body = ack.body.clone();
    body.accepted_at_unix_ms = ADMISSION;
    body.expires_at_unix_ms = HEAD_FLOOR;
    *ack = sign_subject(body, &alice, &alice.public_key()?)?;
    verify_signed_netting_round(&request, &admission, &signed)?;
    assert!(matches!(
        sign_netting_round(&request, &output, &trust, &clearing),
        Err(ClearingError::AuthorityVerification)
    ));
    Ok(())
}

struct ClosedWindow;

impl ClearingDisputeWindowResolver for ClosedWindow {
    fn resolve_closed_window(
        &self,
        round_id: &str,
        round_core_digest: &str,
        output_manifest_digest: &str,
        dispute_window_ends_at_unix_ms: u64,
    ) -> Result<ClearingDisputeWindowStatusV1, ClearingError> {
        Ok(ClearingDisputeWindowStatusV1 {
            round_id: round_id.into(),
            round_core_digest: round_core_digest.into(),
            output_manifest_digest: output_manifest_digest.into(),
            dispute_window_ends_at_unix_ms,
            observed_through_unix_ms: HEAD_FLOOR,
            unresolved_dispute_count: 0,
            checkpoint_digest: "07".repeat(32),
        })
    }
}

fn acceptances(
    round: &Round,
    output: &ClearingRoundOutputV1,
    signed: &SignedClearingRoundOutputV1,
) -> TestResult<VerifiedClearingParticipantAcceptancesV1> {
    let accepted = signed_acceptances(round, output, EXPIRY)?;
    Ok(verify_clearing_participant_acceptances(
        &round.request,
        signed,
        &accepted,
        &ClosedWindow,
        &round.trust,
    )?)
}

fn signed_acceptances(
    round: &Round,
    output: &ClearingRoundOutputV1,
    bob_expiry: u64,
) -> TestResult<Vec<SignedClearingParticipantAcceptanceV1>> {
    let mut accepted = Vec::new();
    for (statement, (key, expires_at_unix_ms)) in output
        .participant_statements
        .iter()
        .zip([(&round.alice, EXPIRY), (&round.bob, bob_expiry)])
    {
        accepted.push(sign_subject(
            ClearingParticipantAcceptanceBodyV1 {
                schema: CLEARING_PARTICIPANT_ACCEPTANCE_SCHEMA.into(),
                round_id: round.request.round_id.clone(),
                round_core_digest: output.core.digest()?,
                output_manifest_digest: output.output_manifest.digest()?,
                participant_statement_digest: statement.digest()?,
                participant_id: statement.participant_id.clone(),
                key_epoch: 1,
                // Final acceptances are separate from snapshot acknowledgements.
                accepted_at_unix_ms: HEAD_FLOOR,
                expires_at_unix_ms,
            },
            key,
            &key.public_key()?,
        )?);
    }
    Ok(accepted)
}

fn genesis(
    core: &NettingRoundCoreV1,
    family: &str,
    id: &str,
    version: u64,
    state_name: &str,
    value: &impl Serialize,
) -> TestResult<EconomicResourceHeadV1> {
    let state = EconomicContentV1::Inline {
        value: serde_json::to_value(value)?,
    };
    Ok(EconomicResourceHeadV1 {
        schema: CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA.into(),
        anchor_id: "anchor".into(),
        namespace: "economy".into(),
        resource_key: EconomicResourceKeyV1 {
            resource_family: family.into(),
            scope_id: core.governance_scope_id.clone(),
            resource_id: id.into(),
        },
        head_version: 1,
        resource_version: version,
        lifecycle_fence: version,
        lifecycle_state: state_name.into(),
        state_digest: state.digest()?,
        state,
        operation_id: None,
        effect_idempotency_key: None,
        quorum: None,
        terminal_result: None,
        trusted_clock_high_water: ADMISSION,
        predecessor_digest: None,
    })
}

fn finalizing_head(
    round: &Round,
    output: &ClearingRoundOutputV1,
    accepted: &VerifiedClearingParticipantAcceptancesV1,
) -> TestResult<EconomicResourceHeadV1> {
    let core = &output.core;
    let record = ClearingRoundLifecycleRecordV1::reserved(core)?;
    let mut head = genesis(
        core,
        CLEARING_ROUND_RESOURCE_FAMILY,
        &core.round_id,
        1,
        "reserved",
        &record,
    )?;
    let input = round
        .request
        .obligations
        .first()
        .ok_or("missing obligation")?;
    let mut reservation = AnchoredClearingObligationV1 {
        input: input.clone(),
        head: genesis(
            core,
            CLEARING_OBLIGATION_RESOURCE_FAMILY,
            input.atom.obligation_id(),
            input.disposition.version(),
            "clearing_reserved",
            &input.disposition,
        )?,
    };
    for transition in [
        ClearingRoundTransitionV1::Propose {
            output_manifest_digest: output.output_manifest.digest()?,
            authority_digest: "08".repeat(32),
        },
        accepted.begin_finalization_transition(),
    ] {
        let projection = compose_clearing_lifecycle_transition(
            &head,
            std::slice::from_ref(&reservation),
            transition,
            HEAD_FLOOR,
        )?;
        let next = |key: &EconomicResourceKeyV1| {
            projection
                .transitions()
                .iter()
                .find(|step| &step.next_head.resource_key == key)
                .map(|step| step.next_head.clone())
                .ok_or("missing transition")
        };
        head = next(&head.resource_key)?;
        reservation.head = next(&reservation.head.resource_key)?;
    }
    Ok(head)
}

fn zero_dispatch(
    round: &Round,
    output: &ClearingRoundOutputV1,
    signed: &SignedClearingRoundOutputV1,
    head: &EconomicResourceHeadV1,
) -> TestResult<VerifiedClearingZeroDispatchProofV1> {
    let proof_key = signer(AuthorityRole::Subject);
    let proof_trust = ClearingZeroDispatchTrustV1 {
        authority_id: "zero-dispatch".into(),
        authority_key: proof_key.public_key()?,
        authority_key_epoch: 1,
        admission_store_id: "store".into(),
        admission_commit_sequence: 1,
        admission_commit_digest: "09".repeat(32),
        trusted_time_unix_ms: HEAD_FLOOR,
    };
    let statuses = output
        .intents
        .iter()
        .map(ClearingIntentDispatchStatusV1::absent)
        .collect::<Result<Vec<_>, _>>()?;
    let body = prepare_clearing_zero_dispatch_proof(
        head,
        &round.request,
        Some(signed),
        statuses,
        &round.trust,
        &proof_trust,
        EXPIRY,
    )?;
    let proof = sign_clearing_zero_dispatch_proof(body, &proof_trust, &proof_key)?;
    Ok(verify_clearing_zero_dispatch_proof(
        head,
        &round.request,
        Some(signed),
        &proof,
        &round.trust,
        &proof_trust,
    )?)
}

fn burned_slot(
    body: &ClearingRoundFinalizationBodyV1,
) -> TestResult<VerifiedBurnedQuorumAuthorizationSlot> {
    let registration = quorum_registration(QuorumAuthorizationDomain::ClearingRoundFinalize);
    let action = body.quorum_action_preimage()?;
    let mut authorization = QuorumAuthorizationBodyV1 {
        schema: CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA.into(),
        authorization_id: Digest32::new([0; 32]),
        domain: registration.domain,
        ladder_action_class: registration.ladder_action_class.into(),
        ladder_contract_digest: registration.ladder_contract_digest()?,
        quorum_n: registration.size.threshold(),
        quorum_m: registration.size.members(),
        quorum_scope: registration.quorum_scope.into(),
        scope_id: body.governance_scope_id.clone(),
        resource_id: body.round_id.clone(),
        resource_version: body.source_lifecycle_version,
        resource_fence: body.source_lifecycle_fence,
        action_digest: action.action_digest()?,
        roster_digest: Digest32::new([5; 32]),
        key_epoch: 1,
        issued_at: BURNED / 1000,
        expires_at: EXPIRY / 1000,
    };
    authorization.authorization_id = authorization.recompute_authorization_id()?;
    authorization.validate_action_preimage(&action)?;
    let epoch = signer(AuthorityRole::EpochAnchor).public_key()?;
    let slot = signer(AuthorityRole::SlotAnchor);
    let anchor = slot.public_key()?;
    let pins = DisjointRoleKeys::from_pins([
        (AuthorityRole::EpochAnchor, epoch.clone()),
        (AuthorityRole::SlotAnchor, anchor.clone()),
    ])?;
    let trust = QuorumTrustStore::new(
        [("s".repeat(128), Digest32::new([5; 32]))],
        &pins,
        vec![epoch.id()],
        vec![anchor.id()],
    )?;
    let checkpoint = |body: QuorumSlotCheckpointBodyV1| -> TestResult<QuorumSlotCheckpointV1> {
        let signature = sign_wrapped(&slot, CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA, &body)?
            .0
            .signature;
        Ok(QuorumSlotCheckpointV1 { body, signature })
    };
    let bound = checkpoint(QuorumSlotCheckpointBodyV1 {
        schema: CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA.into(),
        anchor_id: "slot".into(),
        slot_id: quorum_authorization_slot_id(&authorization)?,
        slot_version: 1,
        predecessor_checkpoint_id: None,
        domain: authorization.domain,
        scope_id: authorization.scope_id.clone(),
        resource_id: authorization.resource_id.clone(),
        resource_version: authorization.resource_version,
        resource_fence: authorization.resource_fence,
        ladder_action_class: authorization.ladder_action_class.clone(),
        authorization_id: authorization.authorization_id,
        action_digest: authorization.action_digest,
        roster_digest: authorization.roster_digest,
        key_epoch: authorization.key_epoch,
        session_id: quorum_authorization_session_id(&authorization)?,
        signing_message_digest: signing_message_digest(&authorization)?,
        clock_high_water: BURNED / 1000,
        anchor_key_id: anchor.id(),
        state: QuorumSlotState::Bound,
    })?;
    let burned = QuorumAnchoredSlot {
        checkpoint: checkpoint(QuorumSlotCheckpointBodyV1 {
            state: QuorumSlotState::Burned,
            slot_version: 2,
            predecessor_checkpoint_id: Some(bound.checkpoint_id()?),
            clock_high_water: BURNED / 1000,
            ..bound.body.clone()
        })?,
        bound: Some(bound.clone()),
        authorization_blob: None,
        inclusion: None,
    };
    Ok(verify_burned_quorum_authorization_slot(
        &authorization,
        &bound,
        &burned,
        &trust,
        BURNED / 1000,
    )?)
}

struct Finalizing {
    round: Round,
    head: EconomicResourceHeadV1,
    zero: VerifiedClearingZeroDispatchProofV1,
    body: ClearingRoundFinalizationBodyV1,
}

fn finalizing() -> TestResult<Finalizing> {
    let round = round()?;
    let output = compute_netting_round(&round.request, &round.trust)?;
    let signed = sign_netting_round(&round.request, &output, &round.trust, &round.clearing)?;
    let accepted = acceptances(&round, &output, &signed)?;
    let head = finalizing_head(&round, &output, &accepted)?;
    let zero = zero_dispatch(&round, &output, &signed, &head)?;
    let body = prepare_clearing_round_finalization(&head, &accepted, &round.trust)?;
    Ok(Finalizing {
        round,
        head,
        zero,
        body,
    })
}

#[test]
fn clearing_maximum_identifiers_bind_finalize_action_and_burn() -> TestResult {
    let Finalizing { round, body, .. } = finalizing()?;
    assert_eq!(body.round_id.len(), 128);
    assert_eq!(body.governance_scope_id.len(), 128);
    let slot = burned_slot(&body)?;
    verify_clearing_round_finalization_burn(&body, &slot, BURNED)?;
    for field in ["round_id", "governance_scope_id"] {
        let mut invalid = body.clone();
        let mut request = round.request.clone();
        let mut trust = round.trust.clone();
        if field == "round_id" {
            invalid.round_id.push('x');
            request.round_id.push('x');
        } else {
            invalid.governance_scope_id.push('x');
            request.governance_scope_id.push('x');
            trust.governance_scope_id.push('x');
        }
        assert!(
            matches!(compute_netting_round(&request, &trust), Err(ClearingError::InvalidField(f)) if f == field)
        );
        assert!(
            matches!(invalid.quorum_action_preimage(), Err(ClearingError::InvalidField(f)) if f == field)
        );
        assert!(
            matches!(verify_clearing_round_finalization_burn(&invalid, &slot, BURNED), Err(ClearingError::InvalidField(f)) if f == field)
        );
    }
    Ok(())
}

#[test]
fn clearing_abort_rejects_finalization_before_the_head_or_after_burn() -> TestResult {
    let Finalizing {
        round,
        head,
        zero,
        body,
    } = finalizing()?;
    let trust = ClearingAuthorityTrustV1 {
        trusted_time_unix_ms: LATER,
        ..round.trust
    };
    for finalized_at_unix_ms in [HEAD_FLOOR - 1, HEAD_FLOOR, BURNED, BURNED + 1] {
        let signed = sign_clearing_round_finalization(
            ClearingRoundFinalizationBodyV1 {
                finalized_at_unix_ms,
                ..body.clone()
            },
            &trust,
            &round.clearing,
        )?;
        let slot = burned_slot(&signed.body)?;
        let result = prepare_clearing_round_abort(
            &head,
            &zero,
            ClearingRoundAbortReasonV1::QuorumUnavailable,
            "0a".repeat(32),
            Some(ClearingFinalizationBurnEvidenceV1::new(&signed, &slot)),
            &trust,
        );
        if (HEAD_FLOOR..=BURNED).contains(&finalized_at_unix_ms) {
            result?;
        } else {
            assert!(matches!(result, Err(ClearingError::AuthorityVerification)));
        }
    }
    Ok(())
}

#[test]
fn clearing_delayed_abort_verification_cannot_backdate_burn_evidence() -> TestResult {
    let Finalizing {
        round,
        head,
        zero,
        body,
    } = finalizing()?;
    let slot = burned_slot(&body)?;
    let signed = sign_clearing_round_finalization(body, &round.trust, &round.clearing)?;
    let evidence = Some(ClearingFinalizationBurnEvidenceV1::new(&signed, &slot));
    let mut trust = round.trust;
    trust.trusted_time_unix_ms = BURNED;
    let abort = prepare_clearing_round_abort(
        &head,
        &zero,
        ClearingRoundAbortReasonV1::QuorumUnavailable,
        "0b".repeat(32),
        evidence,
        &trust,
    )?;
    for (field, invalid) in [
        (
            "round_id",
            ClearingRoundAbortBodyV1 {
                round_id: "r".repeat(129),
                ..abort.clone()
            },
        ),
        (
            "governance_scope_id",
            ClearingRoundAbortBodyV1 {
                governance_scope_id: "s".repeat(129),
                ..abort.clone()
            },
        ),
    ] {
        assert!(matches!(invalid.validate(), Err(ClearingError::InvalidField(f)) if f == field));
    }
    let on_time = sign_clearing_round_abort(abort.clone(), &trust, &round.obligation)?;
    verify_clearing_round_abort(&head, &zero, &on_time, evidence, &trust)?;
    let earlier = ClearingAuthorityTrustV1 {
        trusted_time_unix_ms: BURNED - 1,
        ..trust.clone()
    };
    assert!(matches!(
        verify_clearing_round_abort(&head, &zero, &on_time, evidence, &earlier),
        Err(ClearingError::AuthorityVerification)
    ));
    trust.trusted_time_unix_ms = LATER;
    verify_clearing_round_abort(&head, &zero, &on_time, evidence, &trust)?;
    let future_trust = ClearingAuthorityTrustV1 {
        trusted_time_unix_ms: LATER + 1,
        ..trust.clone()
    };
    let future = sign_clearing_round_abort(
        ClearingRoundAbortBodyV1 {
            authorized_at_unix_ms: LATER + 1,
            ..abort.clone()
        },
        &future_trust,
        &round.obligation,
    )?;
    assert!(matches!(
        verify_clearing_round_abort(&head, &zero, &future, evidence, &trust),
        Err(ClearingError::AuthorityVerification)
    ));
    // Independently re-signed. Still after the source head and zero-dispatch proof.
    let backdated = sign_clearing_round_abort(
        ClearingRoundAbortBodyV1 {
            authorized_at_unix_ms: BURNED - 1,
            ..abort
        },
        &trust,
        &round.obligation,
    )?;
    verified_subject(&backdated, &trust.obligation_authority_key)?;
    assert!(matches!(
        verify_clearing_round_abort(&head, &zero, &backdated, evidence, &trust),
        Err(ClearingError::AuthorityVerification)
    ));
    trust.trusted_time_unix_ms = EXPIRY;
    assert!(matches!(
        verify_clearing_round_abort(&head, &zero, &on_time, evidence, &trust),
        Err(ClearingError::AuthorityVerification)
    ));
    Ok(())
}

// Exercise both expiry checks with the same authenticated inputs. These
// controls stop before the live quorum, which needs a sealed key log.
fn assert_finalization_expiry(round: &Round, bob_expiry: u64, cutoff: u64) -> TestResult {
    let output = compute_netting_round(&round.request, &round.trust)?;
    let signed = sign_netting_round(&round.request, &output, &round.trust, &round.clearing)?;
    let accepted = signed_acceptances(round, &output, bob_expiry)?;
    assert_eq!(accepted.len(), 2);
    let replay = ClearingAcceptancesReplayV1 {
        dispute_status: ClosedWindow.resolve_closed_window(
            &round.request.round_id,
            &output.core.digest()?,
            &output.output_manifest.digest()?,
            round.request.dispute_window_ends_at_unix_ms,
        )?,
        request: round.request.clone(),
        signed_output: signed,
        acceptances: accepted,
        verified_at_unix_ms: HEAD_FLOOR,
    };
    let original = || {
        verify_clearing_participant_acceptances(
            &replay.request,
            &replay.signed_output,
            &replay.acceptances,
            &ClosedWindow,
            &round.trust,
        )
    };
    let verified = original()?;
    let head = finalizing_head(round, &output, &verified)?;
    let body = prepare_clearing_round_finalization(&head, &verified, &round.trust)?;
    let finalization = sign_clearing_round_finalization(body, &round.trust, &round.clearing)?;
    verified_subject(&finalization, &round.trust.clearing_authority_key)?;
    verified.require_unexpired_at(cutoff - 1)?;
    replay.require_unexpired_inputs(cutoff - 1)?;
    let at = |trusted_time_unix_ms| ClearingAuthorityTrustV1 {
        trusted_time_unix_ms,
        ..round.trust.clone()
    };
    let last_live = prepare_clearing_round_finalization(&head, &verified, &at(cutoff - 1))?;
    assert_eq!(last_live.finalized_at_unix_ms, cutoff - 1);
    for now in [cutoff, cutoff + 1] {
        assert!(matches!(
            prepare_clearing_round_finalization(&head, &verified, &at(now)),
            Err(ClearingError::AuthorityVerification)
        ));
        assert!(matches!(
            verified.require_unexpired_at(now),
            Err(ClearingError::AuthorityVerification)
        ));
        assert!(matches!(
            replay.require_unexpired_inputs(now),
            Err(ClearingError::AuthorityVerification)
        ));
    }
    // The write decision must not move the original admission or acceptance clock.
    let retained = original()?;
    assert_eq!(replay.verified_at_unix_ms, HEAD_FLOOR);
    assert_eq!(replay.dispute_status.observed_through_unix_ms, HEAD_FLOOR);
    assert_eq!(retained.verified_at_unix_ms(), HEAD_FLOOR);
    assert_eq!(
        retained.begin_finalization_transition(),
        verified.begin_finalization_transition()
    );
    assert_eq!(
        prepare_clearing_round_finalization(&head, &retained, &round.trust)?,
        finalization.body
    );
    Ok(())
}

#[test]
fn clearing_live_finalization_expires_with_manifest_between_quorum_seconds() -> TestResult {
    let mut round = round()?;
    let cutoff = LATER + 123;
    assert_eq!(quorum_seconds(cutoff - 1)?, quorum_seconds(cutoff)?);
    let mut manifest = round.request.input_manifest.body.clone();
    manifest.expires_at_unix_ms = cutoff;
    round.request.input_manifest = sign_subject(
        manifest,
        &round.obligation,
        &round.trust.obligation_authority_key,
    )?;
    assert_finalization_expiry(&round, EXPIRY, cutoff)
}

#[test]
fn clearing_live_finalization_expires_with_last_participant_acceptance() -> TestResult {
    let cutoff = LATER + 456;
    assert_finalization_expiry(&round()?, cutoff, cutoff)
}

#[test]
fn clearing_live_finalization_expires_with_affected_acknowledgement() -> TestResult {
    let mut round = round()?;
    let cutoff = LATER + 567;
    let ack = round
        .request
        .participant_acknowledgements
        .last_mut()
        .ok_or("missing acknowledgement")?;
    assert_eq!(ack.body.participant_id, "bob");
    let mut body = ack.body.clone();
    body.expires_at_unix_ms = cutoff;
    *ack = sign_subject(body, &round.bob, &round.bob.public_key()?)?;
    assert_finalization_expiry(&round, EXPIRY, cutoff)
}

#[test]
fn clearing_live_finalization_requires_acknowledgements_even_without_a_statement() -> TestResult {
    let observer = signer(AuthorityRole::Subject);
    let cutoff = LATER + 789;
    let round = round_with_observer(Some((&observer, cutoff)))?;
    assert_eq!(round.request.participant_acknowledgements.len(), 3);
    assert_finalization_expiry(&round, EXPIRY, cutoff)
}

#[test]
fn clearing_live_finalization_refuses_the_snapshot_expiry_instant() -> TestResult {
    // An acknowledgement or acceptance cannot outlive the snapshot.
    // Use the valid tied endpoint for all participant inputs.
    let round = round()?;
    assert_eq!(
        round.request.participant_snapshot.body.expires_at_unix_ms,
        EXPIRY
    );
    assert_finalization_expiry(&round, EXPIRY, EXPIRY)
}
