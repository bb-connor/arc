use super::*;

pub(super) fn terminal_advance_fixture() -> Result<TerminalAdvanceFixture, ChannelError> {
    terminal_advance_fixture_with_charge(25)
}

pub(super) fn terminal_advance_fixture_with_charge(
    actual_charge_units: u64,
) -> Result<TerminalAdvanceFixture, ChannelError> {
    let fixture = verified_channel_fixture()?;
    let prior = fixture.open.initial_state().clone();
    let authority_key = Keypair::from_seed(&[33; 32]);
    let authority = ChannelReservationAuthorityV1 {
        authority_id: "channel-authority".to_owned(),
        authority_key_epoch: 7,
        authority_key: authority_key.public_key(),
        trusted_time_unix_ms: 1_500,
    };
    let open_digest = fixture.open.artifact().digest()?;
    let prior_digest = prior.digest()?;
    let operation_id = digest("terminal-operation");
    let request_id = "terminal-request".to_owned();
    let kernel_key = Keypair::from_seed(&[36; 32]);
    let service = ChannelServiceBindingV1 {
        request: EconomicRequestBindingV1 {
            request_namespace_digest: digest("terminal-request-namespace"),
            request_id: request_id.clone(),
            request_binding_digest: digest("terminal-request-binding"),
        },
        admission_handoff: EconomicAdmissionHandoffV1 {
            state: EconomicAdmissionHandoffStateV1::DispatchCommitted,
            operation_version: 4,
            lifecycle_fence: 5,
            store_fence: serde_json::from_value(serde_json::json!({
                "store_uuid": "terminal-store",
                "lease_id": "terminal-lease",
                "owner_epoch": 1,
            }))
            .map_err(|error| ChannelError::Canonicalization(error.to_string()))?,
        },
        provider: EconomicEffectTargetV1 {
            target_id: "terminal-target".to_owned(),
            target_key_epoch: 1,
            qualification_digest: digest("terminal-target-qualification"),
        },
        action_digest: digest("terminal-action"),
    };
    let reservation_body = ChannelReservationBodyV1 {
        schema: CHANNEL_RESERVATION_SCHEMA.to_owned(),
        reservation_id: derive_channel_reservation_id(
            &fixture.open.artifact().body.channel_id,
            &open_digest,
            &request_id,
            1,
            &prior_digest,
        )?,
        channel_id: fixture.open.artifact().body.channel_id.clone(),
        open_digest: open_digest.clone(),
        request_id,
        operation_id: operation_id.clone(),
        next_sequence: 1,
        prior_state_digest: prior_digest.clone(),
        service_binding_digest: service.digest()?,
        receipt_authority_digest: derive_channel_receipt_authority_digest(
            &kernel_key.public_key(),
        )?,
        maximum_charge: MonetaryAmount {
            units: 40,
            currency: "USD".to_owned(),
        },
        maximum_token_base_units: "400000".to_owned(),
        expires_at_unix_ms: 1_700,
        disposition_expected_version: 1,
        channel_state_expected_version: 1,
        lifecycle_fence: 2,
    };
    let signed_reservation = SignedChannelReservationV1 {
        payer_signature: ChannelSignatureV1::sign(
            &reservation_body,
            fixture.trust.payer_id.clone(),
            fixture.trust.payer_key_epoch,
            &fixture.payer_key,
        )?,
        authority_signature: ChannelSignatureV1::sign(
            &reservation_body,
            authority.authority_id.clone(),
            authority.authority_key_epoch,
            &authority_key,
        )?,
        body: reservation_body,
    };
    let available = ChannelLifecycleViewV1 {
        schema: CHANNEL_LIFECYCLE_SCHEMA.to_owned(),
        channel_id: fixture.open.artifact().body.channel_id.clone(),
        status: ChannelLifecycleStatusV1::Open,
        latest_state_digest: prior_digest.clone(),
        latest_sequence: prior.body().seq,
        state_version: 1,
        lifecycle_fence: 2,
        pending_close_body_digest: None,
        admitted_dispute_digest: None,
        live_reservation_id: None,
        operation_id: None,
    };
    let available_escrow = ChannelEscrowReservationViewV1 {
        schema: CHANNEL_ESCROW_RESERVATION_SCHEMA.to_owned(),
        channel_id: available.channel_id.clone(),
        open_digest: open_digest.clone(),
        escrow_reference: fixture.open.intent().body.escrow_reference.clone(),
        status: ChannelEscrowReservationStatusV1::Open,
        version: 2,
        lifecycle_fence: 2,
        pending_close_body_digest: None,
    };
    let available_view = anchored_channel_view(
        &fixture.trust.settlement_authority_scope_id,
        &available,
        &available_escrow,
        1_500,
    )?;
    let admitted_open = verify_admitted_channel_open(&fixture.open, &available_view)?;
    let proposal = verify_channel_reservation_proposal(
        &signed_reservation,
        &admitted_open,
        &prior,
        &authority,
        &fixture.trust,
    )?;
    let prepared_artifact = prepare_channel_reservation(
        &admitted_open,
        &prior,
        &available_view,
        proposal.artifact().body.clone(),
        service.clone(),
    )?;
    let prepared = verify_channel_prepared_reservation(
        &prepared_artifact,
        &admitted_open,
        &prior,
        &available_view,
        &proposal.artifact().body,
        &service,
    )?;
    let reserved = ChannelLifecycleViewV1 {
        state_version: 2,
        lifecycle_fence: 3,
        live_reservation_id: Some(proposal.artifact().body.reservation_id.clone()),
        operation_id: Some(operation_id),
        ..available.clone()
    };
    let reserved_escrow = ChannelEscrowReservationViewV1 {
        version: 3,
        lifecycle_fence: 3,
        ..available_escrow.clone()
    };
    let reserved_channel_view = anchored_channel_view_with_heads(
        &fixture.trust.settlement_authority_scope_id,
        &reserved,
        &reserved_escrow,
        ChannelViewClocks::at(1_500),
        Vec::new(),
        &digest("reserved-channel-checkpoint"),
        Some(admitted_open.snapshot()),
    )?;
    let reservation_digest = proposal.artifact().digest()?;
    let reserved_channel_head = reserved_channel_view
        .view()
        .head(&EconomicResourceKeyV1 {
            resource_family: CHANNEL_LIFECYCLE_RESOURCE_FAMILY.to_owned(),
            scope_id: fixture.trust.settlement_authority_scope_id.clone(),
            resource_id: fixture.open.artifact().body.channel_id.clone(),
        })
        .ok_or(ChannelError::AuthorityVerification)?;
    let mut ready_effect = EconomicEffectSlotV1 {
        schema: CHIO_ECONOMIC_EFFECT_SLOT_SCHEMA.to_owned(),
        slot_id: digest("terminal-slot-placeholder"),
        anchor_id: "channel-anchor".to_owned(),
        namespace: "channel-namespace".to_owned(),
        resource_key: EconomicResourceKeyV1 {
            resource_family: CHANNEL_LIFECYCLE_RESOURCE_FAMILY.to_owned(),
            scope_id: fixture.trust.settlement_authority_scope_id.clone(),
            resource_id: fixture.open.artifact().body.channel_id.clone(),
        },
        operation_id: proposal.artifact().body.operation_id.clone(),
        effect_kind: CHANNEL_SERVICE_DISPATCH_EFFECT_KIND.to_owned(),
        request: service.request.clone(),
        admission_handoff: service.admission_handoff.clone(),
        target: service.provider.clone(),
        action_digest: service.action_digest.clone(),
        parameters_digest: reservation_digest.clone(),
        resource_head_digest: reserved_channel_head
            .digest()
            .map_err(|_| ChannelError::AuthorityVerification)?,
        frost: None,
        idempotency_key: derive_channel_service_dispatch_idempotency_key(
            &proposal.artifact().body.operation_id,
            &proposal.artifact().body.reservation_id,
            proposal.artifact().body.next_sequence,
        )?,
        state: EconomicEffectStateV1::Ready,
        terminal: None,
    };
    ready_effect.slot_id = ready_effect
        .recompute_slot_id()
        .map_err(|_| ChannelError::AuthorityVerification)?;
    let ready_head = effect_head(&ready_effect, 1, None, 1_500)?;
    let reservation_view = anchored_channel_view_with_heads(
        &fixture.trust.settlement_authority_scope_id,
        &reserved,
        &reserved_escrow,
        ChannelViewClocks::at(1_500),
        vec![ready_head.clone()],
        &digest("reservation-checkpoint"),
        Some(admitted_open.snapshot()),
    )?;
    let request_replay = EconomicRequestReplayV1 {
        request: ready_effect.request.clone(),
        operation_id: ready_effect.operation_id.clone(),
        effect_slot_ids: vec![ready_effect.slot_id.clone()],
    };
    let mut reservation_view = reservation_view.view().clone();
    reservation_view.checkpoint_sequence = 3;
    reservation_view.request_replays = vec![request_replay];
    reservation_view
        .seal(&Keypair::from_seed(&[61; 32]))
        .map_err(|_| ChannelError::AuthorityVerification)?;
    let reservation_view = verify_economic_state_view(reservation_view, &channel_anchor_pins())
        .map_err(|_| ChannelError::AuthorityVerification)?;
    let reservation = verify_admitted_channel_reservation(&proposal, &prepared, &reservation_view)?;
    let mut dispatch_effect = ready_effect;
    dispatch_effect.state = EconomicEffectStateV1::DispatchCommitted;
    let dispatch_head = effect_head(
        &dispatch_effect,
        2,
        Some(
            ready_head
                .digest()
                .map_err(|_| ChannelError::AuthorityVerification)?,
        ),
        1_550,
    )?;
    let dispatch_advance = verified_terminal_batch(
        &reservation_view,
        &reservation.artifact().body.operation_id,
        vec![EconomicStateTransitionV1 {
            resource_key: dispatch_effect.resource_head_key(),
            expected_head_digest: dispatch_head.predecessor_digest.clone(),
            next_head: dispatch_head.clone(),
            transition_proof_digest: digest("dispatch-effect-proof"),
            prepared_effect: None,
        }],
        1_550,
    )?;
    let mut dispatched_view = reservation_view.view().clone();
    dispatched_view.checkpoint_sequence = dispatch_advance.batch().checkpoint_sequence;
    dispatched_view.checkpoint_digest = dispatch_advance.batch().checkpoint_digest.clone();
    dispatched_view.observed_at = 1_550;
    let dispatch_index = dispatched_view
        .heads
        .iter()
        .position(|head| head.resource_key == dispatch_effect.resource_head_key())
        .ok_or(ChannelError::AuthorityVerification)?;
    dispatched_view.heads[dispatch_index] = dispatch_head;
    dispatched_view
        .seal(&Keypair::from_seed(&[61; 32]))
        .map_err(|_| ChannelError::AuthorityVerification)?;
    let dispatched_view = verify_economic_state_view(dispatched_view, &channel_anchor_pins())
        .map_err(|_| ChannelError::AuthorityVerification)?;
    verify_economic_state_batch_commit(&dispatch_advance, &dispatched_view, &channel_anchor_pins())
        .map_err(|_| ChannelError::AuthorityVerification)?;
    let actual_charge = MonetaryAmount {
        units: actual_charge_units,
        currency: "USD".to_owned(),
    };
    let receipt = ChioReceipt::sign(
        ChioReceiptBody {
            id: "terminal-receipt".to_owned(),
            timestamp: 1,
            capability_id: "capability-1".to_owned(),
            tool_server: "server-1".to_owned(),
            tool_name: "tool-1".to_owned(),
            action: ToolCallAction::from_parameters(serde_json::json!({"value": 1}))
                .map_err(|error| ChannelError::Canonicalization(error.to_string()))?,
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: digest("terminal-receipt-content"),
            policy_hash: digest("terminal-receipt-policy"),
            evidence: Vec::new(),
            metadata: Some(serde_json::json!({
                "channel": ChannelReceiptMetadataV1 {
                    schema: CHIO_CHANNEL_RECEIPT_METADATA_SCHEMA.to_owned(),
                    channel_id: fixture.open.artifact().body.channel_id.clone(),
                    open_digest: open_digest.clone(),
                    reservation_id: reservation.artifact().body.reservation_id.clone(),
                    reservation_digest: reservation_digest.clone(),
                    sequence: reservation.artifact().body.next_sequence,
                    settlement_mode: ChannelSettlementModeV1::Channelized,
                },
                "financial": FinancialReceiptMetadata {
                    grant_index: 0,
                    cost_charged: actual_charge.units,
                    currency: actual_charge.currency.clone(),
                    budget_remaining: Some(150_u64
                        .checked_sub(actual_charge.units)
                        .ok_or(ChannelError::ArithmeticOverflow)?),
                    budget_total: Some(150),
                    delegation_depth: 0,
                    root_budget_holder: fixture.trust.payer_id.clone(),
                    payment_reference: None,
                    settlement_status: if actual_charge.units == 0 {
                        SettlementStatus::NotApplicable
                    } else {
                        SettlementStatus::Pending
                    },
                    cost_breakdown: None,
                    oracle_evidence: None,
                    attempted_cost: None,
                },
            })),
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            kernel_key: kernel_key.public_key(),
            bbs_projection_version: None,
        },
        &kernel_key,
    )
    .map_err(|error| ChannelError::Canonicalization(error.to_string()))?;
    let signed_receipt = receipt.clone();
    let receipt_digest = chio_core::crypto::sha256_hex(
        &chio_core::canonical::canonical_json_bytes(&receipt)
            .map_err(|error| ChannelError::Canonicalization(error.to_string()))?,
    );
    let obligation = (actual_charge.units > 0)
        .then(|| {
            ObligationAtomV1::new(ObligationAtomInputV1 {
                economic_intent_digest: reservation.artifact().body.proposal_digest()?,
                source_receipt_id: receipt.id.clone(),
                source_receipt_digest: receipt_digest,
                debtor_id: fixture.open.intent().body.payer_id.clone(),
                original_creditor_id: fixture.open.intent().body.payee_id.clone(),
                original_settlement_destination_ref: fixture
                    .open
                    .intent()
                    .body
                    .payee_beneficiary_address
                    .clone(),
                payee_binding_digest: derive_channel_payee_binding_digest(
                    &fixture.open.intent().body.payee_id,
                    &fixture.open.intent().body.payee_beneficiary_address,
                )?,
                amount: actual_charge,
                credit_election: ObligationCreditElectionV1::NotCredit,
                pre_action_authority_digest: reservation_digest.clone(),
                created_at_unix_ms: 1_600,
                due_at_unix_ms: 2_000,
            })
            .map_err(|_| ChannelError::AuthorityVerification)
        })
        .transpose()?;
    let receipt = verify_channel_receipt_binding(
        &receipt,
        &kernel_key.public_key(),
        &reservation,
        &fixture.open,
        obligation.as_ref(),
    )?;
    let next_body = build_channel_state_transition(&prior, &reservation, &receipt, &fixture.open)?;
    let signed_next = SignedChannelStateV1 {
        payee_signature: ChannelSignatureV1::sign(
            &next_body,
            fixture.trust.payee_id.clone(),
            fixture.trust.payee_key_epoch,
            &fixture.payee_key,
        )?,
        body: next_body,
    };
    let next = verify_channel_state_transition(
        &signed_next,
        &prior,
        &reservation,
        &receipt,
        &fixture.open,
        &fixture.trust,
    )?;
    let terminal_lifecycle = ChannelLifecycleViewV1 {
        latest_state_digest: next.digest()?,
        latest_sequence: next.body().seq,
        state_version: 3,
        lifecycle_fence: 4,
        live_reservation_id: None,
        operation_id: None,
        ..reserved.clone()
    };
    let terminal_escrow = ChannelEscrowReservationViewV1 {
        version: 4,
        lifecycle_fence: 4,
        ..reserved_escrow
    };
    let result = EconomicContentV1::Inline {
        value: serde_json::json!({"outcomeId": digest("terminal-outcome")}),
    };
    let result_digest = result
        .digest()
        .map_err(|_| ChannelError::AuthorityVerification)?;
    let terminal_result = EconomicTerminalResultV1 {
        result_id: "terminal-outcome".to_owned(),
        result_digest: result_digest.clone(),
        result: result.clone(),
    };
    let signed_terminal_outcome = SignedChannelTerminalOutcomeCommitmentV1::sign_for_test(
        &reservation,
        &signed_receipt,
        terminal_result.clone(),
        1_599,
        1_600,
        &kernel_key,
    )?;
    let mut completed_effect = dispatch_effect.clone();
    completed_effect.state = EconomicEffectStateV1::Completed;
    completed_effect.terminal = Some(EconomicEffectTerminalV1::Completed {
        result_id: terminal_result.result_id,
        result_digest: terminal_result.result_digest,
        result: terminal_result.result,
    });
    let channel_key = EconomicResourceKeyV1 {
        resource_family: CHANNEL_LIFECYCLE_RESOURCE_FAMILY.to_owned(),
        scope_id: fixture.trust.settlement_authority_scope_id.clone(),
        resource_id: terminal_lifecycle.channel_id.clone(),
    };
    let escrow_key = EconomicResourceKeyV1 {
        resource_family: CHANNEL_ESCROW_RESERVATION_RESOURCE_FAMILY.to_owned(),
        scope_id: fixture.trust.settlement_authority_scope_id.clone(),
        resource_id: terminal_lifecycle.channel_id.clone(),
    };
    let current_channel_head = dispatched_view
        .view()
        .head(&channel_key)
        .ok_or(ChannelError::AuthorityVerification)?;
    let current_escrow_head = dispatched_view
        .view()
        .head(&escrow_key)
        .ok_or(ChannelError::AuthorityVerification)?;
    let current_effect_head = dispatched_view
        .view()
        .head(&dispatch_effect.resource_head_key())
        .ok_or(ChannelError::AuthorityVerification)?;
    let next_channel_head = state_head_successor(
        current_channel_head,
        &terminal_lifecycle,
        terminal_lifecycle.state_version,
        terminal_lifecycle.lifecycle_fence,
        "open",
        1_600,
    )?;
    let next_escrow_head = state_head_successor(
        current_escrow_head,
        &terminal_escrow,
        terminal_escrow.version,
        terminal_escrow.lifecycle_fence,
        "open",
        1_600,
    )?;
    let next_effect_head = effect_head(
        &completed_effect,
        current_effect_head
            .head_version
            .checked_add(1)
            .ok_or(ChannelError::ArithmeticOverflow)?,
        Some(
            current_effect_head
                .digest()
                .map_err(|_| ChannelError::AuthorityVerification)?,
        ),
        1_600,
    )?;
    let mut transitions = vec![
        EconomicStateTransitionV1 {
            resource_key: channel_key,
            expected_head_digest: next_channel_head.predecessor_digest.clone(),
            next_head: next_channel_head,
            transition_proof_digest: digest("terminal-channel-proof"),
            prepared_effect: None,
        },
        EconomicStateTransitionV1 {
            resource_key: escrow_key,
            expected_head_digest: next_escrow_head.predecessor_digest.clone(),
            next_head: next_escrow_head,
            transition_proof_digest: digest("terminal-escrow-proof"),
            prepared_effect: None,
        },
        EconomicStateTransitionV1 {
            resource_key: dispatch_effect.resource_head_key(),
            expected_head_digest: next_effect_head.predecessor_digest.clone(),
            next_head: next_effect_head,
            transition_proof_digest: digest("terminal-effect-proof"),
            prepared_effect: None,
        },
    ];
    transitions.sort_by(|left, right| left.resource_key.cmp(&right.resource_key));
    let advance = verified_terminal_batch(
        &dispatched_view,
        &reservation.artifact().body.operation_id,
        transitions,
        1_600,
    )?;
    Ok(TerminalAdvanceFixture {
        open: fixture.open,
        open_trust: fixture.trust,
        funding: fixture.funding,
        funding_authority: fixture.funding_authority,
        funding_acknowledgement: fixture.funding_acknowledgement,
        dispute_policy: fixture.dispute_policy,
        reservation_authority: authority,
        prepared,
        reservation,
        ready_view: reservation_view,
        prior,
        next,
        signed_next,
        receipt,
        signed_receipt,
        trusted_kernel_key: kernel_key.public_key(),
        signed_terminal_outcome,
        advance,
        terminal_lifecycle,
        terminal_escrow,
        dispatch_effect,
        completed_effect,
        obligation,
    })
}
