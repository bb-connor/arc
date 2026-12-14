use chio_test_support::prelude::*;

#[path = "support/commerce_fixture.rs"]
mod commerce_fixture;
use commerce_fixture::*;

fn enterprise_risk_report_bytes() -> Vec<u8> {
    std::fs::read(
        workspace_root()
            .join("fixtures/proof-room/enterprise-export/open-appeal-claim-payout")
            .join("risk-comptroller-report.json"),
    )
    .test_expect("enterprise risk comptroller report reads")
}

fn normalize_payment_lifecycle_value(payment_lifecycle: &mut serde_json::Value) {
    let payment_object = payment_lifecycle
        .as_object_mut()
        .test_expect("payment lifecycle object");
    for (field, value) in [
        ("authorization_ref", "auth_commerce_001"),
        ("capture_ref", "cap_commerce_001"),
        ("charge_ref", "ch_commerce_001"),
        ("balance_transaction_ref", "txn_commerce_001"),
    ] {
        payment_object
            .entry(field)
            .or_insert_with(|| serde_json::Value::String(value.to_string()));
    }
}

fn mutate_payment_lifecycle(
    bundle: &mut chio_commerce_order::CommerceOrderVerificationBundle,
    mutate: impl FnOnce(&mut serde_json::Value),
) {
    let mut payment_lifecycle: serde_json::Value =
        serde_json::from_slice(&bundle.payment_lifecycle_bytes)
            .test_expect("payment lifecycle parses");
    mutate(&mut payment_lifecycle);
    normalize_payment_lifecycle_value(&mut payment_lifecycle);
    bundle.payment_lifecycle_bytes =
        serde_json::to_vec(&payment_lifecycle).test_expect("payment lifecycle serializes");
    bundle.order_context.payment_lifecycle_sha256 = sha256_hex(&bundle.payment_lifecycle_bytes);
}

fn mutate_provider_passport(
    bundle: &mut chio_commerce_order::CommerceOrderVerificationBundle,
    mutate: impl FnOnce(&mut serde_json::Value),
) {
    let mut provider_passport: serde_json::Value =
        serde_json::from_slice(&bundle.provider_passport_bytes)
            .test_expect("provider passport parses");
    mutate(&mut provider_passport);
    bundle.provider_passport_bytes =
        serde_json::to_vec(&provider_passport).test_expect("provider passport serializes");
    bundle.order_context.provider_passport_sha256 = sha256_hex(&bundle.provider_passport_bytes);
}

fn mutate_reputation_snapshot(
    bundle: &mut chio_commerce_order::CommerceOrderVerificationBundle,
    mutate: impl FnOnce(&mut serde_json::Value),
) {
    let mut reputation_snapshot: serde_json::Value =
        serde_json::from_slice(&bundle.reputation_snapshot_bytes)
            .test_expect("reputation snapshot parses");
    mutate(&mut reputation_snapshot);
    bundle.reputation_snapshot_bytes =
        serde_json::to_vec(&reputation_snapshot).test_expect("reputation snapshot serializes");
    bundle.order_context.reputation_snapshot_sha256 = sha256_hex(&bundle.reputation_snapshot_bytes);
}

fn require_enterprise_coverage(bundle: &mut chio_commerce_order::CommerceOrderVerificationBundle) {
    let risk_report_bytes = enterprise_risk_report_bytes();
    bundle.order_context.coverage_requirement =
        Some(chio_commerce_order::CommerceCoverageRequirement {
            required: true,
            coverage_id: "coverage-enterprise-valid".to_string(),
            risk_comptroller_report_ref: "risk-comptroller-enterprise-valid".to_string(),
            risk_comptroller_report_sha256: sha256_hex(&risk_report_bytes),
            risk_comptroller_report_path: "risk-comptroller-report.json".to_string(),
        });
    bundle.risk_comptroller_report_bytes = Some(risk_report_bytes);
}

fn require_trust_market_context(bundle: &mut chio_commerce_order::CommerceOrderVerificationBundle) {
    bundle.order_context.trust_market_requirement =
        Some(chio_commerce_order::CommerceTrustMarketRequirement {
            required: true,
            provider_discovery_snapshot_ref: "discovery-trust-market-valid".to_string(),
            provider_selection_report_ref: "selection-trust-market-valid".to_string(),
            trust_scorecard_ref: "scorecard-trust-market-valid".to_string(),
            reputation_import_ref: "reputation-import-trust-market-valid".to_string(),
            sla_commitment_ref: "sla-commitment-trust-market-valid".to_string(),
            collateral_position_ref: "collateral-trust-market-valid".to_string(),
            guarantee_decision_ref: "guarantee-trust-market-valid".to_string(),
            adjudication_jurisdiction_ref: "jurisdiction-trust-market-valid".to_string(),
        });
    bundle.verified_trust_market_context =
        Some(chio_commerce_order::CommerceVerifiedTrustMarketContext {
            provider_discovery_snapshot_ref: "discovery-trust-market-valid".to_string(),
            provider_selection_report_ref: "selection-trust-market-valid".to_string(),
            trust_scorecard_ref: "scorecard-trust-market-valid".to_string(),
            reputation_import_ref: "reputation-import-trust-market-valid".to_string(),
            sla_commitment_ref: "sla-commitment-trust-market-valid".to_string(),
            risk_comptroller_report_ref: "risk-comptroller-market-valid".to_string(),
            collateral_position_ref: "collateral-trust-market-valid".to_string(),
            guarantee_decision_ref: "guarantee-trust-market-valid".to_string(),
            adjudication_jurisdiction_ref: "jurisdiction-trust-market-valid".to_string(),
            selected_provider_subject: "merchant:stripe:coffee-shop".to_string(),
        });
}

fn add_all_trust_market_context_refs(
    bundle: &mut chio_commerce_order::CommerceOrderVerificationBundle,
) {
    mutate_event_log(bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log has events");
        for event in events {
            let next_state = event["next_state"]
                .as_str()
                .test_expect("event next_state string")
                .to_string();
            let evidence_refs = event["evidence_refs"]
                .as_array_mut()
                .test_expect("event has evidence refs");
            if next_state == "provider_admitted" {
                for evidence_ref in [
                    "discovery-trust-market-valid",
                    "selection-trust-market-valid",
                    "scorecard-trust-market-valid",
                    "reputation-import-trust-market-valid",
                ] {
                    evidence_refs.push(serde_json::Value::String(evidence_ref.to_string()));
                }
            }
            if [
                "settlement_packet_assembled",
                "settlement_dispatched",
                "settlement_observed",
                "settlement_reconciled",
            ]
            .contains(&next_state.as_str())
            {
                for evidence_ref in [
                    "sla-commitment-trust-market-valid",
                    "collateral-trust-market-valid",
                    "guarantee-trust-market-valid",
                    "jurisdiction-trust-market-valid",
                ] {
                    evidence_refs.push(serde_json::Value::String(evidence_ref.to_string()));
                }
            }
        }
    });
}

/// Every order that clears replay must stop at the D2 refusal of its retired
/// signed evidence; no verified report is reachable.
fn assert_retired_refusal(error: &chio_commerce_order::CommerceOrderError) {
    assert!(
        error.to_string().contains("is retired signed evidence (D2)"),
        "{error}"
    );
}

// #2054: the payment lifecycle, provider passport, reputation snapshot,
// federation bundle and risk report signed paths are D2 (f2-commerce-finding
// 5.2, f2-proof-bundles P1). Their signature tests were removed. The mandate,
// payment and settlement checks after provider trust are retained in the lib
// but are unreachable through `verify_commerce_order` until B4 decides the
// profile, so their end-to-end tests were removed too:
// payment wrong merchant / transfer group / PSP object ref / quote digest,
// all mandate projection and expiry cases, dispute and recovery state cases,
// settlement dispatch receipt and packet order/PSP cases, the marketplace
// risk ref mismatch (coverage refuses first) and the verified report digest
// binding.

#[test]
fn commerce_order_replay_rejects_marketplace_provider_admission_without_trust_market_refs() {
    let mut bundle = load_bundle("offline-psp-valid");
    require_trust_market_context(&mut bundle);

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("marketplace-mode provider admission must bind trust-market evidence");

    assert!(error
        .to_string()
        .contains("provider event missing trust-market evidence"));
}

#[test]
fn commerce_order_replay_rejects_marketplace_settlement_without_trust_market_refs() {
    let mut bundle = load_bundle("offline-psp-valid");
    require_trust_market_context(&mut bundle);
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log has events");
        for event in events {
            if event["next_state"] == "provider_admitted" {
                let evidence_refs = event["evidence_refs"]
                    .as_array_mut()
                    .test_expect("provider event has evidence refs");
                for evidence_ref in [
                    "discovery-trust-market-valid",
                    "selection-trust-market-valid",
                    "scorecard-trust-market-valid",
                    "reputation-import-trust-market-valid",
                ] {
                    evidence_refs.push(serde_json::Value::String(evidence_ref.to_string()));
                }
            }
        }
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("marketplace-mode settlement must bind trust-market evidence");

    assert!(error
        .to_string()
        .contains("settlement event missing trust-market evidence"));
}

#[test]
fn commerce_order_replay_rejects_marketplace_refs_without_verified_trust_market_context() {
    let mut bundle = load_bundle("offline-psp-valid");
    require_trust_market_context(&mut bundle);
    add_all_trust_market_context_refs(&mut bundle);
    bundle.verified_trust_market_context = None;

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("marketplace-mode orders must bind verified trust-market context");

    assert!(error
        .to_string()
        .contains("trust-market verifier context missing"));
}

#[test]
fn commerce_order_replay_rejects_trust_market_refs_with_required_false() {
    let mut bundle = load_bundle("offline-psp-valid");
    require_trust_market_context(&mut bundle);
    add_all_trust_market_context_refs(&mut bundle);
    bundle
        .order_context
        .trust_market_requirement
        .as_mut()
        .test_expect("trust-market requirement")
        .required = false;
    bundle.verified_trust_market_context = None;

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("marketplace refs must not self-disable trust-market verification");

    assert!(error
        .to_string()
        .contains("trust-market refs cannot disable verifier"));
}

#[test]
fn commerce_order_replay_rejects_marketplace_selected_provider_subject_mismatch() {
    let mut bundle = load_bundle("offline-psp-valid");
    require_trust_market_context(&mut bundle);
    add_all_trust_market_context_refs(&mut bundle);
    bundle
        .verified_trust_market_context
        .as_mut()
        .test_expect("verified trust-market context")
        .selected_provider_subject = "did:chio:provider-other".to_string();

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("selected trust-market provider must match the order provider");

    assert!(error
        .to_string()
        .contains("trust-market selected provider subject mismatch"));
}

#[test]
fn commerce_order_replay_replays_verified_marketplace_refs_to_retired_refusal() {
    let mut bundle = load_bundle("offline-psp-valid");
    require_trust_market_context(&mut bundle);
    add_all_trust_market_context_refs(&mut bundle);

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("replay accepts the path, then retired signed evidence refuses");

    assert_retired_refusal(&error);
}

#[test]
fn commerce_order_replay_rejects_provider_passport_subject_mismatch() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_provider_passport(&mut bundle, |provider_passport| {
        provider_passport["provider_subject"] = serde_json::json!("merchant:stripe:other-shop");
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("provider passport subject must match merchant");

    assert!(error
        .to_string()
        .contains("provider passport subject mismatch"));
}

#[test]
fn commerce_order_replay_rejects_stale_reputation_snapshot() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_reputation_snapshot(&mut bundle, |reputation_snapshot| {
        reputation_snapshot["issued_at"] = serde_json::json!("2026-06-08T00:07:59Z");
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("stale signed reputation snapshots must fail");

    assert!(
        error
            .to_string()
            .contains("reputation snapshot stale for order context"),
        "{error}"
    );
}

#[test]
fn commerce_order_replay_rejects_zero_reputation_score() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_reputation_snapshot(&mut bundle, |reputation_snapshot| {
        reputation_snapshot["score_bps"] = serde_json::json!(0);
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("accepted reputation snapshots must clear the floor");

    assert!(
        error
            .to_string()
            .contains("reputation score below minimum accepted floor"),
        "{error}"
    );
}

#[test]
fn removed_payment_evidence_cannot_validate_an_order() {
    let bundle = load_bundle("offline-psp-valid");

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("an order bound to retired signed evidence must not verify");

    assert_retired_refusal(&error);
}

#[test]
fn commerce_order_replay_rejects_event_authority_receipt_without_signed_artifact() {
    let mut bundle = load_bundle("offline-psp-valid");
    bundle.event_authority_receipts.clear();

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("event authority receipt refs must resolve to trusted signed receipts");

    assert!(error.to_string().contains("authority receipt missing"));
}

#[test]
fn commerce_order_replay_rejects_event_without_actor() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log_with_sealing(
        &mut bundle,
        |event_log| {
            let events = event_log["events"]
                .as_array_mut()
                .test_expect("event log events array");
            events[0]
                .as_object_mut()
                .test_expect("event object")
                .remove("actor");
        },
        false,
    );

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("commerce event actor must be present");

    assert!(matches!(
        &error,
        chio_commerce_order::CommerceOrderError::Input(_)
    ));
    assert!(std::error::Error::source(&error).is_some());
}

#[test]
fn commerce_order_replay_rejects_event_without_digest() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log_with_sealing(
        &mut bundle,
        |event_log| {
            let events = event_log["events"]
                .as_array_mut()
                .test_expect("event log events array");
            events[0]
                .as_object_mut()
                .test_expect("event object")
                .remove("event_sha256");
        },
        false,
    );

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("commerce event digest must be present");

    assert!(matches!(
        &error,
        chio_commerce_order::CommerceOrderError::Input(_)
    ));
    assert!(std::error::Error::source(&error).is_some());
}

#[test]
fn commerce_order_replay_rejects_coverage_required_without_risk_report() {
    let mut bundle = load_bundle("offline-psp-valid");
    bundle.order_context.coverage_requirement =
        Some(chio_commerce_order::CommerceCoverageRequirement {
            required: true,
            coverage_id: "coverage-enterprise-valid".to_string(),
            risk_comptroller_report_ref: "risk-comptroller-enterprise-valid".to_string(),
            risk_comptroller_report_sha256:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            risk_comptroller_report_path: "risk-comptroller-report.json".to_string(),
        });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("coverage-required orders must bind a risk comptroller report");

    assert!(error.to_string().contains("coverage report missing"));
}

#[test]
fn coverage_required_order_refuses_retired_risk_report() {
    let mut bundle = load_bundle("offline-psp-valid");
    require_enterprise_coverage(&mut bundle);

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("a coverage decision cannot bind a retired risk report");

    assert_retired_refusal(&error);
    assert!(error
        .to_string()
        .contains("chio.risk.comptroller-report.v1"));
}

#[test]
fn commerce_order_replay_rejects_payment_before_budget_reservation() {
    let bundle = load_bundle("payment-before-budget");

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("payment before budget reservation must fail");

    assert!(error.to_string().contains("unknown commerce transition"));
}

#[test]
fn commerce_order_replay_replays_full_normative_success_path_to_retired_refusal() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        let payment_index = events
            .iter()
            .position(|event| event["next_state"] == "payment_verified")
            .test_expect("payment event exists");
        events[payment_index]["prior_state"] = serde_json::json!("payment_challenged");
        events.insert(
            payment_index,
            serde_json::json!({
                "event_id": "event-commerce-001-payment-challenge",
                "order_id": "order-commerce-001",
                "prior_state": "budget_reserved",
                "next_state": "payment_challenged",
                "transition": "challenge_payment",
                "occurred_at": "2026-06-10T00:03:30Z",
                "authority_receipt_ref": "receipt-payment-challenge-commerce-001",
                "evidence_refs": ["payment-lifecycle-commerce-001"],
                "idempotency_key": "idem-event-commerce-001-payment-challenge"
            }),
        );

        let fulfillment_index = events
            .iter()
            .position(|event| event["next_state"] == "fulfillment_attested")
            .test_expect("fulfillment event exists");
        events[fulfillment_index]["prior_state"] = serde_json::json!("fulfillment_requested");
        events.insert(
            fulfillment_index,
            serde_json::json!({
                "event_id": "event-commerce-001-fulfillment-request",
                "order_id": "order-commerce-001",
                "prior_state": "payment_verified",
                "next_state": "fulfillment_requested",
                "transition": "request_fulfillment",
                "occurred_at": "2026-06-10T00:04:30Z",
                "authority_receipt_ref": "receipt-fulfillment-request-commerce-001",
                "evidence_refs": ["fulfillment-commerce-001"],
                "idempotency_key": "idem-event-commerce-001-fulfillment-request"
            }),
        );

        let dispatch_index = events
            .iter()
            .position(|event| event["next_state"] == "settlement_dispatched")
            .test_expect("settlement dispatch event exists");
        events[dispatch_index]["prior_state"] = serde_json::json!("settlement_packet_assembled");
        events.insert(
            dispatch_index,
            serde_json::json!({
                "event_id": "event-commerce-001-settlement-assemble",
                "order_id": "order-commerce-001",
                "prior_state": "fulfillment_attested",
                "next_state": "settlement_packet_assembled",
                "transition": "assemble_settlement_packet",
                "occurred_at": "2026-06-10T00:05:30Z",
                "authority_receipt_ref": "receipt-settlement-assemble-commerce-001",
                "evidence_refs": ["settlement-packet-commerce-001"],
                "idempotency_key": "idem-event-commerce-001-settlement-assemble"
            }),
        );

        let reconcile_index = events
            .iter()
            .position(|event| event["next_state"] == "settlement_reconciled")
            .test_expect("settlement reconcile event exists");
        events[reconcile_index]["prior_state"] = serde_json::json!("settlement_observed");
        events.insert(
            reconcile_index,
            serde_json::json!({
                "event_id": "event-commerce-001-settlement-observed",
                "order_id": "order-commerce-001",
                "prior_state": "settlement_dispatched",
                "next_state": "settlement_observed",
                "transition": "observe_settlement",
                "occurred_at": "2026-06-10T00:06:30Z",
                "authority_receipt_ref": "receipt-settlement-observed-commerce-001",
                "evidence_refs": ["settlement-packet-commerce-001"],
                "idempotency_key": "idem-event-commerce-001-settlement-observed"
            }),
        );
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("replay accepts the path, then retired signed evidence refuses");

    assert_retired_refusal(&error);
}

#[test]
fn commerce_order_replay_replays_disputed_refunded_recovery_path_to_retired_refusal() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        events.push(serde_json::json!({
            "event_id": "event-commerce-001-dispute",
            "order_id": "order-commerce-001",
            "prior_state": "completed",
            "next_state": "disputed",
            "transition": "open_dispute",
            "occurred_at": "2026-06-10T00:09:00Z",
            "authority_receipt_ref": "receipt-dispute-commerce-001",
            "evidence_refs": ["payment-lifecycle-commerce-001"],
            "idempotency_key": "idem-event-commerce-001-dispute"
        }));
        events.push(serde_json::json!({
            "event_id": "event-commerce-001-refund",
            "order_id": "order-commerce-001",
            "prior_state": "disputed",
            "next_state": "refunded",
            "transition": "refund_payment",
            "occurred_at": "2026-06-10T00:10:00Z",
            "authority_receipt_ref": "receipt-refund-commerce-001",
            "evidence_refs": ["payment-lifecycle-commerce-001"],
            "idempotency_key": "idem-event-commerce-001-refund"
        }));
    });
    mutate_payment_lifecycle(&mut bundle, |payment_lifecycle| {
        payment_lifecycle["dispute_status"] = serde_json::json!("resolved");
        payment_lifecycle["refund_status"] = serde_json::json!("succeeded");
    });
    bundle.order_context.current_state = "refunded".to_string();

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("replay accepts the path, then retired signed evidence refuses");

    assert_retired_refusal(&error);
}

#[test]
fn commerce_order_replay_rejects_refund_without_dispute_transition() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        events.push(serde_json::json!({
            "event_id": "event-commerce-001-refund",
            "order_id": "order-commerce-001",
            "prior_state": "completed",
            "next_state": "refunded",
            "transition": "refund_payment",
            "occurred_at": "2026-06-10T00:09:00Z",
            "authority_receipt_ref": "receipt-refund-commerce-001",
            "evidence_refs": ["payment-lifecycle-commerce-001"],
            "idempotency_key": "idem-event-commerce-001-refund"
        }));
    });
    mutate_payment_lifecycle(&mut bundle, |payment_lifecycle| {
        payment_lifecycle["refund_status"] = serde_json::json!("succeeded");
    });
    bundle.order_context.current_state = "refunded".to_string();

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("refund without dispute transition must fail");

    assert!(error
        .to_string()
        .contains("unknown commerce transition: completed -> refunded via refund_payment"));
}

#[test]
fn commerce_order_replay_rejects_payment_capture_after_replay_event() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_payment_lifecycle(&mut bundle, |payment_lifecycle| {
        payment_lifecycle["captured_at"] = serde_json::json!("2026-06-10T00:09:00Z");
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("payment replay event must not predate capture");

    assert!(error
        .to_string()
        .contains("payment captured after replay event"));
}

#[test]
fn commerce_order_replay_rejects_payment_capture_before_authorization_events() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_payment_lifecycle(&mut bundle, |payment_lifecycle| {
        payment_lifecycle["captured_at"] = serde_json::json!("2026-06-10T00:01:30Z");
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("payment capture must follow mandate and budget authorization");

    assert!(error
        .to_string()
        .contains("payment captured before commerce authorization event"));
}

#[test]
fn commerce_order_replay_rejects_double_budget_reservation() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        let budget_event_index = events
            .iter()
            .position(|event| event["next_state"] == "budget_reserved")
            .test_expect("budget reservation event exists");
        let mut duplicate_budget_event = events[budget_event_index].clone();
        duplicate_budget_event["event_id"] =
            serde_json::json!("event-commerce-001-budget-replayed");
        duplicate_budget_event["authority_receipt_ref"] =
            serde_json::json!("receipt-budget-replayed-commerce-001");
        duplicate_budget_event["idempotency_key"] =
            serde_json::json!("idem-event-commerce-001-budget-replayed");
        duplicate_budget_event["prior_state"] = serde_json::json!("budget_reserved");
        duplicate_budget_event["occurred_at"] = serde_json::json!("2026-06-10T00:04:30Z");
        events.insert(budget_event_index + 1, duplicate_budget_event);
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("double budget reservation must fail");

    assert!(error
        .to_string()
        .contains("commerce budget reserved more than once"));
}

#[test]
fn commerce_order_replay_rejects_duplicate_idempotency_key() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        let idempotency_key = events[0]["idempotency_key"].clone();
        events[1]["idempotency_key"] = idempotency_key;
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("duplicate event idempotency key must fail");

    assert!(error
        .to_string()
        .contains("duplicate commerce idempotency key"));
}

#[test]
fn commerce_order_replay_rejects_wrong_intent_evidence_ref() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        for event in events {
            if event["next_state"] == "intent_recorded" {
                event["evidence_refs"] = serde_json::json!(["intent-commerce-other"]);
            }
        }
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("intent event bound to wrong evidence must fail");

    assert!(error
        .to_string()
        .contains("intent event missing intent evidence"));
}

#[test]
fn commerce_order_replay_rejects_wrong_provider_admission_ref() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        for event in events {
            if event["next_state"] == "provider_admitted" {
                event["evidence_refs"] = serde_json::json!(["provider-admission-other"]);
            }
        }
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("provider event bound to wrong admission must fail");

    assert!(error
        .to_string()
        .contains("provider event missing provider admission evidence"));
}

#[test]
fn commerce_order_replay_rejects_wrong_settlement_packet_ref() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        for event in events {
            if event["next_state"] == "settlement_dispatched" {
                event["evidence_refs"] = serde_json::json!(["settlement-packet-other"]);
            }
        }
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("settlement dispatch event bound to wrong packet must fail");

    assert!(error
        .to_string()
        .contains("settlement event missing settlement packet evidence"));
}

#[test]
fn commerce_order_replay_rejects_settlement_packet_digest_mismatch() {
    let mut bundle = load_bundle("offline-psp-valid");
    bundle.settlement_packet_bytes = br#"{"schema":"chio.commerce.settlement-packet.v1"}"#.to_vec();

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("settlement packet digest must be bound");

    assert!(error
        .to_string()
        .contains("settlement packet digest mismatch"));
}

#[test]
fn commerce_order_replay_rejects_wrong_reconciliation_ref() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        for event in events {
            if event["next_state"] == "settlement_reconciled" {
                event["evidence_refs"] = serde_json::json!(["reconciliation-other"]);
            }
        }
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("reconciliation event bound to wrong evidence must fail");

    assert!(error
        .to_string()
        .contains("reconciliation event missing reconciliation evidence"));
}

#[test]
fn commerce_order_replay_rejects_quote_evidence_mismatch() {
    let mut bundle = load_bundle("offline-psp-valid");
    mutate_event_log(&mut bundle, |event_log| {
        if let Some(events) = event_log["events"].as_array_mut() {
            for event in events {
                if event["transition"] == "bind_quote" {
                    event["evidence_refs"] = serde_json::json!(["quote-commerce-replayed-other"]);
                }
            }
        }
    });

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("quote event bound to wrong quote must fail");

    assert!(error
        .to_string()
        .contains("quote event missing quote evidence"));
}

#[test]
fn original_authority_receipt_duplicate_member_is_rejected() {
    let mut bundle = load_bundle("offline-psp-valid");
    assert_retired_refusal(
        &chio_commerce_order::verify_commerce_order(&bundle)
            .test_expect_err("positive control replays up to the retired evidence refusal"),
    );
    let receipt = &mut bundle.event_authority_receipts[0].receipt_bytes;
    let value: serde_json::Value = serde_json::from_slice(receipt).test_expect("fixture parses");
    let id = serde_json::to_string(&value["id"]).test_expect("id serializes");
    let mut original = String::from_utf8(receipt.clone()).test_expect("JSON is UTF-8");
    let end = original.rfind('}').test_expect("object has closing brace");
    original.insert_str(end, &format!(",\"id\":{id}"));
    *receipt = original.into_bytes();
    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("duplicate receipt fields must reject before signature projection");
    assert!(
        matches!(
            &error,
            chio_commerce_order::CommerceOrderError::Input(input)
                if input.code() == "urn:chio:error:attest:signed-json-invalid-input"
        ),
        "{error:?}"
    );
    assert!(
        error_chain_starts_with(&error, "canonical JSON error: duplicate object key: \"id\""),
        "{error:?}"
    );
}

fn error_chain_starts_with(error: &dyn std::error::Error, prefix: &str) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if error.to_string().starts_with(prefix) {
            return true;
        }
        current = error.source();
    }
    false
}

#[test]
fn authority_receipt_with_an_unsigned_schema_member_is_rejected() {
    let mut bundle = load_bundle("offline-psp-valid");
    assert_retired_refusal(
        &chio_commerce_order::verify_commerce_order(&bundle)
            .test_expect_err("positive control replays up to the retired evidence refusal"),
    );
    let receipt = &mut bundle.event_authority_receipts[0].receipt_bytes;
    let mut value: serde_json::Value =
        serde_json::from_slice(receipt).test_expect("receipt parses");
    value["schema"] = serde_json::json!("chio.receipt.v1");
    *receipt = serde_json::to_vec(&value).test_expect("padded receipt serializes");

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("a padded authority receipt must not decode");

    assert!(matches!(
        error,
        chio_commerce_order::CommerceOrderError::Input(_)
    ));
    assert!(
        error_chain_starts_with(&error, "unknown field `schema`, expected"),
        "{error:?}"
    );
}

#[test]
fn authority_receipt_with_a_wrong_route_is_rejected() {
    let mut bundle = load_bundle("offline-psp-valid");
    bundle.event_authority_receipts[0].schema = "chio.receipt.v2".to_string();

    let error = chio_commerce_order::verify_commerce_order(&bundle)
        .test_expect_err("an authority receipt routed to another schema must not decode");

    assert_eq!(
        error,
        chio_commerce_order::CommerceOrderError::UnsupportedSchema {
            field: "authority receipt",
            schema: "chio.receipt.v2".to_string(),
        }
    );
}

#[test]
fn authority_receipt_artifact_without_a_route_is_rejected() {
    let bundle = load_bundle("offline-psp-valid");
    let mut value = serde_json::to_value(&bundle.event_authority_receipts[0])
        .test_expect("artifact serializes");
    value
        .as_object_mut()
        .test_expect("artifact object")
        .remove("schema");

    let error =
        serde_json::from_value::<chio_commerce_order::CommerceEventAuthorityReceiptArtifact>(value)
            .test_expect_err("an authority receipt artifact must carry its route");

    assert_eq!(error.to_string(), "missing field `schema`");
}
