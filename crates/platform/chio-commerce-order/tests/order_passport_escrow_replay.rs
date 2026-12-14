//! Order passport replay for an order whose context pins a locked escrow
//! ledger. The signed accept and release paths were removed under D1
//! (#2054, f2-commerce-finding 5.2), so the locked ledger is built directly
//! here. `verify_commerce_order` proves the pinned ledger before replay; the
//! order then stops at the D2 refusal of its retired signed evidence.

use chio_commerce_order::{
    CommerceEscrowError, CommerceEscrowLedger, CommerceEscrowLeg, CommerceEscrowLegKind,
    CommerceEscrowStatus, CommerceOrderError, CommerceOrderVerificationBundle,
    COMMERCE_ESCROW_CUSTODY_ACCOUNT, COMMERCE_ESCROW_LEDGER_SCHEMA_ID,
};
use chio_test_support::prelude::*;

#[path = "support/commerce_fixture.rs"]
mod commerce_fixture;
use commerce_fixture::*;

const ASSEMBLE_RECEIPT_REF: &str = "receipt-settlement-assemble-commerce-001";

/// Replays the offline PSP order through settlement-packet assembly and
/// dispatch: keeps the events through `fulfillment_attested`, then appends the
/// assembly event and the dispatch event whose authority receipt the
/// settlement packet names.
fn replay_through_settlement_dispatch(bundle: &mut CommerceOrderVerificationBundle) {
    mutate_event_log(bundle, |event_log| {
        let events = event_log["events"]
            .as_array_mut()
            .test_expect("event log events array");
        let fulfillment_index = events
            .iter()
            .position(|event| event["next_state"] == "fulfillment_attested")
            .test_expect("fulfillment attested event exists");
        let dispatch = events
            .iter()
            .find(|event| event["next_state"] == "settlement_dispatched")
            .test_expect("settlement dispatch event exists")
            .clone();
        events.truncate(fulfillment_index + 1);
        events.push(serde_json::json!({
            "actor": "agent:single-call-authority",
            "authority_receipt_ref": ASSEMBLE_RECEIPT_REF,
            "event_id": "event-commerce-001-settlement-assemble",
            "evidence_refs": ["settlement-packet-commerce-001"],
            "idempotency_key": "idem-event-commerce-001-settlement-assemble",
            "next_state": "settlement_packet_assembled",
            "occurred_at": "2026-06-10T00:05:30Z",
            "order_id": "order-commerce-001",
            "prior_state": "fulfillment_attested",
            "transition": "assemble_settlement_packet"
        }));
        let mut dispatch = dispatch;
        dispatch["prior_state"] = serde_json::json!("settlement_packet_assembled");
        events.push(dispatch);
    });
}

/// The locked ledger for the order: the buyer deposits the full quote into
/// fixed custody for the merchant.
fn locked_ledger(context: &chio_commerce_order::CommerceOrderContext) -> CommerceEscrowLedger {
    CommerceEscrowLedger {
        schema: COMMERCE_ESCROW_LEDGER_SCHEMA_ID.to_string(),
        order_id: context.order_id.clone(),
        currency: context.quote_currency.clone(),
        depositor_account: context.buyer_subject.clone(),
        beneficiary_account: context.merchant_subject.clone(),
        custody_account: COMMERCE_ESCROW_CUSTODY_ACCOUNT.to_string(),
        amount_minor: context.quote_amount_minor,
        legs: vec![CommerceEscrowLeg {
            kind: CommerceEscrowLegKind::Lock,
            from_account: context.buyer_subject.clone(),
            to_account: COMMERCE_ESCROW_CUSTODY_ACCOUNT.to_string(),
            amount_minor: context.quote_amount_minor,
        }],
        status: CommerceEscrowStatus::Locked,
    }
}

fn ledger_bytes(ledger: &CommerceEscrowLedger) -> Vec<u8> {
    chio_core_types::canonical_json_bytes(ledger).test_expect("ledger canonicalizes")
}

fn escrow_backed_bundle() -> (CommerceOrderVerificationBundle, CommerceEscrowLedger) {
    let mut bundle = load_bundle("offline-psp-valid");
    replay_through_settlement_dispatch(&mut bundle);
    bundle.order_context.current_state = "settlement_dispatched".to_string();
    let ledger = locked_ledger(&bundle.order_context);
    ledger.validate().test_expect("locked ledger is canonical");
    bundle.order_context.escrow_digest = Some(ledger.digest().test_expect("ledger digest"));
    bundle.escrow_ledger_bytes = Some(ledger_bytes(&ledger));
    (bundle, ledger)
}

fn denial(bundle: &CommerceOrderVerificationBundle) -> CommerceOrderError {
    chio_commerce_order::verify_commerce_order(bundle).test_expect_err("replay is refused")
}

#[test]
fn order_passport_replay_proves_the_pinned_locked_ledger_before_the_retired_refusal() {
    let (bundle, ledger) = escrow_backed_bundle();
    assert_eq!(ledger.status, CommerceEscrowStatus::Locked);

    let error = denial(&bundle);

    assert!(
        error.to_string().contains("is retired signed evidence (D2)"),
        "{error}"
    );
}

#[test]
fn order_passport_replay_reproduces_the_refusal() {
    let (bundle_a, ledger_a) = escrow_backed_bundle();
    let (bundle_b, ledger_b) = escrow_backed_bundle();
    assert_eq!(ledger_a.digest().ok(), ledger_b.digest().ok());

    assert_eq!(denial(&bundle_a), denial(&bundle_a));
    assert_eq!(denial(&bundle_a), denial(&bundle_b));
}

#[test]
fn order_passport_replay_refuses_tampered_ledger_bytes() {
    let (mut bundle, ledger) = escrow_backed_bundle();
    let mut tampered = ledger.clone();
    tampered.amount_minor = 4100;
    tampered.legs[0].amount_minor = 4100;
    let tampered_digest = tampered.digest().test_expect("tampered ledger digest");
    bundle.escrow_ledger_bytes = Some(ledger_bytes(&tampered));

    assert_eq!(
        denial(&bundle),
        CommerceOrderError::DigestMismatch {
            field: "escrow ledger".to_string(),
            expected: ledger.digest().test_expect("ledger digest"),
            actual: tampered_digest,
        }
    );
}

#[test]
fn order_passport_replay_refuses_a_dropped_escrow_digest() {
    let (mut bundle, _) = escrow_backed_bundle();
    bundle.order_context.escrow_digest = None;

    assert_eq!(
        denial(&bundle),
        CommerceOrderError::Escrow(CommerceEscrowError::LedgerUnpinned)
    );
}

#[test]
fn order_passport_replay_refuses_a_ledger_status_the_order_state_forbids() {
    let (mut bundle, ledger) = escrow_backed_bundle();
    let mut released = ledger.clone();
    released.status = CommerceEscrowStatus::Released;
    released.legs.push(CommerceEscrowLeg {
        kind: CommerceEscrowLegKind::Release,
        from_account: COMMERCE_ESCROW_CUSTODY_ACCOUNT.to_string(),
        to_account: released.beneficiary_account.clone(),
        amount_minor: released.amount_minor,
    });
    bundle.order_context.escrow_digest =
        Some(released.digest().test_expect("released ledger digest"));
    bundle.escrow_ledger_bytes = Some(ledger_bytes(&released));

    assert_eq!(
        denial(&bundle),
        CommerceOrderError::Escrow(CommerceEscrowError::LedgerStatusMismatch {
            state: "settlement_dispatched".to_string(),
            required: CommerceEscrowStatus::Locked,
        })
    );
}
