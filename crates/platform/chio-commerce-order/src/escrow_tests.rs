// #2054: the signed accept and release paths were removed under D1
// (f2-commerce-finding 5.2), together with their tests. The unsigned ledger
// and its verifier keep their tests here.
use super::*;

use chio_test_support::prelude::*;

const HEX64: &str = "1111111111111111111111111111111111111111111111111111111111111111";

type Mutation<T> = (&'static str, fn(&mut T));

fn merchant_subject() -> String {
    format!("did:chio:{}", "3".repeat(64))
}

fn order_context(current_state: &str) -> CommerceOrderContext {
    let value = serde_json::json!({
        "schema": crate::COMMERCE_ORDER_CONTEXT_SCHEMA_ID,
        "id": "ctx-1",
        "issued_at": "2026-06-25T00:00:00Z",
        "order_id": "order-commerce-001",
        "buyer_subject": "buyer:alice",
        "agent_subject": "agent:alice",
        "merchant_subject": merchant_subject(),
        "intent_ref": "intent-1",
        "provider_admission_ref": "admission-1",
        "provider_passport_ref": "passport-1",
        "reputation_snapshot_ref": "reputation-1",
        "federation_trust_bundle_ref": "federation-1",
        "quote_id": "quote-1",
        "quote_amount_minor": 4200u64,
        "quote_currency": "USD",
        "quote_sha256": HEX64,
        "settlement_packet_ref": "settlement-packet-1",
        "reconciliation_ref": "reconciliation-1",
        "event_log_sha256": HEX64,
        "event_log_path": "event-log.json",
        "payment_lifecycle_sha256": HEX64,
        "payment_lifecycle_path": "payment-lifecycle.json",
        "mandate_ledger_sha256": HEX64,
        "mandate_ledger_path": "mandate-ledger.json",
        "provider_passport_sha256": HEX64,
        "provider_passport_path": "provider-passport.json",
        "reputation_snapshot_sha256": HEX64,
        "reputation_snapshot_path": "reputation-snapshot.json",
        "federation_trust_bundle_sha256": HEX64,
        "federation_trust_bundle_path": "federation-trust-bundle.json",
        "settlement_packet_sha256": HEX64,
        "settlement_packet_path": "settlement-packet.json",
        "current_state": current_state,
    });
    let mut context: CommerceOrderContext =
        serde_json::from_value(value).test_expect("order context deserializes");
    pin_quote(&mut context);
    context
}

fn pin_quote(context: &mut CommerceOrderContext) {
    context.quote_sha256 = crate::canonical_quote_sha256(context).test_expect("quote digest");
}

fn escrow(error: CommerceEscrowError) -> CommerceOrderError {
    CommerceOrderError::Escrow(error)
}

fn locked_ledger() -> CommerceEscrowLedger {
    let context = order_context("settlement_packet_assembled");
    with_canonical_legs(CommerceEscrowLedger {
        schema: crate::COMMERCE_ESCROW_LEDGER_SCHEMA_ID.to_string(),
        order_id: context.order_id.clone(),
        currency: context.quote_currency.clone(),
        depositor_account: context.buyer_subject.clone(),
        beneficiary_account: context.merchant_subject.clone(),
        custody_account: COMMERCE_ESCROW_CUSTODY_ACCOUNT.to_string(),
        amount_minor: context.quote_amount_minor,
        legs: Vec::new(),
        status: CommerceEscrowStatus::Locked,
    })
}

fn released_ledger(ledger: &CommerceEscrowLedger) -> CommerceEscrowLedger {
    let mut released = ledger.clone();
    released.status = CommerceEscrowStatus::Released;
    with_canonical_legs(released)
}

fn with_canonical_legs(mut ledger: CommerceEscrowLedger) -> CommerceEscrowLedger {
    ledger.legs = ledger.canonical_legs();
    ledger
}

#[test]
fn ledger_validate_denies_each_custody_invariant() {
    let mut ledger = locked_ledger();
    ledger.schema = "chio.commerce.escrow-ledger.v0".to_string();
    assert_eq!(
        ledger.validate(),
        Err(CommerceEscrowError::LedgerSchemaUnsupported(
            "chio.commerce.escrow-ledger.v0".to_string()
        ))
    );

    let mut ledger = locked_ledger();
    ledger.amount_minor = 0;
    assert_eq!(
        with_canonical_legs(ledger).validate(),
        Err(CommerceEscrowError::LedgerZeroAmount)
    );

    let mut ledger = locked_ledger();
    ledger.custody_account = "attacker:vault".to_string();
    assert_eq!(
        with_canonical_legs(ledger).validate(),
        Err(CommerceEscrowError::LedgerCustodyAccount(
            "attacker:vault".to_string()
        ))
    );

    let mut ledger = locked_ledger();
    ledger.depositor_account = COMMERCE_ESCROW_CUSTODY_ACCOUNT.to_string();
    assert_eq!(
        with_canonical_legs(ledger).validate(),
        Err(CommerceEscrowError::LedgerAccountsNotDistinct)
    );

    let mut ledger = locked_ledger();
    ledger.legs[0].to_account = "attacker:vault".to_string();
    assert_eq!(
        ledger.validate(),
        Err(CommerceEscrowError::LedgerLegsNotCanonical)
    );

    let mut ledger = locked_ledger();
    ledger.status = CommerceEscrowStatus::Released;
    assert_eq!(
        ledger.validate(),
        Err(CommerceEscrowError::LedgerLegsNotCanonical)
    );
}

fn ledger_bytes(ledger: &CommerceEscrowLedger) -> Vec<u8> {
    chio_core_types::canonical_json_bytes(ledger).test_expect("ledger bytes")
}

fn pinned_context(ledger: &CommerceEscrowLedger, state: &str) -> CommerceOrderContext {
    let mut context = order_context(state);
    context.escrow_digest = Some(ledger.digest().test_expect("ledger digest"));
    context
}

#[test]
fn verifier_requires_ledger_exactly_when_digest_is_pinned() {
    let ledger = locked_ledger();
    let unpinned = order_context("settlement_packet_assembled");
    verify_escrow_ledger(&unpinned, None).test_expect("no digest needs no ledger");
    assert_eq!(
        verify_escrow_ledger(&unpinned, Some(&ledger_bytes(&ledger))),
        Err(escrow(CommerceEscrowError::LedgerUnpinned))
    );
    let pinned = pinned_context(&ledger, "settlement_packet_assembled");
    assert_eq!(
        verify_escrow_ledger(&pinned, None),
        Err(escrow(CommerceEscrowError::LedgerMissing))
    );
}

#[test]
fn verifier_denies_digest_that_does_not_recompute() {
    let ledger = locked_ledger();
    let mut context = order_context("settlement_packet_assembled");
    context.escrow_digest = Some(HEX64.to_string());
    assert_eq!(
        verify_escrow_ledger(&context, Some(&ledger_bytes(&ledger))),
        Err(CommerceOrderError::DigestMismatch {
            field: "escrow ledger".to_string(),
            expected: HEX64.to_string(),
            actual: ledger.digest().test_expect("ledger digest"),
        })
    );
}

#[test]
fn verifier_denies_ledger_outside_fixed_custody() {
    let mut ledger = locked_ledger();
    ledger.custody_account = "attacker:vault".to_string();
    let ledger = with_canonical_legs(ledger);
    let context = pinned_context(&ledger, "settlement_packet_assembled");
    assert_eq!(
        verify_escrow_ledger(&context, Some(&ledger_bytes(&ledger))),
        Err(escrow(CommerceEscrowError::LedgerCustodyAccount(
            "attacker:vault".to_string()
        )))
    );
}

#[test]
fn verifier_denies_ledger_bound_to_other_order_terms() {
    let mutations: [Mutation<CommerceEscrowLedger>; 5] = [
        ("order_id", |ledger| {
            ledger.order_id = "order-other".to_string()
        }),
        ("amount_minor", |ledger| ledger.amount_minor = 1),
        ("currency", |ledger| ledger.currency = "EUR".to_string()),
        ("depositor_account", |ledger| {
            ledger.depositor_account = "buyer:mallory".to_string()
        }),
        ("beneficiary_account", |ledger| {
            ledger.beneficiary_account = "merchant:mallory".to_string()
        }),
    ];
    for (field, mutate) in mutations {
        let mut ledger = locked_ledger();
        mutate(&mut ledger);
        let ledger = with_canonical_legs(ledger);
        let context = pinned_context(&ledger, "settlement_packet_assembled");
        assert_eq!(
            verify_escrow_ledger(&context, Some(&ledger_bytes(&ledger))),
            Err(escrow(CommerceEscrowError::LedgerOrderBinding(field))),
            "{field}"
        );
    }
}

#[test]
fn verifier_binds_ledger_status_to_order_state() {
    let ledger = locked_ledger();
    let context = pinned_context(&ledger, "settlement_reconciled");
    assert_eq!(
        verify_escrow_ledger(&context, Some(&ledger_bytes(&ledger))),
        Err(escrow(CommerceEscrowError::LedgerStatusMismatch {
            state: "settlement_reconciled".to_string(),
            required: CommerceEscrowStatus::Released,
        }))
    );

    let released = released_ledger(&ledger);
    let context = pinned_context(&released, "settlement_dispatched");
    assert_eq!(
        verify_escrow_ledger(&context, Some(&ledger_bytes(&released))),
        Err(escrow(CommerceEscrowError::LedgerStatusMismatch {
            state: "settlement_dispatched".to_string(),
            required: CommerceEscrowStatus::Locked,
        }))
    );

    let context = pinned_context(&ledger, "fulfillment_attested");
    assert_eq!(
        verify_escrow_ledger(&context, Some(&ledger_bytes(&ledger))),
        Err(escrow(CommerceEscrowError::LedgerPinnedBeforeAccept(
            "fulfillment_attested".to_string()
        )))
    );

    let context = pinned_context(&released, "failed_closed");
    verify_escrow_ledger(&context, Some(&ledger_bytes(&released)))
        .test_expect("failed_closed accepts either status");
}
