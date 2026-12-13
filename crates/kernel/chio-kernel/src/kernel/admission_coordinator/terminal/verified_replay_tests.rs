//! Exercise the same ordering boundary as non-compacted replay. The event
//! trace records callbacks without manufacturing a durable admission.
use super::verified_replay_settlement;
use crate::finding_purchase::FindingPoolDelivery;
use crate::KernelError;
use chio_core_types::receipt::{
    body::{ChioReceipt, ChioReceiptBody},
    decision::{Decision, ToolCallAction},
    kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
    receipt_body_ref,
};
use chio_core_types::{sha256_hex, AuthorityRole, Keypair, RoleSigner, Signature};
use std::cell::{Cell, RefCell};
use std::sync::Arc;

#[test]
fn completed_replay_checks_receipt_recovery_and_freshness_before_effects(
) -> Result<(), Box<dyn std::error::Error>> {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Receipt,
        Recovery,
        Inspect,
        Fresh,
        Settle,
        Renew,
        Publish,
    }
    use Step::{Fresh, Inspect, Publish, Receipt, Recovery, Renew, Settle};

    let key = Keypair::from_seed(&[17; 32]);
    let pin = key.public_key();
    let receipt = ChioReceipt::sign(
        ChioReceiptBody {
            id: "replay".into(),
            timestamp: 100,
            capability_id: "cap-1".into(),
            tool_server: "docs".into(),
            tool_name: "read".into(),
            action: ToolCallAction::from_parameters(serde_json::json!({}))?,
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: sha256_hex(b"content"),
            policy_hash: sha256_hex(b"policy"),
            evidence: Vec::new(),
            metadata: None,
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer: pin.id(),
            subject: None,
        },
        &RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)),
    )?;
    let mut tampered = receipt.clone();
    let mut bytes = *tampered.signature.as_bytes();
    bytes[0] ^= 1;
    tampered.signature = Signature::from_bytes(&bytes)?;
    assert_eq!(receipt_body_ref(&receipt)?, receipt_body_ref(&tampered)?);
    assert!(receipt.verify_signature(&pin)?);
    assert!(!tampered.verify_signature(&pin)?);

    let exact = [Receipt, Recovery, Inspect];
    let non_pool = [Receipt, Recovery, Inspect, Fresh, Publish];
    let pending = [Receipt, Recovery, Inspect, Fresh, Settle, Renew, Publish];
    let concurrent = [Receipt, Recovery, Inspect, Fresh, Settle];
    for (delivery, order, published) in [
        (FindingPoolDelivery::Exact, exact.as_slice(), false),
        (FindingPoolDelivery::NonPool, non_pool.as_slice(), true),
        (FindingPoolDelivery::Pending(true), pending.as_slice(), true),
        (
            FindingPoolDelivery::Pending(false),
            concurrent.as_slice(),
            false,
        ),
    ] {
        // Each failure must stop at that exact callback. Include the successful
        // trace to catch omitted checks and duplicate settlement or delivery.
        for stop in order.iter().copied().map(Some).chain([None]) {
            let retained = if stop == Some(Receipt) {
                &tampered
            } else {
                &receipt
            };
            let events = RefCell::new(Vec::new());
            let settled = Cell::new(false);
            let record = |step| {
                events.borrow_mut().push(step);
                if stop == Some(step) {
                    Err(KernelError::OutputWithheld)
                } else {
                    Ok(())
                }
            };
            let result = verified_replay_settlement(
                || {
                    events.borrow_mut().push(Receipt);
                    if !retained
                        .verify_signature(&pin)
                        .map_err(KernelError::ReceiptVerificationFailed)?
                    {
                        return Err(KernelError::OutputWithheld);
                    }
                    Ok(())
                },
                || record(Recovery),
                || {
                    record(Inspect)?;
                    Ok(match &delivery {
                        FindingPoolDelivery::Exact => FindingPoolDelivery::Exact,
                        FindingPoolDelivery::NonPool => FindingPoolDelivery::NonPool,
                        FindingPoolDelivery::Pending(applied) => {
                            FindingPoolDelivery::Pending(*applied)
                        }
                    })
                },
                || record(if settled.get() { Renew } else { Fresh }),
                |applied| {
                    record(Settle)?;
                    // A concurrent writer can settle between inspection and commit.
                    settled.set(true);
                    Ok(applied)
                },
                || record(Publish),
            );
            let expected_len = order
                .iter()
                .position(|step| Some(*step) == stop)
                .map_or(order.len(), |index| index + 1);
            assert_eq!(
                events.borrow().as_slice(),
                &order[..expected_len],
                "stop = {stop:?}"
            );
            match stop {
                Some(_) => assert!(matches!(result, Err(KernelError::OutputWithheld))),
                None => assert_eq!(result?, published),
            }
        }
    }
    Ok(())
}
