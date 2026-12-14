//! Property tests for IOU minting invariants.
//!
//! Asserts the core invariant that every finalized
//! `ChioReceipt` produces exactly one `IouEnvelope` (priced allow)
//! or zero (deny / cancelled / incomplete / zero-price / missing
//! financial metadata). No partial state.

use std::sync::Arc;

use chio_credit::crypto::{
    sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner, Signer,
};
use chio_credit::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    economics::FinancialReceiptMetadata, economics::SettlementStatus, kinds::TrustLevel,
    metadata::GuardEvidence,
};
use chio_credit::{CreditEvaluatorError, CreditEvaluatorHook, LocalCreditAccount};
use proptest::prelude::*;

#[derive(Debug, Clone, Copy)]
enum DecisionShape {
    Allow,
    Deny,
    Cancelled,
    Incomplete,
}

#[derive(Debug, Clone)]
struct ReceiptScenario {
    receipt_id: String,
    timestamp: u64,
    cost_charged: u64,
    currency: String,
    has_financial_metadata: bool,
    decision: DecisionShape,
    tenant_id: Option<String>,
}

fn arb_decision() -> impl Strategy<Value = DecisionShape> {
    prop_oneof![
        Just(DecisionShape::Allow),
        Just(DecisionShape::Deny),
        Just(DecisionShape::Cancelled),
        Just(DecisionShape::Incomplete),
    ]
}

fn arb_scenario() -> impl Strategy<Value = ReceiptScenario> {
    (
        "[a-z]{4,12}",
        1_700_000_000_u64..1_800_000_000_u64,
        0_u64..10_000_u64,
        prop_oneof!["USD", "EUR", "GBP"],
        any::<bool>(),
        arb_decision(),
        proptest::option::of("[a-z]{3,8}"),
    )
        .prop_map(
            |(id_part, ts, cost, currency, has_meta, decision, tenant)| ReceiptScenario {
                receipt_id: format!("rcpt-{id_part}"),
                timestamp: ts,
                cost_charged: cost,
                currency: currency.to_string(),
                has_financial_metadata: has_meta,
                decision,
                tenant_id: tenant,
            },
        )
}

fn account() -> chio_core_types::Result<(RoleSigner, LocalCreditAccount, Arc<DisjointRoleKeys>)> {
    let kernel = RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::generate()));
    let issuer = Arc::new(RoleSigner::new(
        AuthorityRole::Subject,
        Arc::new(Keypair::generate()),
    ));
    let keys = Arc::new(DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, kernel.public_key()?),
        (AuthorityRole::Subject, issuer.public_key()?),
    ])?);
    let account = LocalCreditAccount::new(issuer, keys.clone());
    Ok((kernel, account, keys))
}

fn build_signed_receipt(
    scenario: &ReceiptScenario,
    kernel: &RoleSigner,
) -> chio_core_types::Result<ChioReceipt> {
    let decision = match scenario.decision {
        DecisionShape::Allow => Decision::Allow,
        DecisionShape::Deny => Decision::Deny {
            reason: "denied".to_string(),
            guard: "G".to_string(),
        },
        DecisionShape::Cancelled => Decision::Cancelled {
            reason: "cancelled".to_string(),
        },
        DecisionShape::Incomplete => Decision::Incomplete {
            reason: "incomplete".to_string(),
        },
    };
    let metadata = if scenario.has_financial_metadata {
        let financial = FinancialReceiptMetadata {
            grant_index: 0,
            cost_charged: scenario.cost_charged,
            currency: scenario.currency.clone(),
            budget_remaining: Some(1_000_000),
            budget_total: Some(1_000_000),
            delegation_depth: 1,
            root_budget_holder: scenario
                .tenant_id
                .clone()
                .unwrap_or_else(|| "root".to_string()),
            payment_reference: None,
            settlement_status: SettlementStatus::Pending,
            cost_breakdown: None,
            oracle_evidence: None,
            attempted_cost: None,
        };
        Some(serde_json::json!({"financial": financial}))
    } else {
        None
    };
    let body = ChioReceiptBody {
        id: scenario.receipt_id.clone(),
        timestamp: scenario.timestamp,
        capability_id: "cap".to_string(),
        tool_server: "srv".to_string(),
        tool_name: "tool".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({}))?,
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        decision: Some(decision),
        content_hash: sha256_hex(b"{}"),
        policy_hash: sha256_hex(b"policy"),
        evidence: vec![GuardEvidence {
            guard_name: "G".to_string(),
            verdict: true,
            details: None,
        }],
        metadata,
        trust_level: TrustLevel::default(),
        tenant_id: scenario.tenant_id.clone(),
        signer: kernel.public_key()?.id(),
        subject: None,
    };
    ChioReceipt::sign(body, kernel)
}

/// Byte-stability guard: evaluating the same receipt multiple times must not
/// mutate or re-serialize the receipt. Canonical bytes before and after must
/// be identical.
#[test]
fn hook_does_not_mutate_receipt_bytes() -> Result<(), Box<dyn std::error::Error>> {
    use chio_core_types::canonical::canonical_json_bytes;
    let (kernel, account, _) = account()?;
    // A receipt without financial metadata: evaluates to None every round.
    let body = ChioReceiptBody {
        id: "rcpt-stability".to_string(),
        timestamp: 1_700_000_000,
        capability_id: "cap".to_string(),
        tool_server: "srv".to_string(),
        tool_name: "tool".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({"k": "v"}))?,
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        decision: Some(Decision::Allow),
        content_hash: sha256_hex(b"{}"),
        policy_hash: sha256_hex(b"policy"),
        evidence: vec![GuardEvidence {
            guard_name: "G".to_string(),
            verdict: true,
            details: None,
        }],
        metadata: None,
        trust_level: TrustLevel::default(),
        tenant_id: None,
        signer: kernel.public_key()?.id(),
        subject: None,
    };
    let receipt = ChioReceipt::sign(body, &kernel)?;
    let baseline = canonical_json_bytes(&receipt)?;
    for _ in 0..5 {
        assert!(account.evaluate(&receipt)?.is_none());
    }
    assert_eq!(
        baseline,
        canonical_json_bytes(&receipt)?,
        "receipt canonical bytes must be unchanged after repeated hook evaluation"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
    })]

    /// Every finalized receipt mints exactly one IOU (when the
    /// scenario has Allow decision plus non-zero financial metadata)
    /// or zero (in every other case). Never two; never a malformed
    /// envelope.
    #[test]
    fn one_receipt_mints_zero_or_one_iou(scenario in arb_scenario()) {
        let (kernel, account, keys) = account()?;
        let receipt = build_signed_receipt(&scenario, &kernel)?;

        let outcome = account.evaluate(&receipt)?;

        let expects_iou = matches!(scenario.decision, DecisionShape::Allow)
            && scenario.has_financial_metadata
            && scenario.cost_charged > 0;

        if expects_iou {
            let envelope = outcome.ok_or_else(|| TestCaseError::fail("priced allow receipt omitted its IOU"))?;
            prop_assert_eq!(envelope.body.amount_units, scenario.cost_charged);
            prop_assert_eq!(&envelope.body.currency, &scenario.currency);
            prop_assert_eq!(&envelope.body.receipt_id, &receipt.id);
            prop_assert_eq!(envelope.body.receipt_timestamp, scenario.timestamp);
            prop_assert_eq!(envelope.body.tenant_id.clone(), scenario.tenant_id.clone());
            prop_assert_ne!(envelope.signer, receipt.signer);
            let first = envelope.verify(keys.as_ref())?;
            let again = account.evaluate(&receipt)?
                .ok_or_else(|| TestCaseError::fail("repeated evaluation omitted the IOU"))?
                .verify(keys.as_ref())?;
            prop_assert_eq!(again.signer(), first.signer());
            prop_assert_eq!(again.body(), first.body());
            prop_assert_eq!(again.body_ref(), first.body_ref());
        } else {
            prop_assert!(outcome.is_none(), "non-priced or non-allow receipt must mint zero IOUs");
        }
    }

    /// Tampering with a signed receipt must produce zero IOUs and a
    /// SignatureInvalid error. The receipt input itself is never
    /// mutated by the hook.
    #[test]
    fn tampered_receipt_mints_zero_iou(scenario in arb_scenario()) {
        let (kernel, account, _) = account()?;
        let mut receipt = build_signed_receipt(&scenario, &kernel)?;
        // Mutate a signed field to invalidate the signature.
        receipt.tool_name = format!("{}-tampered", receipt.tool_name);

        let result = account.evaluate(&receipt);
        prop_assert!(matches!(result, Err(CreditEvaluatorError::SignatureInvalid { .. })), "tampered receipt must fail closed");
    }
}
