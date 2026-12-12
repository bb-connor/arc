//! Fresh, settled, uncapped charge in the same shape the claim log reads.

use chio_core_types::{
    receipt::{economics::SettlementStatus, metadata::ChargedFinancialBlock},
    KeyId,
};

pub fn block(issuer: KeyId, grant_index: u32, delegation_depth: u32) -> serde_json::Value {
    serde_json::json!(ChargedFinancialBlock {
        grant_index,
        cost_charged: 7,
        currency: "USD".into(),
        budget_remaining: None,
        budget_total: None,
        delegation_depth,
        root_budget_holder: issuer.to_hex(),
        payment_reference: None,
        settlement_status: SettlementStatus::Settled,
        cost_breakdown: None,
        oracle_evidence: None,
        attempted_cost: None,
        reported_cost_breakdown: None,
    })
}
