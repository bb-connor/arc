use std::path::Path;
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_core::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};

use crate::receipt_store::SqliteReceiptStore;

pub(super) use chio_test_support::temp_sqlite_path;

type TestError = Box<dyn std::error::Error>;

const KERNEL_SEED: [u8; 32] = [0x81; 32];
const ISSUER_SEED: [u8; 32] = [0x82; 32];

/// The pinned `Receipt` key every test receipt is signed by.
fn kernel() -> Keypair {
    Keypair::from_seed(&KERNEL_SEED)
}

/// The pinned `Capability` issuer for lineage snapshots.
pub(super) fn issuer() -> Keypair {
    Keypair::from_seed(&ISSUER_SEED)
}

pub(super) fn issuer_signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer()))
}

pub(super) fn receipt_trust() -> Result<ReceiptTrustSource, TestError> {
    let key = kernel().public_key();
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, key.clone())])?;
    Ok(ReceiptTrustSource::fixed(TrustedKernelKeys::new(
        [key],
        &pins,
    )?))
}

/// Pin the test issuer for capability lineage reads and writes.
pub(super) fn with_issuer(store: SqliteReceiptStore) -> Result<SqliteReceiptStore, TestError> {
    let issuers =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, issuer().public_key())])?;
    Ok(store.with_export_signer_keys(Arc::new(issuers)))
}

/// A receipt store that trusts the test kernel and pins the test issuer.
pub(super) fn open_store(path: impl AsRef<Path>) -> Result<SqliteReceiptStore, TestError> {
    with_issuer(SqliteReceiptStore::open(path, receipt_trust()?)?)
}

fn valid_tool_action(parameters: serde_json::Value) -> ToolCallAction {
    ToolCallAction::from_parameters(parameters).unwrap()
}

#[derive(Clone, Copy)]
pub(super) struct ReceiptCost<'a> {
    charged: Option<u64>,
    currency: &'a str,
}

impl<'a> ReceiptCost<'a> {
    pub(super) const fn new(charged: Option<u64>, currency: &'a str) -> Self {
        Self { charged, currency }
    }
}

pub(super) fn make_receipt_with_metadata(
    id: &str,
    capability_id: &str,
    tool_server: &str,
    tool_name: &str,
    decision: Decision,
    timestamp: u64,
    metadata: Option<serde_json::Value>,
) -> ChioReceipt {
    let keypair = kernel();
    ChioReceipt::sign(
        ChioReceiptBody {
            id: id.to_string(),
            timestamp,
            capability_id: capability_id.to_string(),
            tool_server: tool_server.to_string(),
            tool_name: tool_name.to_string(),
            action: valid_tool_action(serde_json::json!({})),
            decision: Some(decision),
            receipt_kind: chio_core::receipt::kinds::ReceiptKind::MediatedDecision,
            boundary_class: chio_core::receipt::kinds::BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: chio_core::receipt::kinds::ToolOrigin::CallerExecuted,
            redaction_mode: chio_core::receipt::kinds::RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: "content-hash".to_string(),
            policy_hash: "policy-hash".to_string(),
            evidence: Vec::new(),
            metadata,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: keypair.public_key().id(),
            subject: None,
        },
        &RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair)),
    )
    .unwrap()
}

/// Build a receipt with given fields. cost populates financial metadata.
pub(super) fn make_receipt(
    id: &str,
    capability_id: &str,
    tool_server: &str,
    tool_name: &str,
    decision: Decision,
    timestamp: u64,
    cost: Option<u64>,
) -> ChioReceipt {
    make_receipt_with_currency(
        id,
        capability_id,
        tool_server,
        tool_name,
        decision,
        timestamp,
        ReceiptCost::new(cost, "USD"),
    )
}

pub(super) fn make_receipt_with_currency(
    id: &str,
    capability_id: &str,
    tool_server: &str,
    tool_name: &str,
    decision: Decision,
    timestamp: u64,
    cost: ReceiptCost<'_>,
) -> ChioReceipt {
    let metadata = cost.charged.map(|charged| {
        serde_json::json!({
            "financial": {
                "grant_index": 0u32,
                "cost_charged": charged,
                "currency": cost.currency,
                "budget_remaining": 1000u64,
                "budget_total": 2000u64,
                "delegation_depth": 0u32,
                "root_budget_holder": "root-agent",
                "settlement_status": "pending"
            }
        })
    });
    make_receipt_with_metadata(
        id,
        capability_id,
        tool_server,
        tool_name,
        decision,
        timestamp,
        metadata,
    )
}
