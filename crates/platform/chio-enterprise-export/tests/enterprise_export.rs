use std::collections::BTreeMap;

use chio_core_types::crypto::{Keypair, Signature, SIGNATURE_LEN};
use chio_test_support::prelude::*;
use serde_json::{json, Value};

use chio_core_types::receipt::body::CHIO_RECEIPT_SCHEMA;
use chio_enterprise_export::{verify_enterprise_export, EnterpriseExportBundle};
use chio_transaction_passport::TransactionPassport;

const CLAIM_DATA_GOVERNANCE_BOUND: &str = "claim.enterprise.data_governance_bound";
const CLAIM_EVIDENCE_EXPORT_DIGEST_BOUND: &str = "claim.enterprise.evidence_export_digest_bound";
const CLAIM_TELEMETRY_PROJECTION_BOUND: &str = "claim.enterprise.telemetry_projection_bound";
const CLAIM_EXPORT_APPROVAL_BOUND: &str = "claim.enterprise.export_approval_bound";
const CLAIM_CONTROL_MAP_BOUND: &str = "claim.enterprise.control_map_bound";
const TRANSACTION_PASSPORT_SIGNATURE_SEED: [u8; 32] = [7; 32];
const RISK_POLICY_ID: &str = "risk-policy-enterprise-valid";

#[derive(Debug, Clone, Copy)]
enum EnterpriseCase {
    Valid,
    MissingApproval,
    ExportDigestMismatch,
    PassportExportPassportMismatch,
    OverdisclosedPii,
    DataGovernanceLegalHold,
    DataGovernanceRegionNotAllowed,
    DataGovernanceRetentionTooShort,
    TelemetryDigestMismatch,
    TelemetryPassportMismatch,
    TelemetrySiemWithoutReceipt,
    ControlMapMissingGate,
    ControlMapWrongGateForClaim,
    RiskMissingReserve,
    RiskCoverageSubjectMismatch,
    RiskDuplicateReserveReceiptId,
    RiskDoubleConsumedReserve,
    RiskMarketSlashFacilityReserve,
    RiskMarketSlashWithSanctionBridge,
    RiskMarketSlashMissingJurisdiction,
    RiskOpenAppealReserveRelease,
    RiskOpenAppealClaimPayout,
    RiskOpenAppealWriteOff,
    RiskReverseSlashWithoutPriorPenalty,
    RiskReverseSlashExceedsPriorPenalty,
    RiskReverseSlashNetReconciled,
    RiskSettlementCounterpartyBound,
    RiskPayoutMatchedLifecycle,
    RiskSettlementCounterpartyMissing,
    RiskSettlementCounterpartyMismatch,
    RiskSettlementCounterpartyUnboundPayee,
    RiskClaimOutsideCoverage,
    RiskDuplicateCoveredClaimId,
    RiskFacilityLifecycleMissingEvidence,
    RiskFacilityLifecycleMissingAuthority,
    RiskCapitalAllocatableWithoutLifecycle,
    RiskClosedFacilityUnreconciledReserve,
    RiskInsuranceCopyExceedsActuarialEvidence,
    RiskExposureExceedsCapital,
    RiskCapitalAdequacyBreach,
    RiskPortfolioCapitalOverallocated,
    RiskActuarialBacktestBreach,
}

fn json_bytes(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).test_expect("test json serializes")
}

fn transaction_passport_keypair() -> Keypair {
    Keypair::from_seed(&TRANSACTION_PASSPORT_SIGNATURE_SEED)
}

fn receipt_kernel_keypair() -> Keypair {
    Keypair::from_seed(&[23u8; 32])
}

fn sign_transaction_passport(passport: &mut TransactionPassport) {
    let keypair = transaction_passport_keypair();
    passport.issuer = format!("did:chio:{}", keypair.public_key().id().to_hex());
    passport.signature = chio_transaction_passport::sign_transaction_passport(passport, &keypair)
        .test_expect("transaction passport signs");
}

fn placeholder_signature() -> Signature {
    Signature::from_bytes(&[0; SIGNATURE_LEN])
        .test_expect("placeholder signature has the suite length")
}

fn approval_approver() -> String {
    "did:chio:approver-enterprise".to_string()
}

/// The approval case and risk report are D2: their retired `signature`
/// member is dropped and no key signs them.
fn retired_signed_artifact(mut value: Value) -> Value {
    value
        .as_object_mut()
        .test_expect("retired signed artifact is an object")
        .remove("signature");
    value
}

fn artifact_ref(role: &str, path: &str, bytes: &[u8]) -> Value {
    json!({
        "role": role,
        "path": path,
        "sha256": chio_core_types::sha256_hex(bytes)
    })
}

fn export_bundle_digest(artifacts: &[Value]) -> String {
    let artifact_list = artifacts.to_vec();
    let canonical = chio_core_types::canonical_json_bytes(&artifact_list)
        .test_expect("export artifacts canonicalize");
    chio_core_types::sha256_hex(&canonical)
}

fn push_artifact(
    artifacts: &mut BTreeMap<String, Vec<u8>>,
    graph_nodes: &mut Vec<Value>,
    graph_role: &str,
    node_id: &str,
    schema: &str,
    path: &str,
    bytes: Vec<u8>,
) {
    let sha256 = chio_core_types::sha256_hex(&bytes);
    graph_nodes.push(json!({
        "id": node_id,
        "schema": schema,
        "path": path,
        "sha256": sha256,
        "role": graph_role
    }));
    artifacts.insert(path.to_string(), bytes);
}

fn normalize_graph_node_ids(graph_nodes: &mut [Value], graph_edges: &mut [Value]) {
    let mut node_id_map = BTreeMap::new();
    for node in graph_nodes {
        let old_id = node["id"]
            .as_str()
            .test_expect("graph node id exists")
            .to_string();
        let digest = node["sha256"]
            .as_str()
            .test_expect("graph node digest exists")
            .to_string();
        node["id"] = Value::String(digest.clone());
        node_id_map.insert(old_id, digest);
    }
    for edge in graph_edges {
        for field in ["from", "to"] {
            let Some(old_id) = edge[field].as_str() else {
                continue;
            };
            if let Some(new_id) = node_id_map.get(old_id) {
                edge[field] = Value::String(new_id.clone());
            }
        }
    }
}

fn push_ref_artifact_if_missing(
    artifacts: &mut BTreeMap<String, Vec<u8>>,
    graph_nodes: &mut Vec<Value>,
    graph_role: &str,
    node_id: &str,
    schema: &str,
) {
    if graph_nodes
        .iter()
        .any(|node| node.get("id").and_then(Value::as_str) == Some(node_id))
    {
        return;
    }
    let bytes = json_bytes(json!({
        "schema": schema,
        "id": node_id,
        "issued_at": "2026-06-10T00:00:00Z",
        "order_id": "order-commerce-001",
        "status": "verified"
    }));
    let path = format!("{node_id}.json");
    push_artifact(
        artifacts,
        graph_nodes,
        graph_role,
        node_id,
        schema,
        path.as_str(),
        bytes,
    );
}

fn push_reserve_ledger_ref_artifacts(
    artifacts: &mut BTreeMap<String, Vec<u8>>,
    graph_nodes: &mut Vec<Value>,
    reserve_ledger: &Value,
) {
    for entry in reserve_ledger
        .as_array()
        .test_expect("reserve ledger array")
    {
        let receipt_ref = entry["receipt_ref"]
            .as_str()
            .test_expect("reserve ledger receipt ref");
        push_ref_artifact_if_missing(
            artifacts,
            graph_nodes,
            "report",
            receipt_ref,
            CHIO_RECEIPT_SCHEMA,
        );
        let settlement_ref = entry["settlement_ref"]
            .as_str()
            .test_expect("reserve ledger settlement ref");
        push_ref_artifact_if_missing(
            artifacts,
            graph_nodes,
            "report",
            settlement_ref,
            CHIO_RECEIPT_SCHEMA,
        );
    }
}

fn facility_lifecycle_from_start(mut transitions_after_reserve_held: Vec<Value>) -> Value {
    let mut transitions = vec![
        json!({
            "transition_id": "facility-transition-underwriting-ready",
            "policy_id": RISK_POLICY_ID,
            "from_state": "evidence_cold",
            "to_state": "underwriting_ready",
            "authority_receipt_ref": "approval-case",
            "evidence_ref": "data-governance-report"
        }),
        json!({
            "transition_id": "facility-transition-facility-granted",
            "policy_id": RISK_POLICY_ID,
            "from_state": "underwriting_ready",
            "to_state": "facility_granted",
            "authority_receipt_ref": "approval-case",
            "evidence_ref": "data-governance-report"
        }),
        json!({
            "transition_id": "facility-transition-reserve-held",
            "policy_id": RISK_POLICY_ID,
            "from_state": "facility_granted",
            "to_state": "reserve_held",
            "authority_receipt_ref": "approval-case",
            "evidence_ref": "data-governance-report"
        }),
    ];
    for transition in &mut transitions_after_reserve_held {
        transition["policy_id"] = json!(RISK_POLICY_ID);
    }
    transitions.append(&mut transitions_after_reserve_held);
    Value::Array(transitions)
}

fn capital_instructions_for_claim_payouts(reserve_ledger: &Value) -> Value {
    let instructions = reserve_ledger
        .as_array()
        .test_expect("reserve ledger is an array")
        .iter()
        .filter(|entry| entry["lane"].as_str() == Some("claim_payout"))
        .map(|entry| {
            json!({
                "instruction_id": format!(
                    "capital-instruction-{}",
                    entry["entry_id"].as_str().test_expect("reserve entry id")
                ),
                "reserve_entry_id": entry["entry_id"],
                "order_id": "order-commerce-001",
                "claim_id": entry["claim_id"],
                "reserve_ref": entry["reserve_ref"],
                "currency": entry["currency"],
                "units": entry["units"],
                "settlement_ref": entry["settlement_ref"],
                "intended_action": "transfer_funds",
                "source_kind": "facility_commitment",
                "intended_state": "pending_execution",
                "reconciled_state": "not_observed"
            })
        })
        .collect::<Vec<_>>();
    Value::Array(instructions)
}

fn enterprise_bundle(case: EnterpriseCase) -> EnterpriseExportBundle {
    let passport = TransactionPassport {
        schema: "chio.transaction-passport.v1".to_string(),
        id: "passport-enterprise-valid".to_string(),
        issued_at: "2026-06-10T00:00:00Z".to_string(),
        not_before: None,
        expires_at: None,
        issuer: "did:chio:66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a"
            .to_string(),
        evidence_graph_sha256: String::new(),
        evidence_graph_path: "evidence-graph.json".to_string(),
        claim_set_sha256: String::new(),
        claim_set_path: "claim-set.json".to_string(),
        verifier_policy_sha256: String::new(),
        verifier_policy_path: "verifier-policy.json".to_string(),
        omission_policy: Vec::new(),
        signature: placeholder_signature(),
    };

    let mut artifacts = BTreeMap::new();
    let mut graph_nodes = Vec::new();

    let reserve_units: u64 = match case {
        EnterpriseCase::RiskMissingReserve => 0,
        _ => 1_200,
    };
    let capital_units: u64 = match case {
        EnterpriseCase::RiskExposureExceedsCapital => 4_000,
        EnterpriseCase::RiskCapitalAdequacyBreach => 5_500,
        _ => 10_000,
    };
    let coverage_subject = match case {
        EnterpriseCase::RiskCoverageSubjectMismatch => "did:chio:buyer-other",
        _ => "did:chio:buyer-enterprise",
    };
    let consumed_reserve_units: u64 = match case {
        EnterpriseCase::RiskReverseSlashNetReconciled => 400,
        EnterpriseCase::RiskDoubleConsumedReserve
        | EnterpriseCase::RiskMarketSlashFacilityReserve
        | EnterpriseCase::RiskMarketSlashWithSanctionBridge
        | EnterpriseCase::RiskMarketSlashMissingJurisdiction
        | EnterpriseCase::RiskOpenAppealReserveRelease
        | EnterpriseCase::RiskOpenAppealClaimPayout
        | EnterpriseCase::RiskOpenAppealWriteOff
        | EnterpriseCase::RiskReverseSlashExceedsPriorPenalty
        | EnterpriseCase::RiskSettlementCounterpartyBound
        | EnterpriseCase::RiskPayoutMatchedLifecycle
        | EnterpriseCase::RiskSettlementCounterpartyMissing
        | EnterpriseCase::RiskSettlementCounterpartyMismatch
        | EnterpriseCase::RiskSettlementCounterpartyUnboundPayee
        | EnterpriseCase::RiskClaimOutsideCoverage => 600,
        _ => 0,
    };
    let payout_units: u64 = match case {
        EnterpriseCase::RiskMarketSlashFacilityReserve
        | EnterpriseCase::RiskMarketSlashWithSanctionBridge
        | EnterpriseCase::RiskMarketSlashMissingJurisdiction
        | EnterpriseCase::RiskOpenAppealReserveRelease
        | EnterpriseCase::RiskOpenAppealWriteOff
        | EnterpriseCase::RiskReverseSlashExceedsPriorPenalty
        | EnterpriseCase::RiskReverseSlashNetReconciled => 0,
        _ => consumed_reserve_units,
    };
    let reserve_ledger = match case {
        EnterpriseCase::RiskDoubleConsumedReserve => {
            json!([
                {
                    "entry_id": "claim-payout-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-double-consumed-payout",
                    "lane": "claim_payout",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "payer_subject": "did:chio:buyer-enterprise",
                    "payee_subject": "did:chio:buyer-enterprise"
                },
                {
                    "entry_id": "reserve-release-enterprise-valid",
                    "receipt_ref": "risk-receipt-double-consumed-release",
                    "lane": "reserve_release",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid"
                }
            ])
        }
        EnterpriseCase::RiskDuplicateReserveReceiptId => {
            json!([
                {
                    "entry_id": "hold-reserve-enterprise-valid-a",
                    "lane": "hold",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "receipt_ref": "risk-reserve-receipt-duplicate"
                },
                {
                    "entry_id": "hold-reserve-enterprise-valid-b",
                    "lane": "hold",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "receipt_ref": "risk-reserve-receipt-duplicate"
                }
            ])
        }
        EnterpriseCase::RiskMarketSlashFacilityReserve => {
            json!([
                {
                    "entry_id": "market-slash-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-market-slash-missing-bridge",
                    "lane": "market_slash",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid"
                }
            ])
        }
        EnterpriseCase::RiskMarketSlashWithSanctionBridge
        | EnterpriseCase::RiskMarketSlashMissingJurisdiction => {
            json!([
                {
                    "entry_id": "market-slash-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-market-slash-bridge",
                    "lane": "market_slash",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "sanction_bridge": {
                        "bridge_id": "sanction-bridge-enterprise-valid",
                        "authority_receipt_ref": "approval-case",
                        "evidence_ref": "data-governance-report",
                        "jurisdiction_ref": "jurisdiction-enterprise-valid",
                        "sanction_subject": "did:chio:buyer-enterprise",
                        "maximum_slash_units": 600
                    }
                }
            ])
        }
        EnterpriseCase::RiskOpenAppealReserveRelease => {
            json!([
                {
                    "entry_id": "reserve-release-enterprise-valid",
                    "receipt_ref": "risk-receipt-open-appeal-release",
                    "lane": "reserve_release",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid"
                }
            ])
        }
        EnterpriseCase::RiskOpenAppealClaimPayout => {
            json!([
                {
                    "entry_id": "claim-payout-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-open-appeal-payout",
                    "lane": "claim_payout",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "payer_subject": "did:chio:buyer-enterprise",
                    "payee_subject": "did:chio:buyer-enterprise"
                }
            ])
        }
        EnterpriseCase::RiskOpenAppealWriteOff => {
            json!([
                {
                    "entry_id": "write-off-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-open-appeal-write-off",
                    "lane": "write_off",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid"
                }
            ])
        }
        EnterpriseCase::RiskReverseSlashWithoutPriorPenalty => {
            json!([
                {
                    "entry_id": "reverse-slash-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-reverse-slash",
                    "lane": "reverse_slash",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid"
                }
            ])
        }
        EnterpriseCase::RiskReverseSlashExceedsPriorPenalty => {
            json!([
                {
                    "entry_id": "reserve-slash-enterprise-valid",
                    "receipt_ref": "risk-receipt-reserve-slash",
                    "lane": "reserve_slash",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid"
                },
                {
                    "entry_id": "reverse-slash-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-reverse-slash",
                    "lane": "reverse_slash",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 700,
                    "settlement_ref": "settlement-enterprise-valid"
                }
            ])
        }
        EnterpriseCase::RiskReverseSlashNetReconciled => {
            json!([
                {
                    "entry_id": "reserve-slash-enterprise-valid",
                    "receipt_ref": "risk-receipt-reserve-slash",
                    "lane": "reserve_slash",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid"
                },
                {
                    "entry_id": "reverse-slash-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-reverse-slash",
                    "lane": "reverse_slash",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 200,
                    "settlement_ref": "settlement-enterprise-valid"
                }
            ])
        }
        EnterpriseCase::RiskSettlementCounterpartyBound
        | EnterpriseCase::RiskPayoutMatchedLifecycle => {
            json!([
                {
                    "entry_id": "claim-payout-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-counterparty-bound",
                    "lane": "claim_payout",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "payer_subject": "did:chio:buyer-enterprise",
                    "payee_subject": "did:chio:buyer-beneficiary"
                }
            ])
        }
        EnterpriseCase::RiskSettlementCounterpartyMissing => {
            json!([
                {
                    "entry_id": "claim-payout-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-counterparty-missing",
                    "lane": "claim_payout",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid"
                }
            ])
        }
        EnterpriseCase::RiskSettlementCounterpartyMismatch => {
            json!([
                {
                    "entry_id": "claim-payout-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-counterparty-mismatch",
                    "lane": "claim_payout",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "payer_subject": "did:chio:buyer-enterprise",
                    "payee_subject": "did:chio:attacker"
                }
            ])
        }
        EnterpriseCase::RiskSettlementCounterpartyUnboundPayee => {
            json!([
                {
                    "entry_id": "claim-payout-reserve-enterprise-valid",
                    "receipt_ref": "risk-receipt-counterparty-unbound-payee",
                    "lane": "claim_payout",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "payer_subject": "did:chio:buyer-enterprise",
                    "payee_subject": "did:chio:attacker"
                }
            ])
        }
        EnterpriseCase::RiskClaimOutsideCoverage => {
            json!([
                {
                    "entry_id": "claim-payout-outside-coverage",
                    "receipt_ref": "risk-receipt-claim-outside-coverage",
                    "lane": "claim_payout",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-outside-coverage",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "payer_subject": "did:chio:buyer-enterprise",
                    "payee_subject": "did:chio:buyer-enterprise"
                }
            ])
        }
        _ => json!([]),
    };
    let sanction_reserve_ledger = match case {
        EnterpriseCase::RiskMarketSlashWithSanctionBridge
        | EnterpriseCase::RiskMarketSlashMissingJurisdiction => {
            json!([
                {
                    "entry_id": "sanction-market-slash-enterprise-valid",
                    "bridge_id": "sanction-bridge-enterprise-valid",
                    "lane": "market_slash",
                    "receipt_ref": "risk-receipt-market-slash-bridge",
                    "reserve_ref": "reserve-enterprise-valid",
                    "claim_id": "claim-enterprise-valid",
                    "currency": "USD",
                    "units": 600,
                    "settlement_ref": "settlement-enterprise-valid",
                    "authority_receipt_ref": "approval-case",
                    "evidence_ref": "data-governance-report",
                    "jurisdiction_ref": "jurisdiction-enterprise-valid"
                }
            ])
        }
        _ => json!([]),
    };
    let capital_instructions = capital_instructions_for_claim_payouts(&reserve_ledger);
    let appeals = match case {
        EnterpriseCase::RiskOpenAppealReserveRelease => json!([
            {
                "appeal_id": "appeal-enterprise-open",
                "claim_id": "claim-enterprise-valid",
                "status": "open",
                "blocks": [
                    "reserve_release",
                    "reserve_slash",
                    "facility_closure",
                    "write_off"
                ]
            }
        ]),
        EnterpriseCase::RiskOpenAppealClaimPayout => json!([
            {
                "appeal_id": "appeal-enterprise-open",
                "claim_id": "claim-enterprise-valid",
                "status": "open",
                "blocks": ["claim_payout"]
            }
        ]),
        EnterpriseCase::RiskOpenAppealWriteOff => json!([
            {
                "appeal_id": "appeal-enterprise-open",
                "claim_id": "claim-enterprise-valid",
                "status": "open",
                "blocks": ["write_off"]
            }
        ]),
        _ => json!([]),
    };
    let facility_state = match case {
        EnterpriseCase::RiskPayoutMatchedLifecycle => "payout_matched",
        EnterpriseCase::RiskFacilityLifecycleMissingEvidence
        | EnterpriseCase::RiskFacilityLifecycleMissingAuthority => "settlement_matched",
        EnterpriseCase::RiskCapitalAllocatableWithoutLifecycle => "capital_allocatable",
        EnterpriseCase::RiskClosedFacilityUnreconciledReserve => "closed",
        _ => "coverage_bound",
    };
    let facility_lifecycle = match case {
        EnterpriseCase::RiskPayoutMatchedLifecycle => facility_lifecycle_from_start(vec![
            json!({
                "transition_id": "facility-transition-coverage-bound",
                "from_state": "reserve_held",
                "to_state": "coverage_bound",
                "authority_receipt_ref": "approval-case",
                "evidence_ref": "data-governance-report"
            }),
            json!({
                "transition_id": "facility-transition-claim-open",
                "from_state": "coverage_bound",
                "to_state": "claim_open",
                "authority_receipt_ref": "approval-case",
                "evidence_ref": "data-governance-report"
            }),
            json!({
                "transition_id": "facility-transition-claim-decided",
                "from_state": "claim_open",
                "to_state": "claim_decided",
                "authority_receipt_ref": "approval-case",
                "evidence_ref": "data-governance-report"
            }),
            json!({
                "transition_id": "facility-transition-payout-matched",
                "from_state": "claim_decided",
                "to_state": "payout_matched",
                "authority_receipt_ref": "approval-case",
                "evidence_ref": "data-governance-report"
            }),
        ]),
        EnterpriseCase::RiskClosedFacilityUnreconciledReserve => {
            facility_lifecycle_from_start(vec![
                json!({
                    "transition_id": "facility-transition-coverage-bound",
                    "from_state": "reserve_held",
                    "to_state": "coverage_bound",
                    "authority_receipt_ref": "approval-case",
                    "evidence_ref": "data-governance-report"
                }),
                json!({
                    "transition_id": "facility-transition-settlement-matched",
                    "from_state": "coverage_bound",
                    "to_state": "settlement_matched",
                    "authority_receipt_ref": "approval-case",
                    "evidence_ref": "data-governance-report"
                }),
                json!({
                    "transition_id": "facility-transition-reserve-controlled",
                    "from_state": "settlement_matched",
                    "to_state": "reserve_controlled",
                    "authority_receipt_ref": "approval-case",
                    "evidence_ref": "data-governance-report"
                }),
                json!({
                    "transition_id": "facility-transition-closed",
                    "from_state": "reserve_controlled",
                    "to_state": "closed",
                    "authority_receipt_ref": "approval-case",
                    "evidence_ref": "data-governance-report"
                }),
            ])
        }
        EnterpriseCase::RiskFacilityLifecycleMissingEvidence
        | EnterpriseCase::RiskFacilityLifecycleMissingAuthority => {
            facility_lifecycle_from_start(vec![
                json!({
                    "transition_id": "facility-transition-coverage-bound",
                    "from_state": "reserve_held",
                    "to_state": "coverage_bound",
                    "authority_receipt_ref": if matches!(
                        case,
                        EnterpriseCase::RiskFacilityLifecycleMissingAuthority
                    ) {
                        "missing-transition-authority"
                    } else {
                        "approval-case"
                    },
                    "evidence_ref": "data-governance-report"
                }),
                json!({
                    "transition_id": "facility-transition-settlement-matched",
                    "from_state": "coverage_bound",
                    "to_state": "settlement_matched",
                    "authority_receipt_ref": "approval-case",
                    "evidence_ref": if matches!(
                        case,
                        EnterpriseCase::RiskFacilityLifecycleMissingEvidence
                    ) {
                        "missing-transition-evidence"
                    } else {
                        "data-governance-report"
                    }
                }),
            ])
        }
        EnterpriseCase::RiskCapitalAllocatableWithoutLifecycle => json!([]),
        _ => facility_lifecycle_from_start(vec![json!({
            "transition_id": "facility-transition-coverage-bound",
            "from_state": "reserve_held",
            "to_state": "coverage_bound",
            "authority_receipt_ref": "approval-case",
            "evidence_ref": "data-governance-report"
        })]),
    };
    let actuarial_supported_exposure_units = match case {
        EnterpriseCase::RiskInsuranceCopyExceedsActuarialEvidence => 6_000,
        _ => 5_000,
    };
    let insurance_maximum_coverage_units = match case {
        EnterpriseCase::RiskInsuranceCopyExceedsActuarialEvidence => 7_000,
        _ => 5_000,
    };
    let observed_loss_ratio_bps = match case {
        EnterpriseCase::RiskActuarialBacktestBreach => 2_600,
        _ => 1_800,
    };
    let covered_claim_ids = match case {
        EnterpriseCase::RiskDuplicateCoveredClaimId => {
            json!(["claim-enterprise-valid", "claim-enterprise-valid"])
        }
        _ => json!(["claim-enterprise-valid"]),
    };
    let mut risk_report_value = json!({
        "schema": "chio.risk.comptroller-report.v1",
        "id": "risk-comptroller-enterprise-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "passport_id": passport.id,
        "order_id": "order-commerce-001",
        "subject": "did:chio:buyer-enterprise",
        "verdict": "verified",
        "risk_state": "reconciled",
        "facility": {
            "facility_id": "facility-enterprise-valid",
            "policy_id": RISK_POLICY_ID,
            "state": facility_state,
            "capital_currency": "USD",
            "capital_units": capital_units,
            "reserve_currency": "USD",
            "reserve_units": reserve_units,
            "reserve_ref": "reserve-enterprise-valid"
        },
        "coverage": {
            "coverage_id": "coverage-enterprise-valid",
            "order_id": "order-commerce-001",
            "subject": coverage_subject,
            "covered_claim_ids": covered_claim_ids,
            "currency": "USD",
            "exposure_units": 5_000,
            "reserve_ref": "reserve-enterprise-valid",
            "status": "bound"
        },
        "premium": {
            "premium_id": "premium-enterprise-valid",
            "quote_ref": "data-governance-report",
            "coverage_id": "coverage-enterprise-valid",
            "order_id": "order-commerce-001",
            "subject": coverage_subject,
            "currency": "USD",
            "coverage_exposure_units": 5_000,
            "quoted_premium_units": 50,
            "bound_premium_units": 50,
            "collected_premium_units": 0,
            "status": "bound"
        },
        "capital_decomposition": {
            "decomposition_id": "capital-decomposition-enterprise-valid",
            "source_kind": "facility_commitment",
            "source_ref": "approval-case",
            "currency": "USD",
            "committed_units": capital_units,
            "held_units": reserve_units,
            "drawn_units": 0,
            "disbursed_units": payout_units,
            "impaired_units": 0,
            "available_units": capital_units.saturating_sub(reserve_units + payout_units)
        },
        "reconciliation": {
            "order_id": "order-commerce-001",
            "currency": "USD",
            "exposure_units": 5_000,
            "reserve_units": reserve_units,
            "consumed_reserve_units": consumed_reserve_units,
            "payout_units": payout_units,
            "settlement_units": payout_units,
            "status": "balanced"
        },
        "actuarial_evidence": {
            "model_ref": "actuarial-model-enterprise-valid",
            "evidence_ref": "data-governance-report",
            "currency": "USD",
            "supported_exposure_units": actuarial_supported_exposure_units,
            "confidence_level_bps": 9_500,
            "backtest": {
                "backtest_id": "actuarial-backtest-enterprise-valid",
                "window_start": "2026-03-10T00:00:00Z",
                "window_end": "2026-06-10T00:00:00Z",
                "sample_size": 120,
                "observed_loss_ratio_bps": observed_loss_ratio_bps,
                "maximum_loss_ratio_bps": 2_500,
                "status": "passed"
            }
        },
        "insurance_copy": {
            "copy_id": "insurance-copy-enterprise-valid",
            "actuarial_evidence_ref": "actuarial-model-enterprise-valid",
            "currency": "USD",
            "maximum_coverage_units": insurance_maximum_coverage_units,
            "coverage_statement": "coverage limited to supported exposure"
        },
        "reserve_ledger": reserve_ledger,
        "sanction_reserve_ledger": sanction_reserve_ledger,
        "capital_instructions": capital_instructions,
        "appeals": appeals,
        "facility_lifecycle": facility_lifecycle,
        "verified_claims": ["claim.risk.comptroller_report_bound"]
    });
    if matches!(
        case,
        EnterpriseCase::RiskSettlementCounterpartyBound
            | EnterpriseCase::RiskPayoutMatchedLifecycle
            | EnterpriseCase::RiskSettlementCounterpartyMismatch
    ) {
        risk_report_value["coverage"]["beneficiary_subject"] = json!("did:chio:buyer-beneficiary");
    }
    let secondary_risk_report_value =
        if matches!(case, EnterpriseCase::RiskPortfolioCapitalOverallocated) {
            let mut value = risk_report_value.clone();
            value["id"] = json!("risk-comptroller-enterprise-secondary");
            value["order_id"] = json!("order-commerce-002");
            value["facility"]["facility_id"] = json!("facility-enterprise-secondary");
            value["facility"]["reserve_ref"] = json!("reserve-enterprise-secondary");
            value["coverage"]["coverage_id"] = json!("coverage-enterprise-secondary");
            value["coverage"]["order_id"] = json!("order-commerce-002");
            value["coverage"]["reserve_ref"] = json!("reserve-enterprise-secondary");
            value["premium"]["coverage_id"] = json!("coverage-enterprise-secondary");
            value["premium"]["order_id"] = json!("order-commerce-002");
            value["reconciliation"]["order_id"] = json!("order-commerce-002");
            Some(value)
        } else {
            None
        };
    let risk_report = json_bytes(retired_signed_artifact(risk_report_value));
    push_artifact(
        &mut artifacts,
        &mut graph_nodes,
        "risk-comptroller-report",
        "risk-comptroller-report",
        "chio.risk.comptroller-report.v1",
        "risk-comptroller-report.json",
        risk_report.clone(),
    );
    push_reserve_ledger_ref_artifacts(&mut artifacts, &mut graph_nodes, &reserve_ledger);
    if let Some(secondary_risk_report_value) = secondary_risk_report_value {
        let secondary_risk_report =
            json_bytes(retired_signed_artifact(secondary_risk_report_value));
        push_artifact(
            &mut artifacts,
            &mut graph_nodes,
            "risk-comptroller-report",
            "risk-comptroller-report-secondary",
            "chio.risk.comptroller-report.v1",
            "risk-comptroller-report-secondary.json",
            secondary_risk_report,
        );
    }

    if matches!(case, EnterpriseCase::RiskMarketSlashWithSanctionBridge) {
        let jurisdiction = json_bytes(json!({
            "schema": "chio.risk.adjudication-jurisdiction-receipt.v1",
            "id": "jurisdiction-enterprise-valid",
            "issued_at": "2026-06-10T00:00:00Z",
            "jurisdiction_id": "jurisdiction-enterprise-valid",
            "order_id": "order-commerce-001",
            "policy_ref": "jurisdiction-policy-enterprise-valid",
            "covered_dispute_types": ["collateral_slash"],
            "adjudicator_subjects": ["did:chio:enterprise-adjudicator"],
            "appeal_authority_refs": ["did:chio:enterprise-appeal"],
            "slash_authority_refs": ["approval-case"],
            "remedy_limits": [
                {
                    "currency": "USD",
                    "maximum_remedy": 600
                }
            ],
            "evidence_rules_ref": "evidence-rules-enterprise-valid",
            "effective_window": {
                "start": "2026-06-10T00:00:00Z",
                "end": "2026-06-12T00:00:00Z"
            },
            "signature": "sig-jurisdiction-enterprise-valid"
        }));
        push_artifact(
            &mut artifacts,
            &mut graph_nodes,
            "adjudication-jurisdiction-receipt",
            "jurisdiction-enterprise-valid",
            "chio.risk.adjudication-jurisdiction-receipt.v1",
            "adjudication-jurisdiction-receipt.json",
            jurisdiction,
        );
    }

    let disclosure_capsule = json_bytes(json!({
        "schema": "chio.disclosure.crypto-context-report.v1",
        "id": "disclosure-report-enterprise-valid",
        "context_id": "crypto-context-buyer-auditor",
        "artifact_ref": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "verdict": "verified",
        "evidence_class": "verifier_context",
        "cryptographic_proof_verified": true,
        "verified_claims": [
            "claim.disclosure.crypto_context_bound",
            "claim.disclosure.profile_context_policy_enforced"
        ],
        "rejected_checks": [],
        "disclosed_fields": ["capability_id", "id", "tool_name"]
    }));
    artifacts.insert(
        "disclosure-capsule.json".to_string(),
        disclosure_capsule.clone(),
    );

    let leakage_ledger = json_bytes(json!({
        "schema": "chio.enterprise.leakage-ledger.v1",
        "id": "leakage-ledger-enterprise-valid",
        "passport_id": passport.id,
        "disclosed_fields": ["capability_id", "id", "tool_name"],
        "redacted_fields": ["customer_email", "card_last4"]
    }));
    artifacts.insert("leakage-ledger.json".to_string(), leakage_ledger.clone());

    let pii_export_action = match case {
        EnterpriseCase::OverdisclosedPii => "disclosed",
        _ => "redacted",
    };
    let legal_hold_status = match case {
        EnterpriseCase::DataGovernanceLegalHold => "held",
        _ => "not_held",
    };
    let retention_class = match case {
        EnterpriseCase::DataGovernanceRetentionTooShort => "audit-30d",
        _ => "audit-365d",
    };
    let observed_region = match case {
        EnterpriseCase::DataGovernanceRegionNotAllowed => "EU",
        _ => "US",
    };
    let data_governance = json_bytes(json!({
        "schema": "chio.enterprise.data-governance-report.v1",
        "id": "data-governance-enterprise-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "passport_id": passport.id,
        "risk_comptroller_report_ref": "risk-comptroller-enterprise-valid",
        "allowed_regions": ["US"],
        "observed_region": observed_region,
        "retention_class": retention_class,
        "legal_hold_status": legal_hold_status,
        "redaction_profile_ref": "redaction-profile-enterprise-valid",
        "disclosure_capsule_ref": "disclosure-report-enterprise-valid",
        "leakage_ledger_ref": "leakage-ledger-enterprise-valid",
        "field_classifications": [
            {
                "field": "customer_email",
                "classification": "pii",
                "export_action": pii_export_action
            },
            {
                "field": "order_id",
                "classification": "business",
                "export_action": "disclosed"
            }
        ]
    }));
    push_artifact(
        &mut artifacts,
        &mut graph_nodes,
        "data-governance-report",
        "data-governance-report",
        "chio.enterprise.data-governance-report.v1",
        "data-governance-report.json",
        data_governance.clone(),
    );

    let passport_export_passport_id = match case {
        EnterpriseCase::PassportExportPassportMismatch => "passport-enterprise-other",
        _ => passport.id.as_str(),
    };
    let passport_export = json_bytes(json!({
        "id": "transaction-passport-export-enterprise-valid",
        "artifact_kind": "transaction_passport_export",
        "schema_ref": "chio.transaction-passport.v1",
        "passport_id": passport_export_passport_id,
        "evidence_graph_path": passport.evidence_graph_path,
        "verifier_policy_path": passport.verifier_policy_path,
        "redaction_profile_ref": "redaction-profile-enterprise-valid"
    }));
    let verifier_report = json_bytes(json!({
        "schema": "chio.transaction.verifier-report.v1",
        "id": "enterprise-verifier-report-passport-enterprise-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "verdict": "verified",
        "passport_id": passport.id
    }));
    artifacts.insert("verifier-report.json".to_string(), verifier_report.clone());
    let export_artifacts = vec![
        artifact_ref(
            "transaction_passport",
            "transaction-passport-export.json",
            &passport_export,
        ),
        artifact_ref("verifier_report", "verifier-report.json", &verifier_report),
        artifact_ref(
            "risk_comptroller_report",
            "risk-comptroller-report.json",
            &risk_report,
        ),
        artifact_ref(
            "disclosure_capsule",
            "disclosure-capsule.json",
            &disclosure_capsule,
        ),
        artifact_ref("leakage_ledger", "leakage-ledger.json", &leakage_ledger),
        artifact_ref(
            "data_governance_report",
            "data-governance-report.json",
            &data_governance,
        ),
    ];
    let bundle_digest = match case {
        EnterpriseCase::ExportDigestMismatch => "f".repeat(64),
        _ => export_bundle_digest(&export_artifacts),
    };
    let approval_artifact = json_bytes(retired_signed_artifact(json!({
        "schema": "chio.enterprise.approval-case.v1",
        "id": "approval-case-enterprise-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "passport_id": passport.id,
        "risk_comptroller_report_ref": "risk-comptroller-enterprise-valid",
        "evidence_export_bundle_digest": bundle_digest,
        "decision": "approved",
        "decision_subject": "evidence-export",
        "approvers": [approval_approver()],
        "required_quorum": 1,
        "expires_at": "2026-06-11T00:00:00Z"
    })));
    if !matches!(case, EnterpriseCase::MissingApproval) {
        push_artifact(
            &mut artifacts,
            &mut graph_nodes,
            "approval-case",
            "approval-case",
            "chio.enterprise.approval-case.v1",
            "approval-case.json",
            approval_artifact,
        );
    }
    let export_bundle = json_bytes(json!({
        "schema": "chio.enterprise.evidence-export-bundle.v1",
        "id": "evidence-export-enterprise-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "passport_id": passport.id,
        "risk_comptroller_report_ref": "risk-comptroller-enterprise-valid",
        "approval_case_ref": "approval-case-enterprise-valid",
        "bundle_digest": bundle_digest,
        "artifacts": export_artifacts
    }));
    push_artifact(
        &mut artifacts,
        &mut graph_nodes,
        "evidence-export-bundle",
        "evidence-export-bundle",
        "chio.enterprise.evidence-export-bundle.v1",
        "evidence-export-bundle.json",
        export_bundle,
    );

    let mut telemetry_events = vec![
        json!({
            "event_id": "allow-event",
            "event_kind": "allow",
            "artifact_ref": "transaction-passport-export.json",
            "artifact_sha256": chio_core_types::sha256_hex(&passport_export)
        }),
        json!({
            "event_id": "denied-guard-event",
            "event_kind": "denied_guard",
            "artifact_ref": "data-governance-report.json",
            "artifact_sha256": if matches!(case, EnterpriseCase::TelemetryDigestMismatch) {
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string()
            } else {
                chio_core_types::sha256_hex(&data_governance)
            }
        }),
        json!({
            "event_id": "risk-verifier-event",
            "event_kind": "risk_verifier",
            "artifact_ref": "risk-comptroller-report.json",
            "artifact_sha256": chio_core_types::sha256_hex(&risk_report)
        }),
    ];
    if matches!(case, EnterpriseCase::TelemetrySiemWithoutReceipt) {
        telemetry_events.push(json!({
            "event_id": "siem-export-event",
            "event_kind": "siem_export",
            "artifact_ref": "data-governance-report.json",
            "artifact_sha256": chio_core_types::sha256_hex(&data_governance)
        }));
    }
    let telemetry = json_bytes(json!({
        "schema": "chio.enterprise.telemetry-projection.v1",
        "id": "telemetry-enterprise-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "passport_id": match case {
            EnterpriseCase::TelemetryPassportMismatch => "passport-enterprise-other",
            _ => passport.id.as_str(),
        },
        "risk_comptroller_report_ref": "risk-comptroller-enterprise-valid",
        "events": telemetry_events
    }));
    push_artifact(
        &mut artifacts,
        &mut graph_nodes,
        "telemetry-projection",
        "telemetry-projection",
        "chio.enterprise.telemetry-projection.v1",
        "telemetry-projection.json",
        telemetry,
    );

    let gate_ref = match case {
        EnterpriseCase::ControlMapMissingGate => "missing-gate",
        EnterpriseCase::ControlMapWrongGateForClaim => "approval-case",
        _ => "data-governance-report",
    };
    let control_map = json_bytes(json!({
        "schema": "chio.enterprise.control-evidence-map.v1",
        "id": "control-map-enterprise-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "passport_id": passport.id,
        "risk_comptroller_report_ref": "risk-comptroller-enterprise-valid",
        "controls": [
            {
                "control_id": "data-minimization",
                "control_family": "internal-proof",
                "claim_ref": CLAIM_DATA_GOVERNANCE_BOUND,
                "gate_ref": gate_ref
            },
            {
                "control_id": "sensitive-export-approval",
                "control_family": "internal-proof",
                "claim_ref": CLAIM_EXPORT_APPROVAL_BOUND,
                "gate_ref": "approval-case"
            }
        ]
    }));
    push_artifact(
        &mut artifacts,
        &mut graph_nodes,
        "control-evidence-map",
        "control-evidence-map",
        "chio.enterprise.control-evidence-map.v1",
        "control-evidence-map.json",
        control_map,
    );

    let verifier_policy = json_bytes(json!({
        "schema": "chio.transaction.verifier-policy.v1",
        "id": "enterprise-policy-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "required_claims": [
            CLAIM_DATA_GOVERNANCE_BOUND,
            CLAIM_EVIDENCE_EXPORT_DIGEST_BOUND,
            CLAIM_TELEMETRY_PROJECTION_BOUND,
            CLAIM_EXPORT_APPROVAL_BOUND,
            CLAIM_CONTROL_MAP_BOUND
        ],
        "omitted_claims": []
    }));
    let claim_set = json_bytes(json!({
        "schema": "chio.transaction.claim-set.v1",
        "id": "enterprise-claim-set-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "claims": [
            {
                "claim_id": CLAIM_DATA_GOVERNANCE_BOUND,
                "status": "verified",
                "required_evidence": ["data-governance-report.json"],
                "evidence_refs": ["data-governance-report.json"],
                "verifier_module": "chio-enterprise-export"
            }
        ]
    }));
    push_artifact(
        &mut artifacts,
        &mut graph_nodes,
        "verifier-policy",
        "enterprise-policy-valid",
        "chio.transaction.verifier-policy.v1",
        "verifier-policy.json",
        verifier_policy.clone(),
    );
    let claim_set_sha256 = chio_core_types::sha256_hex(&claim_set);
    push_artifact(
        &mut artifacts,
        &mut graph_nodes,
        "claim-set",
        "claim-set",
        "chio.transaction.claim-set.v1",
        "claim-set.json",
        claim_set,
    );

    let mut graph_edges = vec![
        json!({
            "from": "claim-set",
            "to": "enterprise-policy-valid",
            "predicate": "binds",
            "evidence_class": "digest-bound-reference"
        }),
        json!({
            "from": "data-governance-report",
            "to": "risk-comptroller-report",
            "predicate": "binds",
            "evidence_class": "digest-bound-reference"
        }),
        json!({
            "from": "telemetry-projection",
            "to": "risk-comptroller-report",
            "predicate": "projects-to",
            "evidence_class": "digest-bound-reference"
        }),
        json!({
            "from": "control-evidence-map",
            "to": "data-governance-report",
            "predicate": "reconciles",
            "evidence_class": "digest-bound-reference"
        }),
    ];
    if !matches!(case, EnterpriseCase::MissingApproval) {
        graph_edges.push(json!({
            "from": "evidence-export-bundle",
            "to": "approval-case",
            "predicate": "authorizes",
            "evidence_class": "chio-sidecar-proof"
        }));
    }
    if matches!(case, EnterpriseCase::RiskMarketSlashWithSanctionBridge) {
        graph_edges.push(json!({
            "from": "approval-case",
            "to": "jurisdiction-enterprise-valid",
            "predicate": "binds",
            "evidence_class": "chio-sidecar-proof"
        }));
    }
    normalize_graph_node_ids(&mut graph_nodes, &mut graph_edges);
    let evidence_graph = json_bytes(json!({
        "schema": "chio.transaction.evidence-graph.v1",
        "id": "enterprise-evidence-graph-valid",
        "issued_at": "2026-06-10T00:00:00Z",
        "nodes": graph_nodes,
        "edges": graph_edges
    }));

    let mut passport = passport;
    passport.evidence_graph_sha256 = chio_core_types::sha256_hex(&evidence_graph);
    passport.claim_set_sha256 = claim_set_sha256;
    passport.verifier_policy_sha256 = chio_core_types::sha256_hex(&verifier_policy);
    sign_transaction_passport(&mut passport);
    artifacts.insert(
        "transaction-passport-export.json".to_string(),
        passport_export,
    );

    EnterpriseExportBundle {
        passport,
        evidence_graph_bytes: evidence_graph,
        root_evidence_graph_bytes: None,
        verifier_policy_bytes: verifier_policy,
        artifacts,
        trusted_passport_signer_keys: vec![transaction_passport_keypair().public_key()],
        trusted_receipt_kernel_keys: vec![receipt_kernel_keypair().public_key()],
    }
}

#[test]
fn enterprise_export_rejects_tampered_transaction_passport_signature() {
    let mut bundle = enterprise_bundle(EnterpriseCase::Valid);
    bundle.passport.signature = placeholder_signature();

    let error = verify_enterprise_export(&bundle)
        .test_expect_err("enterprise verifier must reject a forged passport root");

    assert!(error
        .to_string()
        .contains("transaction passport signature invalid"));
}

#[test]
fn enterprise_export_refuses_retired_signed_evidence() {
    let bundle = enterprise_bundle(EnterpriseCase::Valid);

    let error = verify_enterprise_export(&bundle)
        .test_expect_err("an export bound to retired signed evidence must not verify");

    assert!(
        error.to_string().contains("is retired signed evidence (D2)"),
        "{error}"
    );
}

// #2054: the approval case and risk report signed paths are D2
// (f2-proof-bundles P1, core deleted-pending-removal list). The risk report
// refuses before any approval, data governance, telemetry, control map or
// risk portfolio check runs, so the case-specific tests for those retained
// checks were removed with the signed approval and risk signature tests. The
// profile disposition is held for B4. Every former case must still fail
// closed.
#[test]
fn no_enterprise_case_reaches_a_verified_report() {
    for case in [
        EnterpriseCase::Valid,
        EnterpriseCase::MissingApproval,
        EnterpriseCase::ExportDigestMismatch,
        EnterpriseCase::PassportExportPassportMismatch,
        EnterpriseCase::OverdisclosedPii,
        EnterpriseCase::DataGovernanceLegalHold,
        EnterpriseCase::DataGovernanceRegionNotAllowed,
        EnterpriseCase::DataGovernanceRetentionTooShort,
        EnterpriseCase::TelemetryDigestMismatch,
        EnterpriseCase::TelemetryPassportMismatch,
        EnterpriseCase::TelemetrySiemWithoutReceipt,
        EnterpriseCase::ControlMapMissingGate,
        EnterpriseCase::ControlMapWrongGateForClaim,
        EnterpriseCase::RiskMissingReserve,
        EnterpriseCase::RiskCoverageSubjectMismatch,
        EnterpriseCase::RiskDuplicateReserveReceiptId,
        EnterpriseCase::RiskDoubleConsumedReserve,
        EnterpriseCase::RiskMarketSlashFacilityReserve,
        EnterpriseCase::RiskMarketSlashWithSanctionBridge,
        EnterpriseCase::RiskMarketSlashMissingJurisdiction,
        EnterpriseCase::RiskOpenAppealReserveRelease,
        EnterpriseCase::RiskOpenAppealClaimPayout,
        EnterpriseCase::RiskOpenAppealWriteOff,
        EnterpriseCase::RiskReverseSlashWithoutPriorPenalty,
        EnterpriseCase::RiskReverseSlashExceedsPriorPenalty,
        EnterpriseCase::RiskReverseSlashNetReconciled,
        EnterpriseCase::RiskSettlementCounterpartyBound,
        EnterpriseCase::RiskPayoutMatchedLifecycle,
        EnterpriseCase::RiskSettlementCounterpartyMissing,
        EnterpriseCase::RiskSettlementCounterpartyMismatch,
        EnterpriseCase::RiskSettlementCounterpartyUnboundPayee,
        EnterpriseCase::RiskClaimOutsideCoverage,
        EnterpriseCase::RiskDuplicateCoveredClaimId,
        EnterpriseCase::RiskFacilityLifecycleMissingEvidence,
        EnterpriseCase::RiskFacilityLifecycleMissingAuthority,
        EnterpriseCase::RiskCapitalAllocatableWithoutLifecycle,
        EnterpriseCase::RiskClosedFacilityUnreconciledReserve,
        EnterpriseCase::RiskInsuranceCopyExceedsActuarialEvidence,
        EnterpriseCase::RiskExposureExceedsCapital,
        EnterpriseCase::RiskCapitalAdequacyBreach,
        EnterpriseCase::RiskPortfolioCapitalOverallocated,
        EnterpriseCase::RiskActuarialBacktestBreach,
    ] {
        assert!(
            verify_enterprise_export(&enterprise_bundle(case)).is_err(),
            "{case:?} must fail closed"
        );
    }
}

#[path = "enterprise_export/original_input.rs"]
mod original_boundary_tests;
