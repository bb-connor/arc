//! Receipt admission and stored-receipt consumers pin the enrolled kernel set.

use super::*;
use chio_core::receipt::body::ChioReceiptBody;
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_test_support::prelude::*;

/// The kernel key every control-plane test fixture enrolls.
pub(crate) fn test_kernel_keypair() -> Keypair {
    Keypair::from_seed(&[0x4b; 32])
}

/// The enrolled set for control-plane test configurations.
pub(crate) fn test_trusted_kernel_keys() -> Option<TrustedKernelKeys> {
    Some(TrustedKernelKeys::single(
        test_kernel_keypair().public_key(),
    ))
}

pub(crate) fn signed_tool_receipt(id: &str, timestamp: u64, keypair: &Keypair) -> ChioReceipt {
    ChioReceipt::sign(
        ChioReceiptBody {
            id: id.to_string(),
            timestamp,
            capability_id: format!("cap-{id}"),
            tool_server: "admission-server".to_string(),
            tool_name: "admission-tool".to_string(),
            action: ToolCallAction::from_parameters(json!({ "receipt": id })).test_unwrap(),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: format!("content-{id}"),
            policy_hash: "policy-admission".to_string(),
            evidence: Vec::new(),
            metadata: None,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            kernel_key: keypair.public_key(),
            bbs_projection_version: None,
        },
        keypair,
    )
    .test_unwrap()
}

#[test]
fn trusted_kernel_key_flags_parse_without_implicit_members() {
    let enrolled = test_kernel_keypair().public_key();
    let parsed = parse_trusted_kernel_keys(&[enrolled.to_hex()])
        .test_unwrap()
        .test_unwrap();
    assert_eq!(parsed.keys().collect::<Vec<_>>(), vec![&enrolled]);
    assert!(parse_trusted_kernel_keys(&[]).test_unwrap().is_none());
    assert!(parse_trusted_kernel_keys(&["not-a-key".to_string()]).is_err());
}

#[test]
fn local_report_without_a_trusted_kernel_key_is_refused() {
    let error = require_trusted_kernel_keys(&[]).test_unwrap_err();
    assert!(error.to_string().contains(LOCAL_READ_REQUIRES_KERNEL_KEYS));
}

#[test]
fn unenrolled_receipt_refusal_is_a_fixed_forbidden_body() {
    let unenrolled = Keypair::from_seed(&[0x4c; 32]);
    let receipt = signed_tool_receipt("rcpt-unenrolled", 1, &unenrolled);
    let set = TrustedKernelKeys::single(test_kernel_keypair().public_key());
    let error = set.verify_tool_receipt(&receipt).test_unwrap_err();
    let response = admission_refusal(&error);
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        receipt_trust_http_error(ReceiptTrustError::TrustedKernelSetEmpty).status,
        StatusCode::CONFLICT
    );
}

/// The underwriting policy input is one of the consumers the direct-insert
/// rule covers: a receipt stored under an unenrolled key never reaches it.
#[test]
fn receipt_inserted_directly_under_an_unenrolled_key_is_absent_from_underwriting_input() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let store = SqliteReceiptStore::open(directory.path().join("receipts.sqlite3")).test_unwrap();
    let enrolled = test_kernel_keypair();
    let unenrolled = Keypair::from_seed(&[0x4e; 32]);
    store
        .append_chio_receipt(&signed_tool_receipt("rcpt-enrolled", 1, &enrolled))
        .test_unwrap();
    // Straight into the store: no route, no admission check.
    store
        .append_chio_receipt(&signed_tool_receipt("rcpt-unenrolled", 2, &unenrolled))
        .test_unwrap();
    let query = UnderwritingPolicyInputQuery {
        tool_server: Some("admission-server".to_string()),
        ..UnderwritingPolicyInputQuery::default()
    };

    let trusted = TrustedKernelKeys::single(enrolled.public_key());
    let input = build_underwriting_policy_input(
        &store,
        None,
        None,
        &query,
        chio_kernel::ReceiptReadContext::local_operator_admin_all(),
        &trusted,
    )
    .test_unwrap();
    assert_eq!(input.receipts.matching_receipts, 1);

    let both =
        TrustedKernelKeys::new([enrolled.public_key(), unenrolled.public_key()]).test_unwrap();
    let input = build_underwriting_policy_input(
        &store,
        None,
        None,
        &query,
        chio_kernel::ReceiptReadContext::local_operator_admin_all(),
        &both,
    )
    .test_unwrap();
    assert_eq!(input.receipts.matching_receipts, 2);
}
