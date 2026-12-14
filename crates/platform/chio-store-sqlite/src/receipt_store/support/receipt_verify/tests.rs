use super::{
    decode_indexed_chio_receipt, decode_verified_child_receipt, decode_verified_chio_receipt,
    ensure_child_receipt_verified, ensure_chio_receipt_verified, receipt_signature_verifications,
    ChildRequestReceipt, ChioReceipt, ReceiptStoreError,
};
use std::sync::Arc;

use chio_core::canonical::UntrustedJsonError;
use chio_core::crypto::{
    canonical_json_bytes, sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, PublicKey,
    RoleSigner,
};
use chio_core::receipt::body::ChioReceiptBody;
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::receipt::lineage::ChildRequestReceiptBody;
use chio_core::session::{OperationKind, OperationTerminalState, RequestId, SessionId};
use chio_kernel::receipt_store::{ReceiptTrustError, TrustedKernelKeys};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FIRST: &[u8; 32] = b"chio.a8ab.store.receipt.input.v1";
const SECOND: &[u8; 32] = b"chio.a8ab.store.receipt.other.v1";

fn pin(seed: &[u8; 32]) -> PublicKey {
    Keypair::from_seed(seed).public_key()
}

fn enrollment(selected: &[&[u8; 32]]) -> TestResult<TrustedKernelKeys> {
    let roles = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, pin(FIRST)),
        (AuthorityRole::Receipt, pin(SECOND)),
    ])?;
    Ok(TrustedKernelKeys::new(
        selected.iter().copied().map(pin),
        &roles,
    )?)
}

fn signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::from_seed(FIRST)))
}

fn tool() -> TestResult<ChioReceipt> {
    let body = ChioReceiptBody {
        id: String::new(),
        timestamp: 9,
        capability_id: "capability".into(),
        tool_server: "counter".into(),
        tool_name: "read".into(),
        action: ToolCallAction::from_parameters(serde_json::json!({"count": u64::MAX}))?,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: sha256_hex(b"content"),
        policy_hash: sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata: None,
        trust_level: Default::default(),
        tenant_id: None,
        signer: pin(FIRST).id(),
        subject: None,
    };
    Ok(ChioReceipt::sign(body, &signer())?)
}

fn child() -> TestResult<ChildRequestReceipt> {
    let body = ChildRequestReceiptBody {
        id: "nested".into(),
        timestamp: 10,
        session_id: SessionId::new("session"),
        parent_request_id: RequestId::new("parent"),
        request_id: RequestId::new("child"),
        operation_kind: OperationKind::CreateMessage,
        terminal_state: OperationTerminalState::Completed,
        outcome_hash: sha256_hex(b"outcome"),
        policy_hash: sha256_hex(b"policy"),
        metadata: None,
        kernel_key: pin(FIRST),
    };
    Ok(ChildRequestReceipt::sign(body, &signer())?)
}

fn assert_trust_refusal<T>(outcome: Result<T, ReceiptStoreError>, expected: ReceiptTrustError) {
    match outcome {
        Err(ReceiptStoreError::ReceiptTrust(actual)) => assert_eq!(actual, expected),
        Err(other) => panic!("wrong refusal: {other}"),
        Ok(_) => panic!("expected {expected}"),
    }
}

#[test]
fn indexed_read_preserves_full_width_parameters_and_checks_the_signature_once() -> TestResult {
    let trusted = enrollment(&[FIRST])?;
    let index = pin(FIRST).id().to_hex();
    let original = tool()?;
    let row_id = original.id.clone();
    for raw in [
        serde_json::to_string(&original)?,
        serde_json::to_string_pretty(&original)?,
        String::from_utf8(canonical_json_bytes(&original)?)?,
    ] {
        let before = receipt_signature_verifications();
        let verified =
            decode_indexed_chio_receipt(&raw, "tool", Some(9), &row_id, &index, &trusted)?;
        assert_eq!(receipt_signature_verifications() - before, 1);
        assert_eq!(verified.id, row_id);
        assert_eq!(
            verified
                .action
                .parameters
                .get("count")
                .and_then(serde_json::Value::as_u64),
            Some(u64::MAX)
        );
        assert_eq!(verified.signature.as_bytes(), original.signature.as_bytes());
    }
    Ok(())
}

#[test]
fn selection_removal_refuses_tool_and_child_at_write_and_read() -> TestResult {
    let enrolled = enrollment(&[FIRST, SECOND])?;
    let removed = enrollment(&[SECOND])?;
    let tool = tool()?;
    let child = child()?;
    let raw_tool = serde_json::to_string(&tool)?;
    let raw_child = serde_json::to_string(&child)?;
    let before = receipt_signature_verifications();
    ensure_chio_receipt_verified(&tool, &enrolled)?;
    ensure_child_receipt_verified(&child, &enrolled)?;
    decode_verified_chio_receipt(&raw_tool, "tool", Some(9), &enrolled)?;
    decode_verified_child_receipt(&raw_child, "child", Some(10), &enrolled)?;
    assert_eq!(receipt_signature_verifications() - before, 4);

    let missing = |id: &str| ReceiptTrustError::UnenrolledKernelKey {
        receipt_id: id.into(),
    };
    assert_trust_refusal(
        ensure_chio_receipt_verified(&tool, &removed),
        missing(&tool.id),
    );
    assert_trust_refusal(
        ensure_child_receipt_verified(&child, &removed),
        missing(&child.id),
    );
    assert_trust_refusal(
        decode_verified_chio_receipt(&raw_tool, "tool", Some(9), &removed),
        missing(&tool.id),
    );
    assert_trust_refusal(
        decode_verified_child_receipt(&raw_child, "child", Some(10), &removed),
        missing(&child.id),
    );
    assert_trust_refusal(
        decode_indexed_chio_receipt(
            &raw_tool,
            "tool",
            Some(9),
            &tool.id,
            &pin(FIRST).id().to_hex(),
            &removed,
        ),
        missing(&tool.id),
    );
    assert_eq!(receipt_signature_verifications() - before, 4);
    Ok(())
}

#[test]
fn indexed_read_rejects_wrong_row_or_noncanonical_or_swapped_signer_before_verification(
) -> TestResult {
    let trusted = enrollment(&[FIRST, SECOND])?;
    let index = pin(FIRST).id().to_hex();
    let tool = tool()?;
    let raw = serde_json::to_string(&tool)?;
    let before = receipt_signature_verifications();
    for invalid in [
        String::new(),
        index.to_uppercase(),
        format!(" {index}"),
        format!("0x{index}"),
        "a".repeat(63),
        "a".repeat(65),
        "z".repeat(64),
        pin(SECOND).id().to_hex(),
    ] {
        assert_trust_refusal(
            decode_indexed_chio_receipt(&raw, "tool", None, &tool.id, &invalid, &trusted),
            ReceiptTrustError::IndexedSignerMismatch {
                receipt_id: tool.id.clone(),
            },
        );
    }
    for wrong in ["", "different-row"] {
        assert_trust_refusal(
            decode_indexed_chio_receipt(&raw, "tool", None, wrong, &index, &trusted),
            ReceiptTrustError::StoredReceiptIdMismatch {
                receipt_id: tool.id.clone(),
            },
        );
    }
    assert_eq!(receipt_signature_verifications(), before);
    Ok(())
}

#[test]
fn matching_row_and_enrollment_cannot_cover_a_modified_signed_body() -> TestResult {
    let trusted = enrollment(&[FIRST])?;
    let mut tool = tool()?;
    let mut child = child()?;
    tool.tool_name = "substituted".into();
    child.outcome_hash = sha256_hex(b"changed");
    let before = receipt_signature_verifications();
    assert_trust_refusal(
        decode_indexed_chio_receipt(
            &serde_json::to_string(&tool)?,
            "tool",
            Some(9),
            &tool.id,
            &pin(FIRST).id().to_hex(),
            &trusted,
        ),
        ReceiptTrustError::InvalidSignature {
            receipt_id: tool.id,
        },
    );
    assert_trust_refusal(
        decode_verified_child_receipt(&serde_json::to_string(&child)?, "child", Some(10), &trusted),
        ReceiptTrustError::InvalidSignature {
            receipt_id: child.id,
        },
    );
    assert_eq!(receipt_signature_verifications() - before, 2);
    Ok(())
}

#[test]
fn a_valid_signature_does_not_excuse_a_bad_action_hash() -> TestResult {
    let trusted = enrollment(&[FIRST])?;
    let mut body = tool()?.body();
    body.action.parameters = serde_json::json!({"count":1});
    let signed = ChioReceipt::sign(body, &signer())?;
    assert!(signed.verify_signature(&pin(FIRST))?);
    let before = receipt_signature_verifications();
    assert_trust_refusal(
        ensure_chio_receipt_verified(&signed, &trusted),
        ReceiptTrustError::InvalidActionHash {
            receipt_id: signed.id,
        },
    );
    assert_eq!(receipt_signature_verifications() - before, 1);
    Ok(())
}

#[test]
fn duplicate_fields_and_lossy_numbers_fail_before_signature_checks() -> TestResult {
    let trusted = enrollment(&[FIRST])?;
    let tool = tool()?;
    let raw = serde_json::to_string(&tool)?;
    let before = receipt_signature_verifications();
    for malformed in [
        raw.replacen('{', r#"{"id":"shadow","#, 1),
        raw.replace(r#""count":"#, r#""count":0,"count":"#),
        raw.replace(&u64::MAX.to_string(), "18446744073709551616"),
    ] {
        assert_ne!(raw, malformed);
        assert!(matches!(
            decode_indexed_chio_receipt(&malformed, "tool", Some(9), &tool.id, &pin(FIRST).id().to_hex(), &trusted),
            Err(ReceiptStoreError::UntrustedInput(error)) if matches!(error.as_ref(), UntrustedJsonError::SignedInput(_))
        ));
    }
    assert_eq!(receipt_signature_verifications(), before);
    Ok(())
}

#[test]
fn unknown_fields_and_missing_signer_keep_row_context() -> TestResult {
    let trusted = enrollment(&[FIRST])?;
    let tool = tool()?;
    let raw = serde_json::to_string(&tool)?;
    let child_json = serde_json::to_string(&child()?)?;
    let mut missing = serde_json::to_value(&tool)?;
    let fields = missing
        .as_object_mut()
        .ok_or("expected tool receipt object")?;
    assert!(fields.remove("signer").is_some());
    let before = receipt_signature_verifications();
    for malformed in [
        raw.replacen('{', r#"{"extra":true,"#, 1),
        serde_json::to_string(&missing)?,
    ] {
        let expected = format!("tool seq 9 receipt {} failed to decode", tool.id);
        assert!(matches!(
            decode_verified_chio_receipt(&malformed, "tool", Some(9), &trusted),
            Err(ReceiptStoreError::Conflict(reason)) if reason.contains(&expected)
        ));
        let indexed = decode_indexed_chio_receipt(
            &malformed,
            "tool",
            Some(9),
            &tool.id,
            &pin(FIRST).id().to_hex(),
            &trusted,
        );
        assert!(
            matches!(indexed, Err(ReceiptStoreError::Conflict(reason)) if reason.contains(&expected))
        );
    }
    let child_json = child_json.replacen('{', r#"{"extra":true,"#, 1);
    assert!(
        matches!(decode_verified_child_receipt(&child_json, "child", Some(10), &trusted),
            Err(ReceiptStoreError::Conflict(reason)) if reason.contains("child seq 10 receipt nested failed to decode")
        )
    );
    assert_eq!(receipt_signature_verifications(), before);
    Ok(())
}

#[test]
fn a_positional_child_record_is_not_a_signed_json_object() -> TestResult {
    let trusted = enrollment(&[FIRST])?;
    let child = child()?;
    let raw = serde_json::to_string(&serde_json::json!([
        child.id,
        child.timestamp,
        child.session_id,
        child.parent_request_id,
        child.request_id,
        child.operation_kind,
        child.terminal_state,
        child.outcome_hash,
        child.policy_hash,
        child.metadata,
        child.kernel_key,
        child.signature,
    ]))?;
    let before = receipt_signature_verifications();
    assert!(matches!(
        decode_verified_child_receipt(&raw, "child", Some(10), &trusted),
        Err(ReceiptStoreError::Conflict(reason)) if reason.contains("child seq 10 failed to decode: expected a receipt object")
    ));
    assert_eq!(receipt_signature_verifications(), before);
    Ok(())
}
