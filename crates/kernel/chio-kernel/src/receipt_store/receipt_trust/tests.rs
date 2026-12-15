use super::*;

use std::sync::Arc;

use chio_core::crypto::{sha256_hex, Keypair, RoleSigner};
use chio_core::receipt::body::{ChioReceiptBody, CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA};
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::receipt::lineage::ChildRequestReceiptBody;
use chio_core::session::{OperationKind, OperationTerminalState, RequestId, SessionId};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn pin(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

fn signer(seed: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&[seed; 32])),
    )
}

fn enrollment(keys: &[PublicKey]) -> TestResult<TrustedKernelKeys> {
    let policy = DisjointRoleKeys::from_pins(
        keys.iter()
            .cloned()
            .map(|key| (AuthorityRole::Receipt, key)),
    )?;
    Ok(TrustedKernelKeys::new(keys.iter().cloned(), &policy)?)
}

fn action() -> TestResult<ToolCallAction> {
    Ok(ToolCallAction::from_parameters(
        serde_json::json!({"count": 1}),
    )?)
}

fn tool(seed: u8, action: ToolCallAction) -> TestResult<ChioReceipt> {
    let body = ChioReceiptBody {
        id: String::new(),
        timestamp: 24,
        capability_id: "cap".into(),
        tool_server: "tools".into(),
        tool_name: "count".into(),
        action,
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
        signer: pin(seed).id(),
        subject: None,
    };
    Ok(ChioReceipt::sign(body, &signer(seed))?)
}

fn child(seed: u8, id: &str) -> TestResult<ChildRequestReceipt> {
    let body = ChildRequestReceiptBody {
        id: id.into(),
        timestamp: 25,
        session_id: SessionId::new("session"),
        parent_request_id: RequestId::new("parent"),
        request_id: RequestId::new("child"),
        operation_kind: OperationKind::CreateMessage,
        terminal_state: OperationTerminalState::Completed,
        outcome_hash: sha256_hex(b"outcome"),
        policy_hash: sha256_hex(b"policy"),
        metadata: None,
        kernel_key: pin(seed),
    };
    Ok(ChildRequestReceipt::sign(body, &signer(seed))?)
}

#[test]
fn enrollment_refuses_empty_duplicate_missing_and_wrong_role_keys() -> TestResult {
    let receipt = pin(11);
    let checkpoint = pin(12);
    let policy = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, receipt.clone()),
        (AuthorityRole::Checkpoint, checkpoint.clone()),
    ])?;
    assert_eq!(
        TrustedKernelKeys::new([], &policy),
        Err(ReceiptTrustError::TrustedKernelSetEmpty)
    );
    assert_eq!(
        TrustedKernelKeys::new([receipt.clone(), receipt.clone()], &policy),
        Err(ReceiptTrustError::DuplicateKernelKey)
    );
    for key in [checkpoint, pin(13)] {
        assert_eq!(
            TrustedKernelKeys::new([receipt.clone(), key], &policy),
            Err(ReceiptTrustError::InvalidKernelEnrollment)
        );
    }
    Ok(())
}

#[test]
fn only_explicit_receipt_pins_are_resolved_in_stable_id_order() -> TestResult {
    let first = pin(14);
    let second = pin(15);
    let unselected = pin(16);
    let policy = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, first.clone()),
        (AuthorityRole::Receipt, second.clone()),
        (AuthorityRole::Receipt, unselected.clone()),
    ])?;
    let trusted = TrustedKernelKeys::new([second.clone(), first.clone()], &policy)?;
    let mut expected = [first, second];
    expected.sort_by_key(PublicKey::id);
    assert_eq!(
        trusted.keys().collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>()
    );
    let ids = expected.each_ref().map(PublicKey::id);
    assert_eq!(trusted.ids().copied().collect::<Vec<_>>(), ids);
    assert_eq!(
        trusted.id_json_array(),
        serde_json::to_string(&ids.map(|id| id.to_hex()))?
    );
    assert!(trusted
        .resolve(AuthorityRole::Receipt, &unselected.id())
        .is_none());
    for role in AuthorityRole::ALL {
        for key in &expected {
            let actual = trusted.resolve(role, &key.id());
            assert_eq!(
                actual.as_ref().map(PublicKey::as_bytes),
                (role == AuthorityRole::Receipt).then(|| key.as_bytes())
            );
        }
    }
    Ok(())
}

#[test]
fn a_wrong_schema_cannot_select_an_enrolled_receipt_key() -> TestResult {
    let trusted = enrollment(&[pin(24)])?;
    assert_eq!(
        trusted.receipt_key("chio.capability.v1", &pin(24).id(), "receipt"),
        Err(ReceiptTrustError::WrongReceiptPurpose {
            receipt_id: "receipt".into(),
        })
    );
    Ok(())
}

#[test]
fn a_sibling_receipt_signature_cannot_authorize_another_purpose() -> TestResult {
    let trusted = enrollment(&[pin(25)])?;
    let mut tool = tool(25, action()?)?;
    let mut nested = child(25, "child")?;
    std::mem::swap(&mut tool.signature, &mut nested.signature);
    assert_eq!(
        trusted.verify_tool_receipt(&tool),
        Err(ReceiptTrustError::InvalidSignature {
            receipt_id: tool.id,
        })
    );
    assert_eq!(
        trusted.verify_child_receipt(&nested),
        Err(ReceiptTrustError::InvalidSignature {
            receipt_id: nested.id,
        })
    );
    Ok(())
}

#[test]
fn a_matching_index_cannot_authorize_a_modified_body_for_a_signed_artifact() -> TestResult {
    let trusted = enrollment(&[pin(26)])?;
    let mut receipt = tool(26, action()?)?;
    let original_id = receipt.id.clone();
    receipt.capability_id = "different-capability".into();
    let checked = trusted.verify_stored_tool_receipt(&receipt, &original_id, &pin(26).id());
    assert_eq!(
        checked.map_err(ReceiptTrustError::in_signed_artifact),
        Err(ReceiptTrustError::UnverifiedReceiptInSignedArtifact {
            receipt_id: original_id,
        })
    );
    assert_eq!(
        ReceiptTrustError::TrustedKernelSetEmpty.in_signed_artifact(),
        ReceiptTrustError::TrustedKernelSetEmpty
    );
    Ok(())
}

#[test]
fn valid_signatures_stop_counting_when_the_enrolled_kernel_is_removed() -> TestResult {
    let current = enrollment(&[pin(17), pin(18)])?;
    let rotated = enrollment(&[pin(18)])?;
    let receipt = tool(17, action()?)?;
    let nested = child(17, "child-id")?;
    current.verify_tool_receipt(&receipt)?;
    current.verify_child_receipt(&nested)?;
    assert_eq!(
        rotated.verify_tool_receipt(&receipt),
        Err(ReceiptTrustError::UnenrolledKernelKey {
            receipt_id: receipt.id
        })
    );
    assert_eq!(
        rotated.verify_child_receipt(&nested),
        Err(ReceiptTrustError::UnenrolledKernelKey {
            receipt_id: nested.id
        })
    );
    Ok(())
}

#[test]
fn a_valid_signature_cannot_cover_an_inconsistent_action_hash() -> TestResult {
    let key = pin(19);
    let trusted = enrollment(std::slice::from_ref(&key))?;
    let mut mismatched = action()?;
    mismatched.parameters = serde_json::json!({"count": 2});
    let receipt = tool(19, mismatched)?;
    // The signature is valid, but it binds parameter_hash, not the parameters,
    // so receipt verification itself refuses the inconsistent action.
    assert!(matches!(
        receipt.verify_signature(&key),
        Err(chio_core::Error::ReceiptParameterHashMismatch)
    ));
    assert_eq!(
        trusted.verify_tool_receipt(&receipt),
        Err(ReceiptTrustError::InvalidActionHash {
            receipt_id: receipt.id
        })
    );
    Ok(())
}

#[test]
fn stored_tool_requires_its_own_row_id_signer_and_signature() -> TestResult {
    let (selected, other) = (pin(20).id(), pin(21).id());
    let trusted = enrollment(&[pin(20), pin(21)])?;
    let mut receipt = tool(20, action()?)?;
    let row_id = receipt.id.clone();
    trusted.verify_stored_tool_receipt(&receipt, &row_id, &selected)?;
    for wrong_id in ["", "other"] {
        assert_eq!(
            trusted.verify_stored_tool_receipt(&receipt, wrong_id, &selected),
            Err(ReceiptTrustError::StoredReceiptIdMismatch {
                receipt_id: row_id.clone()
            })
        );
    }
    assert_eq!(
        trusted.verify_stored_tool_receipt(&receipt, &row_id, &other),
        Err(ReceiptTrustError::IndexedSignerMismatch {
            receipt_id: row_id.clone()
        })
    );
    receipt.signature = tool(21, action()?)?.signature;
    assert_eq!(
        trusted.verify_stored_tool_receipt(&receipt, &row_id, &selected),
        Err(ReceiptTrustError::InvalidSignature { receipt_id: row_id })
    );
    Ok(())
}

#[test]
fn child_requires_complete_row_identity_and_signature_even_for_two_enrolled_keys() -> TestResult {
    let trusted = enrollment(&[pin(22), pin(23)])?;
    let (selected, other) = (pin(22).id(), pin(23).id());
    let mut receipt = child(22, "nested")?;
    trusted.verify_stored_child_receipt(&receipt, "nested", &selected)?;
    assert_eq!(
        trusted.verify_stored_child_receipt(&receipt, "another", &selected),
        Err(ReceiptTrustError::StoredReceiptIdMismatch {
            receipt_id: "nested".into()
        })
    );
    assert_eq!(
        trusted.verify_stored_child_receipt(&receipt, "nested", &other),
        Err(ReceiptTrustError::IndexedSignerMismatch {
            receipt_id: "nested".into()
        })
    );
    receipt.kernel_key = pin(23);
    assert_eq!(
        trusted.verify_stored_child_receipt(&receipt, "nested", &other),
        Err(ReceiptTrustError::InvalidSignature {
            receipt_id: "nested".into()
        })
    );
    let empty = child(22, "")?;
    assert_eq!(
        trusted.verify_stored_child_receipt(&empty, "", &selected),
        Err(ReceiptTrustError::StoredReceiptIdMismatch {
            receipt_id: String::new()
        })
    );
    Ok(())
}

fn pool_signer(seed: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::FindingPool,
        Arc::new(Keypair::from_seed(&[seed; 32])),
    )
}

/// A finding-pool mutation receipt over the same body shape as [`tool`].
fn pool_mutation(seed: u8) -> TestResult<ChioReceipt> {
    let mut body = tool(seed, action()?)?.body();
    body.id = String::new();
    body.tool_server = chio_core::receipt::body::CHIO_KERNEL_TOOL_SERVER.to_owned();
    body.tool_name = chio_core::receipt::body::FINDING_POOL_MUTATION_TOOL_NAME.to_owned();
    let handle = chio_core_types::receipt::signing::ReceiptSigningHandle::from_content_preimage(
        b"content".to_vec(),
    );
    Ok(ChioReceipt::sign_with_handle(
        body,
        &pool_signer(seed),
        handle,
    )?)
}

/// Receipt keys `receipt` and FindingPool keys `pool`, enrolled disjointly.
fn role_enrollment(receipt: &[PublicKey], pool: &[PublicKey]) -> TestResult<TrustedKernelKeys> {
    let policy = DisjointRoleKeys::from_pins(
        receipt
            .iter()
            .cloned()
            .map(|key| (AuthorityRole::Receipt, key))
            .chain(
                pool.iter()
                    .cloned()
                    .map(|key| (AuthorityRole::FindingPool, key)),
            ),
    )?;
    Ok(
        TrustedKernelKeys::new(receipt.iter().cloned(), &policy)?.with_role(
            AuthorityRole::FindingPool,
            pool.iter().cloned(),
            &policy,
        )?,
    )
}

#[test]
fn pool_receipt_verifies_only_under_a_finding_pool_pin() -> TestResult {
    let receipt = pool_mutation(41)?;
    let trusted = role_enrollment(&[pin(40)], &[pin(41)])?;
    trusted.verify_receipt(CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA, &receipt)?;
    trusted.verify_stored_receipt(
        CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA,
        &receipt,
        &receipt.id,
        &pin(41).id(),
    )?;

    // The same key pinned for the Receipt role verifies no pool receipt.
    let receipt_only = enrollment(&[pin(41)])?;
    assert_eq!(
        receipt_only.verify_receipt(CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA, &receipt),
        Err(ReceiptTrustError::WrongReceiptPurpose {
            receipt_id: receipt.id.clone()
        })
    );
    assert_eq!(
        receipt_only.verify_tool_receipt(&receipt),
        Err(ReceiptTrustError::InvalidSignature {
            receipt_id: receipt.id.clone()
        })
    );
    Ok(())
}

#[test]
fn tool_receipt_verifies_only_under_a_receipt_pin() -> TestResult {
    let receipt = tool(42, action()?)?;
    role_enrollment(&[pin(42)], &[pin(43)])?.verify_tool_receipt(&receipt)?;

    // The same key pinned for the FindingPool role verifies no tool receipt.
    let pool_only = role_enrollment(&[pin(44)], &[pin(42)])?;
    assert_eq!(
        pool_only.verify_tool_receipt(&receipt),
        Err(ReceiptTrustError::UnenrolledKernelKey {
            receipt_id: receipt.id.clone()
        })
    );
    assert_eq!(
        pool_only.verify_receipt(CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA, &receipt),
        Err(ReceiptTrustError::InvalidSignature {
            receipt_id: receipt.id.clone()
        })
    );
    Ok(())
}

#[test]
fn a_role_is_selected_once_and_a_key_belongs_to_one_role() -> TestResult {
    let policy = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, pin(45)),
        (AuthorityRole::FindingPool, pin(46)),
    ])?;
    let trusted = TrustedKernelKeys::new([pin(45)], &policy)?;
    assert_eq!(
        trusted
            .clone()
            .with_role(AuthorityRole::Receipt, [pin(45)], &policy),
        Err(ReceiptTrustError::DuplicateKernelKey)
    );
    assert_eq!(
        trusted
            .clone()
            .with_role(AuthorityRole::FindingPool, [pin(45)], &policy),
        Err(ReceiptTrustError::InvalidKernelEnrollment)
    );
    let both = trusted.with_role(AuthorityRole::FindingPool, [pin(46)], &policy)?;
    assert_eq!(
        both.resolve(AuthorityRole::FindingPool, &pin(46).id()),
        Some(pin(46))
    );
    assert_eq!(both.resolve(AuthorityRole::Receipt, &pin(46).id()), None);
    Ok(())
}
