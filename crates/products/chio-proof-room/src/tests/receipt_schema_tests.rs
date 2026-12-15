use crate::{input, validate_json_artifact_schema, ProofRoomError, CHIO_RECEIPT_SCHEMA};

const ANCHOR_PROOF_BUNDLE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../fixtures/proof-room/public-settlement/valid-offline-finality/anchor-proof-bundle.json"
));

/// The closed receipt the shipped settlement anchor proof carries.
fn receipt() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let bundle: serde_json::Value = serde_json::from_slice(ANCHOR_PROOF_BUNDLE)?;
    let receipt = bundle
        .pointer("/primary_proof/receipt")
        .ok_or("anchor proof bundle has no receipt")?;
    Ok(serde_json::to_vec(receipt)?)
}

fn assert_receipt_shape_refusal(bytes: &[u8]) {
    let Err(ProofRoomError::Validation(message)) =
        validate_json_artifact_schema(bytes, CHIO_RECEIPT_SCHEMA, "receipt")
    else {
        panic!("expected receipt schema validation refusal");
    };
    assert_eq!(
        message,
        "proof-room.schema-violation: receipt is not a chio.receipt.v1 receipt"
    );
}

#[test]
fn closed_receipt_without_schema_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    validate_json_artifact_schema(&receipt()?, CHIO_RECEIPT_SCHEMA, "receipt")?;
    Ok(())
}

#[test]
fn advertised_receipt_schema_alone_is_refused() {
    assert_receipt_shape_refusal(br#"{"schema":"chio.receipt.v1"}"#);
}

#[test]
fn closed_receipt_with_schema_member_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let mut value: serde_json::Value = input::decode(&receipt()?)?;
    value["schema"] = serde_json::json!(CHIO_RECEIPT_SCHEMA);
    assert_receipt_shape_refusal(&serde_json::to_vec(&value)?);
    Ok(())
}

#[test]
fn schemaless_non_receipt_is_refused() {
    assert_receipt_shape_refusal(br#"{"id":"not-a-receipt"}"#);
}

#[test]
fn other_artifact_schema_still_requires_an_exact_match() -> Result<(), ProofRoomError> {
    let bytes = br#"{"schema":"chio.example.v1"}"#;
    validate_json_artifact_schema(bytes, "chio.example.v1", "other")?;
    let Err(ProofRoomError::Validation(message)) =
        validate_json_artifact_schema(bytes, "chio.different.v1", "other")
    else {
        panic!("expected schema mismatch");
    };
    assert_eq!(
        message,
        "proof-room.schema-mismatch: other expected chio.different.v1 got chio.example.v1"
    );
    Ok(())
}

#[test]
fn receipt_with_duplicate_parameter_member_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = receipt()?;
    let text = std::str::from_utf8(&receipt)?;
    let bytes = text.replacen(
        r#""parameters":{"#,
        r#""parameters":{"order_id":"forged","#,
        1,
    );
    let error = validate_json_artifact_schema(bytes.as_bytes(), CHIO_RECEIPT_SCHEMA, "receipt")
        .err()
        .ok_or("duplicate receipt parameter was accepted")?;
    assert!(matches!(
        error,
        ProofRoomError::Input(chio_core_types::canonical::UntrustedJsonError::SignedInput(
            _
        ))
    ));
    Ok(())
}
