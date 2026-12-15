//! Receipt signing through the inline and channel paths.

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const CONTENT: &[u8] = br#"{"result":"boot-receipt"}"#;

fn params(content: &[u8]) -> TestResult<ReceiptParams<'static>> {
    Ok(ReceiptParams {
        request_id: Some("boot-receipt-request"),
        capability_id: "boot-receipt-capability",
        subject: None,
        tool_name: "read_file",
        server_id: "srv-a",
        decision: Decision::Allow,
        action: ToolCallAction::from_parameters(serde_json::json!({"path": "/allowed"}))?,
        content_hash: sha256_hex(CONTENT),
        canonical_content: content.to_vec(),
        metadata: None,
        timestamp: 1_800_000_000,
        trust_level: chio_core::receipt::kinds::TrustLevel::Mediated,
        tenant_id: None,
    })
}

fn original_signing_body(receipt: &ChioReceipt) -> TestResult<ChioReceiptBody> {
    let mut body = receipt.body();
    body.id = body
        .metadata
        .as_ref()
        .and_then(|metadata| {
            metadata.get(chio_core::receipt::signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY)
        })
        .and_then(serde_json::Value::as_str)
        .ok_or("receipt omitted original signing nonce")?
        .to_owned();
    Ok(body)
}

// ML-DSA signing is hedged, so the two paths agree on the signed body and
// signer while each signature is fresh.
#[test]
fn inline_and_channel_receipts_sign_the_same_body() -> TestResult {
    let kernel = make_kernel(make_config());
    let inline =
        kernel.build_and_sign_receipt(&kernel.authority_snapshot(), None, params(CONTENT)?)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let channel = runtime.block_on(
        kernel.sign_receipt_via_channel(original_signing_body(&inline)?, CONTENT.to_vec()),
    )?;
    assert!(canonical_json_bytes(&inline.body())? == canonical_json_bytes(&channel.body())?);
    assert!(inline.verify_signature(&kernel_receipt_key(&kernel))?);
    assert!(channel.verify_signature(&kernel_receipt_key(&kernel))?);
    runtime.block_on(kernel.shutdown());
    Ok(())
}

#[test]
fn boot_reconfiguration_preserves_channel_shutdown() -> TestResult {
    let kernel = make_kernel(make_config());
    let receipt =
        kernel.build_and_sign_receipt(&kernel.authority_snapshot(), None, params(CONTENT)?)?;
    let body = original_signing_body(&receipt)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(kernel.shutdown());
    let error = runtime
        .block_on(kernel.sign_receipt_via_channel(body, CONTENT.to_vec()))
        .err()
        .ok_or("boot configuration reopened a shut down signing queue")?;
    assert!(matches!(error, KernelError::Internal(reason) if reason.contains("shut down")));
    Ok(())
}
