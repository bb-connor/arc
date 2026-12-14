use chio_core::receipt::{
    body::ChioReceiptBody, decision::ToolCallAction, metadata::DELIVERY_CONTRACT_SCHEMA,
};

use super::*;

pub(super) fn digest_denial_receipt(
    reason: &str,
    guard: &str,
) -> Result<ChioReceipt, AdmissionOperationError> {
    let keypair = Keypair::generate();
    let public = keypair.public_key();
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair));
    let action = ToolCallAction::from_parameters(serde_json::json!({}))
        .map_err(|error| AdmissionOperationError::CanonicalJson(error.to_string()))?;
    let receipt = ChioReceipt::sign(
        ChioReceiptBody {
            id: "remote-denied-receipt".to_owned(),
            timestamp: 1,
            capability_id: "capability-1".to_owned(),
            tool_server: "server-1".to_owned(),
            tool_name: "tool-1".to_owned(),
            action,
            decision: Some(Decision::Deny {
                reason: reason.to_owned(),
                guard: guard.to_owned(),
            }),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: OBSERVED_DELIVERY_DIGEST.to_owned(),
            policy_hash: EXPECTED_DELIVERY_DIGEST.to_owned(),
            evidence: Vec::new(),
            metadata: Some(serde_json::json!({
                DELIVERY_CONTRACT_METADATA_KEY: DeliveryContract {
                    schema: DELIVERY_CONTRACT_SCHEMA.to_owned(),
                    expected_digest: EXPECTED_DELIVERY_DIGEST.to_owned(),
                    observed_digest: OBSERVED_DELIVERY_DIGEST.to_owned(),
                    result: DeliveryResult::Mismatched,
                }
            })),
            trust_level: Default::default(),
            tenant_id: None,
            signer: public.id(),
            subject: None,
        },
        &signer,
    )
    .map_err(|error| AdmissionOperationError::CanonicalJson(error.to_string()))?;
    if !receipt
        .verify_signature(&public)
        .map_err(|_| AdmissionOperationError::TerminalProjectionBindingMismatch)?
    {
        return Err(AdmissionOperationError::TerminalProjectionBindingMismatch);
    }
    Ok(receipt)
}
