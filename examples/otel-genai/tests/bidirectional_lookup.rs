use std::error::Error;
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_core::receipt::body::ChioReceipt;
use chio_core::receipt::kinds::{BoundaryClass, ObservationOutcome, ReceiptKind};
use chio_kernel::otel::{
    ATTR_CHIO_RECEIPT_ID, ATTR_GEN_AI_SYSTEM, ATTR_GEN_AI_TOOL_CALL_ID, ATTR_GEN_AI_TOOL_NAME,
};

mod support;

use support::{
    build_lookup_indexes, demo_trust, export_demo_span, CAPABILITY_ID, POLICY_HASH,
    SOURCE_RECEIPT_ID, SPAN_ID, TENANT_ID, TOOL_NAME, TOOL_SERVER, TRACE_ID,
};

#[test]
fn receipt_id_and_span_id_lookup_is_bidirectional() -> Result<(), Box<dyn Error>> {
    let key = Arc::new(Keypair::generate());
    let pin = key.public_key();
    let (enrolled, decisions) = demo_trust([pin.clone()])?;
    let export = export_demo_span(key, &pin, &enrolled, decisions)?;
    assert_eq!(export.summary.accepted_spans, 1);
    assert_eq!(export.summary.appended_receipts, 1);

    let receipt = export
        .receipts
        .first()
        .ok_or_else(|| std::io::Error::other("missing exported receipt"))?;
    assert_eq!(receipt.id.len(), 64);
    assert!(receipt
        .id
        .chars()
        .all(|value| matches!(value, '0'..='9' | 'a'..='f')));
    assert_ne!(receipt.id, SOURCE_RECEIPT_ID);
    assert_eq!(receipt.capability_id, CAPABILITY_ID);
    assert_eq!(receipt.tool_server, TOOL_SERVER);
    assert_eq!(receipt.tool_name, TOOL_NAME);
    assert_eq!(receipt.tenant_id.as_deref(), Some(TENANT_ID));
    assert_eq!(receipt.policy_hash, POLICY_HASH);
    assert_eq!(receipt.signer, pin.id());
    assert!(receipt.verify_signature(&pin)?);
    assert!(receipt.action.verify_hash()?);
    assert_eq!(receipt.receipt_kind, ReceiptKind::TraceObservation);
    assert_eq!(receipt.boundary_class, BoundaryClass::DetectOnly);
    assert_eq!(
        receipt.observation_outcome,
        Some(ObservationOutcome::Observed)
    );
    assert!(receipt.decision.is_none());
    assert!(receipt.subject.is_none());
    let indexes = build_lookup_indexes(receipt, &export.verifier)?;

    let metadata = receipt
        .metadata
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing receipt metadata"))?;
    assert_eq!(metadata["provenance"]["otel"]["trace_id"], TRACE_ID);
    assert_eq!(metadata["provenance"]["otel"]["span_id"], SPAN_ID);
    assert_eq!(
        metadata["correlation"]["source_chio_receipt_id"],
        SOURCE_RECEIPT_ID
    );
    assert_eq!(metadata["otel"]["attributes"][ATTR_GEN_AI_SYSTEM], "openai");
    assert_eq!(
        metadata["otel"]["attributes"][ATTR_GEN_AI_TOOL_NAME],
        TOOL_NAME
    );
    assert_eq!(
        metadata["otel"]["attributes"]["redaction_pass_id"],
        "redactors@1.5.0+default"
    );
    assert_eq!(metadata["otel"]["source_verdict"], "allow");
    assert_eq!(
        metadata["otel"]["attributes"]["chio.policy.ref"],
        POLICY_HASH
    );
    assert!(metadata["otel"]["attributes"]
        .get(ATTR_GEN_AI_TOOL_CALL_ID)
        .is_none());
    assert!(metadata["otel"]["attributes"]
        .get(ATTR_CHIO_RECEIPT_ID)
        .is_none());

    assert_eq!(
        indexes
            .receipt_to_span
            .get(receipt.id.as_str())
            .map(String::as_str),
        Some(SPAN_ID)
    );
    assert_eq!(
        indexes.span_to_receipt.get(SPAN_ID).map(String::as_str),
        Some(receipt.id.as_str())
    );

    Ok(())
}

#[test]
fn lookup_verifies_only_the_configured_ingress_key() -> Result<(), Box<dyn Error>> {
    let key_a = Arc::new(Keypair::generate());
    let key_b = Arc::new(Keypair::generate());
    let pin_a = key_a.public_key();
    let pin_b = key_b.public_key();
    let (enrolled, decisions) = demo_trust([pin_a.clone(), pin_b.clone()])?;

    // Both ingress keys are enrolled for the same span, tenant and policy.
    let a = export_demo_span(Arc::clone(&key_a), &pin_a, &enrolled, decisions.clone())?;
    let b = export_demo_span(key_b, &pin_b, &enrolled, decisions)?;
    let receipt_a = a
        .receipts
        .first()
        .ok_or_else(|| std::io::Error::other("missing receipt A"))?;
    let receipt_b = b
        .receipts
        .first()
        .ok_or_else(|| std::io::Error::other("missing receipt B"))?;
    assert!(receipt_a.verify_signature(&pin_a)?);
    assert!(receipt_b.verify_signature(&pin_b)?);
    let indexes_a = build_lookup_indexes(receipt_a, &a.verifier)?;
    let indexes_b = build_lookup_indexes(receipt_b, &b.verifier)?;
    assert_eq!(indexes_a.span_to_receipt.get(SPAN_ID), Some(&receipt_a.id));
    assert_eq!(indexes_b.span_to_receipt.get(SPAN_ID), Some(&receipt_b.id));
    assert!(build_lookup_indexes(receipt_b, &a.verifier).is_err());
    assert!(build_lookup_indexes(receipt_a, &b.verifier).is_err());

    let mut swapped = receipt_a.clone();
    swapped.signature = receipt_b.signature.clone();
    assert!(build_lookup_indexes(&swapped, &a.verifier).is_err());

    let mut relabeled = receipt_b.clone();
    relabeled.signer = pin_a.id();
    assert!(build_lookup_indexes(&relabeled, &a.verifier).is_err());

    // A valid receipt signature alone does not establish the action hash.
    let signer = RoleSigner::new(AuthorityRole::Receipt, key_a);
    let mut body = receipt_a.body();
    body.action.parameters["span_name"] = serde_json::json!("changed");
    let altered = ChioReceipt::sign(body, &signer)?;
    assert!(altered.verify_signature(&pin_a)?);
    assert!(!altered.action.verify_hash()?);
    assert!(build_lookup_indexes(&altered, &a.verifier).is_err());

    Ok(())
}
