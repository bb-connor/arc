use super::*;
use crate::kernel::evaluation::OriginalEvaluationAuthority;
use crate::kernel::tests::durable_admission_fixture;
use std::sync::atomic::Ordering;

#[test]
fn durable_terminal_uses_the_original_receipt_slot_and_replays_without_dispatch(
) -> Result<(), Box<dyn std::error::Error>> {
    let (kernel, request, store, calls) = durable_admission_fixture("durable-terminal-signed");
    let snapshot = kernel.authority_snapshot();
    let key = snapshot
        .authorities()
        .slot_keys()
        .find_map(|(role, key)| (role == AuthorityRole::Receipt).then_some(key))
        .ok_or("missing original receipt key")?;
    let evaluation = || {
        OriginalEvaluationAuthority::for_test_evaluation(
            &kernel,
            &snapshot,
            &request,
            ReceiptTenant::LocalSystem,
        )
    };
    let first_authority = evaluation()?;
    let retry_authority = evaluation()?;
    let first = kernel.evaluate_tool_call_blocking(first_authority, &request)?;
    assert_eq!(first.verdict, Verdict::Allow);
    assert_eq!(first.receipt.subject, Some(request.capability.subject));
    assert!(first
        .receipt
        .verify_signature_for_subject(key, &request.capability.subject)?);
    let operation = store.operation();
    assert_eq!(operation.state(), AdmissionOperationState::Completed);
    let metadata = first.receipt.metadata.as_ref().ok_or("missing metadata")?;
    let projection: AdmissionReceiptMetadataV1 = serde_json::from_value(
        metadata
            .get(ADMISSION_RECEIPT_METADATA_KEY)
            .ok_or("missing projection")?
            .clone(),
    )?;
    assert_eq!(&projection.operation_id, operation.binding().operation_id());
    assert_eq!(
        projection.retained_dispatch_commit.as_ref(),
        operation.dispatch_commit()
    );
    assert_eq!(
        projection.tool_outcome_id.as_ref(),
        operation.tool_outcome_id()
    );
    assert_eq!(
        metadata
            .pointer("/attribution/grant_index")
            .and_then(Value::as_u64),
        Some(0)
    );
    let retry = kernel.evaluate_tool_call_blocking(retry_authority, &request)?;
    assert_eq!(first.receipt.id, retry.receipt.id);
    assert!(retry
        .receipt
        .verify_signature_for_subject(key, &request.capability.subject)?);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn durable_terminal_requires_the_recorded_decision_for_this_resolved_output(
) -> Result<(), KernelError> {
    let digest = sha256_hex(b"evaluated");
    let other = sha256_hex(b"other");
    let denied = Decision::Deny {
        reason: "delivered output does not match the committed output digest".into(),
        guard: "delivery_contract".into(),
    };
    let recorded = admission_digest(
        "post_guard_decision_digest",
        &KernelOutputGuardDecision {
            schema: "chio.kernel-output-guard-decision.post-return.v1",
            resolved_output_digest: &digest,
            decision: &denied,
        },
    )?;
    require_recorded_decision(&digest, &denied, &denied, &recorded)?;
    assert!(require_recorded_decision(&digest, &denied, &Decision::Allow, &recorded).is_err());
    assert!(
        require_recorded_decision(&digest, &Decision::Allow, &Decision::Allow, &recorded).is_err()
    );
    assert!(require_recorded_decision(&other, &denied, &denied, &recorded).is_err());
    Ok(())
}
