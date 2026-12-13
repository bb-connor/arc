use super::*;

#[path = "return_signing/callbacks.rs"]
mod callbacks;
#[path = "return_signing/recovery_classification.rs"]
mod recovery_classification;
#[path = "return_signing/replay.rs"]
mod replay;

fn replace_receipt_authority(kernel: &mut ChioKernel) {
    let authority =
        crate::kernel::signing_authority::KernelSigningAuthority::classical(&Keypair::generate());
    kernel.signing_task = Arc::new(
        kernel
            .signing_task
            .reconfigured_with_backend(authority.backend.clone()),
    );
    kernel.signing_authority = authority;
}

#[test]
fn unfinished_return_cannot_be_signed_by_a_replacement_authority() -> TestResult {
    let (mut kernel, request, store, invocations) =
        durable_admission_fixture("frozen-signing-authority");
    let (mut admission, mut mutation) = pending_admission(&kernel, &request)?;
    let context = kernel.freeze_and_commit_durable_dispatch(
        &mut admission,
        &request.capability,
        &mut mutation,
        input(&request),
    )?;
    let original_key = kernel.receipt_signing_public_key().unwrap();
    replace_receipt_authority(&mut kernel);
    assert_ne!(kernel.receipt_signing_public_key().unwrap(), original_key);
    let returned = kernel.record_durable_tool_return(
        &mut admission,
        DurableToolReturnInput {
            request: &request,
            output: &ToolServerOutput::Value(serde_json::json!({"done": true})),
            reported_cost: None,
            context: &context,
            elapsed: Duration::ZERO,
            trusted_now_unix_ms: current_unix_timestamp_ms(),
        },
    )?;
    let result = kernel.finalize_durable_tool_return_with_security_release(
        &mut admission,
        &request,
        &returned,
        None,
    );
    assert!(
        matches!(&result, Err(KernelError::AdmissionRecovery(failure))
            if matches!(failure.as_ref(), crate::admission_operation::AdmissionRecoveryError::Item {
                kind: crate::admission_operation::AdmissionRecoveryFailureKind::ContractChanged,
                detail,
            } if detail == "original receipt signing authority is unavailable")),
        "{result:?}"
    );
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    kernel.signing_authority =
        crate::kernel::signing_authority::KernelSigningAuthority::classical(&kernel.config.keypair);
    let recovered = kernel.finalize_durable_tool_return_with_security_release(
        &mut admission,
        &request,
        &returned,
        None,
    )?;
    assert_eq!(recovered.verdict, Verdict::Allow);
    assert_eq!(recovered.receipt.kernel_key, original_key);
    assert!(recovered.receipt.verify_integrity_embedded_key()?);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn completed_replay_uses_original_signer_without_reinvocation() -> TestResult {
    use super::super::recovery::{evaluation, RecoveryFixture};

    let (
        RecoveryFixture {
            kernel,
            request,
            store,
            calls,
            original,
        },
        replacement,
    ) = replay::rotating_fixture("retained-signing-authority")?;
    // Bind both one-use evaluations before dispatch. Rotation cannot supply
    // the replay's Receipt pin, subject or admission selection.
    let first = evaluation(&kernel, &original.snapshot, &request)?;
    let retry = evaluation(&kernel, &original.snapshot, &request)?;
    let response = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(response.receipt.signer, original.receipt.id());
    assert!(response
        .receipt
        .verify_signature_for_subject(&original.receipt, &original.subject.id())?);
    let completed = store.operation();
    assert_eq!(completed.state(), AdmissionOperationState::Completed);
    let receipts_before = kernel.receipt_log().len();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    replay::rotate_receipt(&kernel, &original.snapshot, replacement)?;
    let replay = kernel.evaluate_tool_call_blocking(retry, &request)?;
    assert_eq!(replay.receipt.signer, original.receipt.id());
    assert!(replay
        .receipt
        .verify_signature_for_subject(&original.receipt, &original.subject.id())?);
    assert_same_receipt(&replay.receipt, &response.receipt);
    assert_eq!(replay.verdict, response.verdict);
    assert_eq!(replay.output, response.output);
    assert_eq!(store.operation(), completed);
    assert_eq!(kernel.receipt_log().len(), receipts_before);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn nested_completed_replay_uses_original_signer_without_reinvocation() -> TestResult {
    completed_replay_retains_signer(true)
}

fn completed_replay_retains_signer(nested: bool) -> TestResult {
    let (mut kernel, request, store, invocations) =
        durable_admission_fixture("retained-signing-authority");
    let response = if nested {
        let session = kernel.open_session("signing-parent".into(), Vec::new())?;
        kernel.activate_session(&session)?;
        let parent = make_operation_context(&session, "parent-request", "signing-parent");
        kernel.begin_session_request(&parent, OperationKind::ToolCall, true)?;
        kernel.evaluate_tool_call_with_nested_flow_client(
            &parent,
            &request,
            &mut NoopNestedFlowClient,
            None,
        )?
    } else {
        kernel.evaluate_tool_call_blocking(&request)?
    };
    assert_eq!(response.verdict, Verdict::Allow);
    assert!(response.receipt.verify_integrity_embedded_key()?);
    let original_key = response.receipt.kernel_key.clone();
    replace_receipt_authority(&mut kernel);
    assert_ne!(kernel.receipt_signing_public_key().unwrap(), original_key);
    let replay = kernel.evaluate_tool_call_blocking(&request)?;
    assert_same_receipt(&replay.receipt, &response.receipt);
    assert_eq!(replay.output, response.output);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn raw_signing_identity_codec_rejects_missing_identity_and_wrong_schema() -> TestResult {
    use super::super::recovery::{evaluation, plain, RecoveryFixture};
    use crate::tool_outcome::ToolOutcomeError;

    let RecoveryFixture {
        kernel,
        request,
        store,
        original: evidence,
        ..
    } = plain("signing-codec")?;
    let first = evaluation(&kernel, &evidence.snapshot, &request)?;
    let response = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(response.receipt.signer, evidence.receipt.id());
    assert!(response
        .receipt
        .verify_signature_for_subject(&evidence.receipt, &evidence.subject.id())?);
    let raw = store
        .state
        .lock()
        .map_err(|_| "test lock")?
        .raw_outcome
        .clone()
        .ok_or("raw return")?;
    let blob = raw.canonical_blob()?;
    let decoded = RawInvocationOutcomeV1::from_canonical_bytes(blob.bytes())?;
    let identity = decoded.receipt_signing_identity();
    assert_eq!(
        identity.role(),
        chio_core_types::crypto::AuthorityRole::Receipt
    );
    assert_eq!(identity.key_id(), evidence.receipt.id());
    assert_eq!(decoded, raw);
    let original = serde_json::to_value(raw.to_persisted())?;
    for mutation in 0..4 {
        let mut value = original.clone();
        match mutation {
            0 => {
                value
                    .as_object_mut()
                    .ok_or("raw object")?
                    .remove("receipt_signing_identity");
            }
            1 => {
                value["schema"] = serde_json::json!("chio.raw-invocation-outcome-with-request.v1");
            }
            2 => {
                value["receipt_signing_identity"]["private_key"] =
                    serde_json::json!("not-permitted");
            }
            3 => {
                value
                    .as_object_mut()
                    .ok_or("raw object")?
                    .remove("request_canonical_json");
            }
            _ => return Err("unexpected mutation".into()),
        }
        let result = RawInvocationOutcomeV1::from_canonical_bytes(
            &chio_core::canonical::canonical_json_bytes(&value)?,
        );
        match mutation {
            1 => assert_eq!(result, Err(ToolOutcomeError::Invalid("raw.schema"))),
            _ => assert!(
                matches!(result, Err(ToolOutcomeError::UntrustedInput(ref error))
                    if error.code() == "urn:chio:error:attest:signed-json-invalid-shape"),
                "unexpected refusal for mutation {mutation}: {result:?}"
            ),
        }
    }
    Ok(())
}
