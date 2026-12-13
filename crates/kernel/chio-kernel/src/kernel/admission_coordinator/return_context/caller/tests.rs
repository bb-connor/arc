use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    kernel: ChioKernel,
    snapshot: Arc<KernelAuthoritySnapshot>,
    verified: chio_kernel_core::VerifiedCapability,
    admission: DurableToolAdmission,
    frame: AdmissionCallerDispatchContextV1,
    nonce: crate::execution_nonce::SignedExecutionNonce,
}

#[path = "tests/fixture.rs"]
mod fixture;
use fixture::fixture;

#[path = "tests/participants.rs"]
mod participants;

#[path = "tests/custody.rs"]
mod custody;

#[test]
fn missing_frozen_signer_refuses_caller_decode_without_state_changes() -> TestResult {
    let fixture = fixture()?;
    let operation = fixture.admission.operation.clone();
    let receipts = fixture.kernel.receipt_log().len();
    let mut payload: serde_json::Value =
        serde_json::from_slice(fixture.frame.kernel_context_json())?;
    payload
        .as_object_mut()
        .ok_or("caller object")?
        .remove("receipt_signing_identity");
    let error = serde_json::from_value::<CallerReturnWire>(payload.clone())
        .err()
        .ok_or("missing signer decoded")?;
    assert_eq!(error.classify(), serde_json::error::Category::Data);
    assert_eq!(
        error.to_string(),
        "missing field `receipt_signing_identity`"
    );
    let error = fixture
        .kernel
        .decode_caller_return_payload(
            &fixture.snapshot,
            &fixture.admission,
            &canonical_json_bytes(&payload)?,
            current_unix_timestamp_ms(),
        )
        .err()
        .ok_or("missing signer decoded by kernel")?;
    assert!(
        matches!(
            error,
            KernelError::UntrustedInput(chio_core::canonical::UntrustedJsonError::Decode(ref decode))
                if decode.classify() == serde_json::error::Category::Data
                    && decode.to_string() == "missing field `receipt_signing_identity`"
        ),
        "{error}"
    );
    assert_eq!(fixture.admission.operation, operation);
    assert_eq!(fixture.kernel.receipt_log().len(), receipts);
    Ok(())
}

#[test]
fn caller_observation_metadata_cannot_be_injected_before_dispatch() -> TestResult {
    let fixture = fixture()?;
    let request = fixture
        .admission
        .original_retained_request()
        .ok_or("original")?
        .request_for_revalidation();
    let metadata = serde_json::json!({"caller_delivery": {"report_digest": "a".repeat(64)}});
    assert!(matches!(
        validate_caller_receipt_metadata(Some(&metadata)),
        Err(KernelError::InvalidReceiptMetadata(_))
    ));
    let freeze = |extra_receipt_metadata| {
        fixture.kernel.freeze_durable_tool_return_context(
            &fixture.snapshot,
            &fixture.verified,
            &fixture.admission,
            DurableToolReturnContextInput {
                request,
                matched_grant_index: 0,
                extra_receipt_metadata,
                pre_invocation_guard_output: &crate::kernel::PreInvocationGuardOutput::default(),
                governed_admission: None,
                verified_purchase: None,
                verified_recovery: None,
                trusted_now_unix_ms: current_unix_timestamp_ms(),
                security_invocation_context: None,
                security_release_required: false,
            },
        )
    };
    assert!(matches!(
        freeze(Some(metadata)),
        Err(KernelError::InvalidReceiptMetadata(_))
    ));
    // The model can encode a frame but cannot supply live dispatch custody.
    assert!(matches!(
        freeze(None),
        Err(KernelError::DurableAdmission(reason))
            if reason == "qualified admission operation store is unavailable"
    ));
    Ok(())
}

#[test]
fn caller_return_codec_keeps_frozen_facts_without_credentials_or_return_observations() -> TestResult
{
    let mut fixture = fixture()?;
    let before = fixture.kernel.decode_caller_return_context(
        &fixture.snapshot,
        &fixture.admission,
        &fixture.frame,
        current_unix_timestamp_ms(),
    )?;
    let private = std::str::from_utf8(fixture.frame.kernel_context_json())?;
    assert!(!private.contains("private-request-input"));
    assert!(!private.contains("returned-after-context-capture"));
    assert!(!private.contains(&serde_json::to_string(&fixture.nonce.signature)?));
    let metadata = before.metadata_with_return_observation(None);
    fixture.kernel.config.memory_budget.max_stream_chunks = I_JSON_MAX_SAFE_INTEGER + 1;
    assert!(fixture.kernel.durable_stream_limits().is_err());
    let restored = fixture.kernel.decode_caller_return_context(
        &fixture.snapshot,
        &fixture.admission,
        &fixture.frame,
        current_unix_timestamp_ms(),
    )?;
    assert_eq!(restored.stream_limits, before.stream_limits);
    assert_eq!(
        restored.receipt_signing_identity,
        before.receipt_signing_identity
    );
    let receipt = fixture
        .snapshot
        .authorities()
        .freeze(AuthorityRole::Receipt)?;
    assert_eq!(before.receipt_signing_identity, receipt);
    let pin = receipt
        .original_receipt_key(fixture.snapshot.authorities())
        .ok_or("Receipt slot")?;
    assert!(fixture
        .snapshot
        .matches_active_key(AuthorityRole::Receipt, pin));
    assert_ne!(receipt.key_id(), fixture.snapshot.dispatch_id());
    assert_eq!(
        restored.pre_invocation_guard_output,
        before.pre_invocation_guard_output
    );
    assert_eq!(restored.metadata_with_return_observation(None), metadata);
    assert_eq!(
        restored.request_material_digest,
        before.request_material_digest
    );
    Ok(())
}

#[test]
fn caller_return_codec_rejects_private_payload_schema_identity_grant_and_limit_substitution(
) -> TestResult {
    let fixture = fixture()?;
    let original: serde_json::Value = serde_json::from_slice(fixture.frame.kernel_context_json())?;
    fixture.kernel.decode_caller_return_payload(
        &fixture.snapshot,
        &fixture.admission,
        fixture.frame.kernel_context_json(),
        current_unix_timestamp_ms(),
    )?;
    let mutations = [
        ("schema", serde_json::json!("unknown")),
        ("receipt_signing_identity", serde_json::Value::Null),
        (
            "receipt_signing_identity",
            serde_json::to_value(
                fixture
                    .snapshot
                    .authorities()
                    .freeze(AuthorityRole::Dispatch)?,
            )?,
        ),
        (
            "receipt_signing_identity",
            serde_json::to_value(crate::FrozenSignerIdentityV1::receipt_for_test(
                fixture.snapshot.dispatch_key(),
            ))?,
        ),
        (
            "signer",
            serde_json::to_value(
                fixture
                    .snapshot
                    .authorities()
                    .freeze(AuthorityRole::Receipt)?
                    .key_id(),
            )?,
        ),
        (
            "kernel_public_key",
            serde_json::json!(chio_core::Keypair::generate().public_key()),
        ),
        ("frozen_at_unix_ms", serde_json::json!(0)),
        (
            "frozen_at_unix_ms",
            serde_json::json!(I_JSON_MAX_SAFE_INTEGER),
        ),
        ("operation_id", serde_json::json!("a".repeat(64))),
        ("request_binding_hash", serde_json::json!("b".repeat(64))),
        ("request_material_digest", serde_json::json!("c".repeat(64))),
        ("request_id", serde_json::json!("another-request")),
        ("matched_grant_index", serde_json::json!(1)),
        (
            "stream_limits",
            serde_json::json!({"max_total_bytes": I_JSON_MAX_SAFE_INTEGER + 1, "max_chunks": 1, "max_duration_secs": 1}),
        ),
        ("federation_context_json", serde_json::json!("{}")),
        (
            "runtime_participant_ledger_digest",
            serde_json::json!("d".repeat(64)),
        ),
        ("unknown_field", serde_json::json!(true)),
        (
            "security_invocation_context",
            serde_json::json!({"version": "v1", "context": {
                "tenantId": "tenant", "sessionId": "session", "principalId": "not-the-admitted-principal",
                "isolationEpochId": "epoch", "lineageRootId": "wrong-root", "contextGeneration": 1, "flowStateGeneration": null
            }}),
        ),
    ];
    for (field, value) in mutations {
        let mut mutated = original.clone();
        mutated[field] = value;
        let bytes = canonical_json_bytes(&mutated)?;
        assert!(
            fixture
                .kernel
                .decode_caller_return_payload(
                    &fixture.snapshot,
                    &fixture.admission,
                    &bytes,
                    current_unix_timestamp_ms()
                )
                .is_err(),
            "accepted modified {field}"
        );
    }
    Ok(())
}

#[test]
fn caller_return_codec_rejects_noncurrent_schema_identities() -> TestResult {
    let fixture = fixture()?;
    for version in 2..=6 {
        let mut payload: serde_json::Value =
            serde_json::from_slice(fixture.frame.kernel_context_json())?;
        payload["schema"] =
            serde_json::json!(format!("chio.kernel-caller-return-context.v{version}"));
        let error = fixture
            .kernel
            .decode_caller_return_payload(
                &fixture.snapshot,
                &fixture.admission,
                &canonical_json_bytes(&payload)?,
                current_unix_timestamp_ms(),
            )
            .err()
            .ok_or("noncurrent caller schema decoded")?;
        assert!(
            matches!(error, KernelError::DurableAdmission(ref reason)
            if reason == "caller return component lost its admission binding"),
            "{error}"
        );
    }
    Ok(())
}

#[test]
fn caller_return_codec_rejects_noncanonical_oversized_and_unbound_frames() -> TestResult {
    let mut fixture = fixture()?;
    for bytes in [
        Vec::new(),
        vec![b' '; AdmissionCallerDispatchContextV1::MAX_KERNEL_CONTEXT_BYTES + 1],
        [b" ".as_slice(), fixture.frame.kernel_context_json()].concat(),
    ] {
        assert!(fixture
            .kernel
            .decode_caller_return_payload(
                &fixture.snapshot,
                &fixture.admission,
                &bytes,
                current_unix_timestamp_ms()
            )
            .is_err());
    }
    let retained = fixture.admission.retained_request.take();
    assert!(fixture
        .kernel
        .decode_caller_return_context(
            &fixture.snapshot,
            &fixture.admission,
            &fixture.frame,
            current_unix_timestamp_ms()
        )
        .is_err());
    fixture.admission.retained_request = retained;
    let replacement = fixture::slots(74, 72)?;
    let rotated = fixture.kernel.reload_authorities(
        &fixture.snapshot,
        replacement,
        &Default::default(),
        &Default::default(),
        fixture.snapshot.capability_trust_roots(),
    )?;
    assert_eq!(
        rotated.dispatch_key().as_bytes(),
        fixture.snapshot.dispatch_key().as_bytes()
    );
    let refused = fixture.kernel.decode_caller_return_context(
        &rotated,
        &fixture.admission,
        &fixture.frame,
        current_unix_timestamp_ms(),
    );
    assert!(matches!(
        refused,
        Err(KernelError::DurableAdmission(reason))
            if reason == "caller receipt identity differs from the original Receipt selection"
    ));
    let dispatch_changed = fixture.kernel.reload_authorities(
        &rotated,
        fixture::slots(71, 76)?,
        &Default::default(),
        &Default::default(),
        fixture.snapshot.capability_trust_roots(),
    )?;
    assert_eq!(
        dispatch_changed
            .authorities()
            .key_id(AuthorityRole::Receipt),
        fixture
            .snapshot
            .authorities()
            .key_id(AuthorityRole::Receipt),
    );
    assert!(matches!(
        fixture.kernel.decode_caller_return_context(
            &dispatch_changed,
            &fixture.admission,
            &fixture.frame,
            current_unix_timestamp_ms(),
        ),
        Err(KernelError::DurableAdmission(reason))
            if reason == "caller return component lost its admission binding"
    ));
    fixture.kernel.decode_caller_return_context(
        &fixture.snapshot,
        &fixture.admission,
        &fixture.frame,
        current_unix_timestamp_ms(),
    )?;
    Ok(())
}

#[test]
fn caller_return_codec_rejects_individually_valid_but_unadmitted_security_context() -> TestResult {
    let fixture = fixture()?;
    let request = fixture
        .admission
        .retained_request
        .as_ref()
        .ok_or("original request")?
        .request_for_revalidation();
    let context = SecurityInvocationContext::v1(crate::SecurityInvocationContextV1::new(
        chio_security_types::ports::TenantId::new("injected-tenant")?,
        chio_security_types::ports::SessionId::new("injected-session")?,
        chio_security_types::PrincipalId::new(request.agent_id.clone())?,
        chio_security_types::ports::IsolationEpochId::new("injected-epoch")?,
        chio_security_types::ports::LineageId::new(request.capability.id.clone())?,
        1,
    ));
    fixture
        .kernel
        .validate_security_invocation_context_binding(
            request,
            Some(&context),
            None,
            &fixture.snapshot,
        )?;
    let mut payload: serde_json::Value =
        serde_json::from_slice(fixture.frame.kernel_context_json())?;
    payload["security_invocation_context"] = serde_json::to_value(context)?;
    assert!(fixture
        .kernel
        .decode_caller_return_payload(
            &fixture.snapshot,
            &fixture.admission,
            &canonical_json_bytes(&payload)?,
            current_unix_timestamp_ms(),
        )
        .is_err());
    Ok(())
}

#[test]
fn caller_return_wire_requires_signer_participants_custody_and_deadline() -> TestResult {
    let fixture = fixture()?;
    let original: serde_json::Value = serde_json::from_slice(fixture.frame.kernel_context_json())?;
    for field in [
        "signer",
        "receipt_signing_identity",
        "participants",
        "participant_custody",
        "start_valid_until_unix_ms",
    ] {
        let mut missing = original.clone();
        missing
            .as_object_mut()
            .ok_or("caller context object")?
            .remove(field);
        let error = match serde_json::from_value::<CallerReturnWire>(missing) {
            Ok(_) => panic!("caller context accepted missing {field}"),
            Err(error) => error,
        };
        assert_eq!(error.classify(), serde_json::error::Category::Data);
        assert_eq!(error.to_string(), format!("missing field `{field}`"));
    }
    Ok(())
}

#[test]
fn caller_return_wire_writes_one_complete_v1_schema() -> TestResult {
    let fixture = fixture()?;
    let payload: serde_json::Value = serde_json::from_slice(fixture.frame.kernel_context_json())?;
    assert_eq!(payload["schema"], "chio.kernel-caller-return-context.v1");
    Ok(())
}
