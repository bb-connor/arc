use super::*;
use chio_core::receipt::lineage::SignedExportEnvelope;
use chio_kernel::admission_operation::runtime_participant::RuntimeParticipantAuthorityBindingV1;
use chio_runtime_core::*;

pub(super) fn install(fixture: &mut Fixture) -> TestResult {
    let now = now_ms()?;
    // Revalidation refuses the profile from epoch + 60s + 1ms.
    let expires = now.checked_add(60_001).ok_or("fixture expiry overflow")?;
    let local_kernel = "native-combined-runtime-kernel";
    fixture.kernel.set_federation_local_kernel_id(local_kernel);
    let path = fixture._directory.path().join("native-runtime.db");
    let source = SqliteRuntimeOrchestrationStore::open_with_clock(&path, fixture.clock.clone())?;
    let bundle = RuntimeAdmissionBundle {
        schema: CHIO_RUNTIME_ADMISSION_BUNDLE_SCHEMA.into(),
        admission_id: "native-runtime-admission".into(),
        binding: RuntimeRequestBinding::from_tool_call_request(&fixture.request, local_kernel)?,
        workflow_id: "native-workflow".into(),
        workflow_grant_id: "native-workflow-grant".into(),
        step_index: 1,
        destructive: false,
        lease_id: None,
        governance_receipt_id: None,
        trust_bundle_sha256: "b".repeat(64),
        verification_context_sha256: "c".repeat(64),
    };
    fixture.request.governed_intent = Some(GovernedTransactionIntent {
        id: fixture.request.request_id.clone(),
        server_id: fixture.request.server_id.clone(),
        tool_name: fixture.request.tool_name.clone(),
        purpose: "native combined security invocation".into(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: Some(serde_json::json!({"chioAdmission": {
            "admissionId": bundle.admission_id,
            "bundleSha256": runtime_admission_bundle_sha256(&bundle)?,
        }})),
        body: Default::default(),
    });
    source.insert_bundle(bundle)?;
    let store = fixture.authority.admission_operation_store();
    let fence = fixture.authority.mutation_fence();
    let authority = AdmissionIdentifier::try_new("authority", "native-combined-runtime")?;
    let installed = store.install_runtime_source(
        &AdmissionIdentifier::try_new("source", "native-combined-runtime-source")?,
        &authority,
        &source,
        &fence,
        now_ms()?,
    )?;
    let binding =
        RuntimeParticipantAuthorityBindingV1::new(authority, installed.qualification_id().clone());
    const VERIFIER_SEED: u8 = 0x47;
    let verifier_id = "native-runtime-verifier";
    let key_id = "native-runtime-key";
    let hook = ChioRuntimeAdmissionHook::new(
        RuntimeAdmissionProfile {
            schema: CHIO_RUNTIME_ADMISSION_PROFILE_SCHEMA.into(),
            profile_id: "native-runtime-profile".into(),
            local_kernel_id: local_kernel.into(),
            verifier_id: verifier_id.into(),
            issued_at_unix_ms: now,
            expires_at_unix_ms: expires,
        },
        source,
        binding,
    )
    .with_runtime_trust_input(
        SignedExportEnvelope::sign(
            RuntimeVerifierTrustBundle {
                schema: CHIO_RUNTIME_VERIFIER_TRUST_BUNDLE_SCHEMA.into(),
                verifier_id: verifier_id.into(),
                key_id: key_id.into(),
                version: 1,
                previous_hash_sha256: None,
                trust_bundle_sha256: "b".repeat(64),
                verification_context_sha256: "c".repeat(64),
                revocation_checkpoint_sha256: "d".repeat(64),
                revocation_authority_roots: vec!["native-revocation-root".into()],
                issued_at_unix_ms: now,
                expires_at_unix_ms: expires,
            },
            &crate::test_keys::schema_signer(
                VERIFIER_SEED,
                CHIO_RUNTIME_VERIFIER_TRUST_BUNDLE_SCHEMA,
            )?,
        )?,
        vec![RuntimeTrustedVerifierKey {
            verifier_id: verifier_id.into(),
            key_id: key_id.into(),
            public_key: crate::test_keys::public_key(VERIFIER_SEED),
            valid_from_unix_ms: now,
            valid_until_unix_ms: expires,
            status: "active".into(),
        }],
    );
    fixture.kernel.set_runtime_admission_hook(Arc::new(hook));
    Ok(())
}
