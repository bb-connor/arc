#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use crate::role_seeds::role_signer;
use chio_core_types::crypto::{AuthorityRole, Keypair};

/// Deterministic role seeds for tests only. They match the seeds the
/// committed fixtures were generated from.
fn test_seeds_json() -> serde_json::Value {
    let hex = |byte: u8| format!("{byte:02x}").repeat(32);
    serde_json::json!({
        "schema": LOOPBACK_ROLE_SEEDS_SCHEMA,
        "leaseAuthoritySeedHex": hex(11),
        "governanceAuthoritySeedHex": hex(12),
        "revocationAuthoritySeedHex": hex(13),
        "runtimePolicyIssuerSeedHex": hex(42),
        "buyerDsseSeedHex": hex(14),
        "buyerReceiptSeedHex": hex(15),
        "vendors": [
            {"vendorId": "vendor-a", "dsseSeedHex": hex(21), "receiptSeedHex": hex(24)},
            {"vendorId": "vendor-b", "dsseSeedHex": hex(22), "receiptSeedHex": hex(25)},
            {"vendorId": "vendor-c", "dsseSeedHex": hex(23), "receiptSeedHex": hex(26)},
        ],
    })
}

fn canonical_string<T: serde::Serialize>(value: &T) -> Result<String, ChioPackageError> {
    chio_core_types::canonical::canonical_json_string(value)
        .map_err(|error| ChioPackageError::Canonical(error.to_string()))
}

fn test_seeds() -> LoopbackRoleSeeds {
    LoopbackRoleSeeds::from_json(&test_seeds_json().to_string()).expect("test role seeds parse")
}

#[test]
fn committed_test_role_seeds_match_test_seeds() {
    let committed: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/test-role-seeds.json"))
            .expect("committed test role seeds parse");
    assert_eq!(committed, test_seeds_json());
}

#[test]
fn committed_test_role_seeds_load_through_the_bounded_decoder() {
    let fixture = include_str!("../fixtures/test-role-seeds.json");
    assert!(fixture.len() <= crate::role_seeds::ROLE_SEEDS_MAX_BYTES);
    assert!(LoopbackRoleSeeds::from_json(fixture).is_ok());
}

#[test]
fn role_seeds_reject_a_duplicate_seed_member() {
    let fixture = include_str!("../fixtures/test-role-seeds.json");
    let attacker = format!("\"leaseAuthoritySeedHex\": \"{}\",", "7e".repeat(32));
    let duplicated = fixture.replacen(
        "\"leaseAuthoritySeedHex\"",
        &format!("{attacker}\n  \"leaseAuthoritySeedHex\""),
        1,
    );
    assert_ne!(duplicated, fixture);
    let Err(error) = LoopbackRoleSeeds::from_json(&duplicated) else {
        panic!("a duplicate leaseAuthoritySeedHex member was accepted");
    };
    let message = error.to_string();
    assert!(message.contains("signed-json-invalid-input"), "{message}");
    assert!(
        !message.contains(&"7e".repeat(32)),
        "error leaked seed material"
    );
}

#[test]
fn role_seeds_reject_an_oversized_document() {
    let mut json = test_seeds_json();
    json["schema"] = "x".repeat(crate::role_seeds::ROLE_SEEDS_MAX_BYTES).into();
    let Err(error) = LoopbackRoleSeeds::from_json(&json.to_string()) else {
        panic!("an oversized role seeds document was accepted");
    };
    assert!(error.to_string().contains("signed-json-too-large"));
}

#[test]
fn role_seeds_reject_shared_seed_across_roles() {
    let mut json = test_seeds_json();
    json["buyerReceiptSeedHex"] = json["vendors"][0]["receiptSeedHex"].clone();
    let Err(error) = LoopbackRoleSeeds::from_json(&json.to_string()) else {
        panic!("a seed shared by two role holders was accepted");
    };
    assert!(error.to_string().contains("distinct"));
}

#[test]
fn role_seeds_reject_misordered_vendor_and_bad_hex() {
    let mut misordered = test_seeds_json();
    misordered["vendors"][0]["vendorId"] = "vendor-b".into();
    assert!(LoopbackRoleSeeds::from_json(&misordered.to_string()).is_err());

    let mut short = test_seeds_json();
    short["leaseAuthoritySeedHex"] = "0b".into();
    assert!(LoopbackRoleSeeds::from_json(&short.to_string()).is_err());

    let mut not_hex = test_seeds_json();
    not_hex["governanceAuthoritySeedHex"] = "zz".repeat(32).into();
    assert!(LoopbackRoleSeeds::from_json(&not_hex.to_string()).is_err());

    let mut wrong_schema = test_seeds_json();
    wrong_schema["schema"] = "chio.attest-loopback.role-seeds.v0".into();
    assert!(LoopbackRoleSeeds::from_json(&wrong_schema.to_string()).is_err());
}
fn resign_bilateral_envelope_unanimous_deny(
    envelope: &mut DsseEnvelope,
    buyer_key: &Keypair,
    vendor_key: &Keypair,
) -> Result<(), ChioPackageError> {
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use chio_core_types::crypto::ExemptFormat;
    use chio_federation::bilateral_dsse::{pae, PAYLOAD_TYPE_IN_TOTO};

    let (mut statement, _) = envelope
        .decode_statement()
        .map_err(|error| ChioPackageError::Federation(error.to_string()))?;
    let summary = statement
        .predicate
        .policy_evaluation_summary
        .as_mut()
        .ok_or_else(|| {
            ChioPackageError::Federation(
                "bilateral envelope missing policy_evaluation_summary".to_string(),
            )
        })?;
    summary.server_a_verdict.verdict = "deny".to_string();
    summary.server_b_verdict.verdict = "deny".to_string();
    summary.joint_disposition = Some("deny".to_string());
    let statement_bytes = statement
        .canonical_bytes()
        .map_err(|error| ChioPackageError::Federation(error.to_string()))?;
    envelope.payload = BASE64_STANDARD.encode(&statement_bytes);
    let pae_bytes = pae(PAYLOAD_TYPE_IN_TOTO, &statement_bytes);
    let sig_a = buyer_key
        .sign_exempt(ExemptFormat::DssePae, &pae_bytes)
        .map_err(|error| ChioPackageError::Federation(error.to_string()))?;
    let sig_b = vendor_key
        .sign_exempt(ExemptFormat::DssePae, &pae_bytes)
        .map_err(|error| ChioPackageError::Federation(error.to_string()))?;
    envelope.signatures[0].sig = BASE64_STANDARD.encode(sig_a.as_bytes());
    envelope.signatures[1].sig = BASE64_STANDARD.encode(sig_b.as_bytes());
    Ok(())
}

fn refresh_workflow_step_parent_chain(steps: &mut [StepRecord]) -> Result<(), ChioPackageError> {
    let mut previous: Option<String> = None;
    for step in steps.iter_mut() {
        step.parent_receipt_sha256 = previous.clone();
        previous = Some(canonical_sha256(step)?);
    }
    Ok(())
}

use chio_core_types::receipt::lineage::SignedExportEnvelope;

fn rebuild_verifier_material(package: &mut ChioProofPackage) -> ChioVerifierTrustBundle {
    let document = refresh_verifier_material_for_package(&test_seeds(), package)
        .expect("trust bundle rebuilds");
    ChioVerifierTrustBundle::from_document(document).expect("trust bundle parses")
}

fn runtime_artifacts_from_package(
    package: &ChioProofPackage,
) -> Result<Vec<RuntimeProofArtifact>, String> {
    let receipt_count = package.tool_receipts.len();
    let envelope_count = package.bilateral_envelopes.len();
    let step_count = package.workflow_receipt.steps.len();
    if receipt_count != envelope_count || receipt_count != step_count {
        return Err(format!(
            "runtime artifact fixture length mismatch: receipts={receipt_count}, envelopes={envelope_count}, steps={step_count}"
        ));
    }
    Ok(package
        .tool_receipts
        .iter()
        .cloned()
        .zip(package.bilateral_envelopes.iter().cloned())
        .zip(package.workflow_receipt.steps.iter().cloned())
        .map(
            |((tool_receipt, bilateral_envelope), workflow_step)| RuntimeProofArtifact {
                tool_receipt,
                bilateral_envelope,
                workflow_step,
            },
        )
        .collect())
}

fn refresh_runtime_parent_chain(artifacts: &mut [RuntimeProofArtifact]) {
    let mut parent = None;
    for artifact in artifacts {
        artifact.workflow_step.parent_receipt_sha256 = parent;
        parent = Some(canonical_sha256(&artifact.workflow_step).expect("step hashes"));
    }
}

#[test]
fn runtime_vendor_helper_reports_unknown_step() {
    let error = runtime_vendor(VENDORS.len()).expect_err("unknown step must fail");
    assert!(error.to_string().contains("unknown runtime vendor step 3"));
}

#[test]
fn runtime_artifacts_from_package_rejects_fixture_length_mismatch() {
    let mut package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    package.bilateral_envelopes.pop();

    let error = runtime_artifacts_from_package(&package)
        .expect_err("mismatched runtime artifacts were silently truncated");

    assert!(error.contains("runtime artifact fixture length mismatch"));
    assert!(error.contains("receipts=3"));
    assert!(error.contains("envelopes=2"));
    assert!(error.contains("steps=3"));
}

#[test]
fn fresh_package_verifies() {
    let package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    // Hedged signatures differ per build, so the trust bundle is
    // derived from this package before any mutation.
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    let context = verification_context();
    let report = verify_package(&package, &trust_bundle, &context).expect("fresh package verifies");
    assert!(report.accepted);
    assert!(report
        .checks
        .iter()
        .any(|check| check.code == "workflow.intersection"));
}

#[test]
fn workflow_receipt_under_the_pinned_buyer_receipt_key_passes_the_kernel_signature_check() {
    let package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);

    let report = verify_package(&package, &trust_bundle, &verification_context())
        .expect("fresh package verifies");

    assert!(report
        .checks
        .iter()
        .any(|check| check.code == "workflow.kernel_signature" && check.passed));
}

#[test]
fn workflow_receipt_self_signed_under_an_unpinned_key_is_refused() {
    let mut package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    let forger = Keypair::from_seed(&[0x5f; 32]);
    let mut body = package.workflow_receipt.body();
    body.kernel_key = forger.public_key();
    // Validly signed, but under a key the verifier never pinned.
    package.workflow_receipt =
        WorkflowReceipt::sign(body, &role_signer(AuthorityRole::Receipt, &[0x5f; 32]))
            .expect("forged workflow receipt signs");

    let report = chio_attest_buyer_core::report::verify_package_report(
        &package,
        &trust_bundle,
        &verification_context(),
    );

    assert!(!report.accepted);
    assert!(!report
        .checks
        .iter()
        .any(|check| check.code == "workflow.kernel_signature" && check.passed));
    let failure = report.failure.expect("refusal is reported");
    assert_eq!(failure.code, "workflow.kernel_signature");
    assert!(
        failure
            .detail
            .contains("no key is enrolled for role receipt"),
        "expected an unresolved-signer refusal, got: {}",
        failure.detail
    );
}

#[test]
fn authority_issuance_request_hashes_signed_receipt_body_for_governance(
) -> Result<(), ChioPackageError> {
    let package = fresh_proof_package(&test_seeds())?;
    let request = authority_issuance_request(&test_seeds())?;
    let destructive_step = request
        .steps
        .iter()
        .find(|step| step.destructive)
        .ok_or_else(|| ChioPackageError::Inconsistent("destructive step missing".into()))?;
    let governance_receipt = package
        .governance_receipts
        .first()
        .ok_or_else(|| ChioPackageError::Inconsistent("governance receipt missing".into()))?;

    assert_eq!(
        destructive_step.step_sha256.as_deref(),
        Some(governance_receipt.body.step_sha256.as_str())
    );
    Ok(())
}

#[test]
fn authority_issuance_request_for_package_uses_package_receipt_hashes(
) -> Result<(), ChioPackageError> {
    let package = fresh_proof_package(&test_seeds())?;
    let request = authority_issuance_request_for_package(&test_seeds(), &package)?;

    for request_step in &request.steps {
        let workflow_step = package
            .workflow_receipt
            .steps
            .iter()
            .find(|step| step.step_index == request_step.step_index)
            .ok_or_else(|| ChioPackageError::Inconsistent("workflow step missing".into()))?;
        let tool_receipt_id = workflow_step
            .tool_receipt_id
            .as_ref()
            .ok_or_else(|| ChioPackageError::Inconsistent("tool receipt id missing".into()))?;
        let receipt = package
            .tool_receipts
            .iter()
            .find(|receipt| &receipt.id == tool_receipt_id)
            .ok_or_else(|| ChioPackageError::Inconsistent("tool receipt missing".into()))?;

        assert_eq!(request_step.tool_args_hash, receipt.action.parameter_hash);
        if request_step.destructive {
            let governance_receipt_id =
                workflow_step
                    .governance_receipt_id
                    .as_ref()
                    .ok_or_else(|| {
                        ChioPackageError::Inconsistent("governance receipt id missing".into())
                    })?;
            let governance_receipt = package
                .governance_receipts
                .iter()
                .find(|receipt| &receipt.body.receipt_id == governance_receipt_id)
                .ok_or_else(|| {
                    ChioPackageError::Inconsistent("governance receipt missing".into())
                })?;
            let step_sha256 = canonical_sha256(&receipt.body())?;

            assert_eq!(
                request_step.step_sha256.as_deref(),
                Some(step_sha256.as_str())
            );
            assert_eq!(governance_receipt.body.step_sha256, step_sha256);
        }
    }
    Ok(())
}

#[test]
fn authority_profile_pins_fixture_runtime_policy_signer() -> Result<(), ChioPackageError> {
    let fixture_runtime_policy_key = Keypair::from_seed(&[42; 32]);
    let profile = authority_profile_document(&test_seeds())?;

    assert_eq!(
        profile.runtime_policy_issuer_public_keys,
        vec![fixture_runtime_policy_key.public_key()]
    );
    Ok(())
}

#[test]
fn runtime_artifact_package_uses_supplied_envelopes_and_steps() {
    let baseline = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let mut artifacts = runtime_artifacts_from_package(&baseline).expect("runtime artifacts");
    artifacts[0].bilateral_envelope.signatures.reverse();
    let supplied_envelope_hash =
        canonical_sha256(&artifacts[0].bilateral_envelope).expect("envelope hashes");
    artifacts[0].workflow_step.bilateral_dsse_sha256 = Some(supplied_envelope_hash.clone());
    artifacts[0].workflow_step.duration_ms = 77;
    refresh_runtime_parent_chain(&mut artifacts);
    let supplied_steps = canonical_string(
        &artifacts
            .iter()
            .map(|artifact| &artifact.workflow_step)
            .collect::<Vec<_>>(),
    )
    .expect("steps canonicalize");
    let supplied_signature_order = artifacts[0].bilateral_envelope.signatures.clone();

    let package =
        proof_package_from_runtime_artifacts(&test_seeds(), artifacts).expect("package builds");

    assert_eq!(
        package.bilateral_envelopes[0].signatures,
        supplied_signature_order
    );
    assert_eq!(package.workflow_receipt.steps[0].duration_ms, 77);
    assert_eq!(
        package.workflow_receipt.steps[0]
            .bilateral_dsse_sha256
            .as_deref(),
        Some(supplied_envelope_hash.as_str())
    );
    let packaged_steps =
        canonical_string(&package.workflow_receipt.steps.iter().collect::<Vec<_>>())
            .expect("steps canonicalize");
    assert_eq!(packaged_steps, supplied_steps);

    let trust_bundle_document = verifier_trust_bundle_document_for_package(&test_seeds(), &package)
        .expect("trust bundle builds");
    let trust_bundle = ChioVerifierTrustBundle::from_document(trust_bundle_document).unwrap();
    let context = verification_context();
    let report = verify_package(&package, &trust_bundle, &context)
        .expect("runtime artifact package verifies");
    assert!(report.accepted);
}

#[test]
fn reissued_governance_receipt_keeps_its_body_ref() {
    let package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let original = &package.governance_receipts[0];
    let reissued = SignedGovernanceReceipt::sign(
        original.body.clone(),
        &role_signer(
            AuthorityRole::GovernanceAuthority,
            &test_seeds().governance_authority,
        ),
    )
    .expect("governance receipt re-signs");

    // Hedged signing gives new signature bytes but the same body reference.
    assert_ne!(reissued.signature, original.signature);
    assert_eq!(
        reissued.body_ref().expect("reissued ref"),
        original.body_ref().expect("original ref")
    );
}

#[test]
fn tampered_governance_receipt_body_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    let mut body = package.governance_receipts[0].body.clone();
    body.expires_at_unix_ms -= 1;
    // A validly signed receipt whose body differs from the one the
    // bilateral envelope references.
    package.governance_receipts[0] = SignedGovernanceReceipt::sign(
        body,
        &role_signer(
            AuthorityRole::GovernanceAuthority,
            &test_seeds().governance_authority,
        ),
    )
    .expect("tampered governance receipt signs");
    let context = verification_context();

    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();

    assert!(
        error.to_string().contains("body_ref mismatch"),
        "expected governance body_ref refusal, got: {error}"
    );
}

#[test]
fn runtime_artifact_governance_ref_to_a_different_body_is_refused() {
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use chio_core_types::receipt::lineage::SignedBodyRef;

    let baseline = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let mut artifacts = runtime_artifacts_from_package(&baseline).expect("runtime artifacts");
    let index = artifacts
        .iter()
        .position(|artifact| artifact.workflow_step.governance_receipt_id.is_some())
        .expect("a destructive step carries a governance receipt");
    let envelope = &mut artifacts[index].bilateral_envelope;
    let (mut statement, _) = envelope.decode_statement().expect("statement decodes");
    let governance_ref = statement
        .predicate
        .governance_receipt_ref
        .as_mut()
        .expect("governance ref present");
    // Same receipt id and kernel, but a reference to some other body.
    let mut other_body = baseline.governance_receipts[0].body.clone();
    other_body.expires_at_unix_ms -= 1;
    governance_ref.body_ref = SignedBodyRef::from_export_parts(
        &baseline.governance_receipts[0].body.schema,
        &baseline.governance_receipts[0].signer,
        &other_body,
    )
    .expect("other body ref");
    envelope.payload =
        BASE64_STANDARD.encode(statement.canonical_bytes().expect("statement encodes"));
    artifacts[index].workflow_step.bilateral_dsse_sha256 =
        Some(canonical_sha256(&artifacts[index].bilateral_envelope).expect("envelope hashes"));
    refresh_runtime_parent_chain(&mut artifacts);

    let error = proof_package_from_runtime_artifacts(&test_seeds(), artifacts).unwrap_err();

    assert_eq!(
        error.to_string(),
        ChioPackageError::Workflow(format!(
            "runtime step {index} governance ref does not match issued receipt"
        ))
        .to_string()
    );
}

#[test]
fn runtime_artifact_package_rejects_step_dsse_hash_mismatch() {
    let baseline = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let mut artifacts = runtime_artifacts_from_package(&baseline).expect("runtime artifacts");
    artifacts[0].workflow_step.bilateral_dsse_sha256 = Some("0".repeat(64));

    let error = proof_package_from_runtime_artifacts(&test_seeds(), artifacts).unwrap_err();

    assert!(error.to_string().contains("DSSE hash"));
}

#[test]
fn runtime_artifact_package_rejects_step_consistency_anchor_mismatch() {
    let baseline = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let mut artifacts = runtime_artifacts_from_package(&baseline).expect("runtime artifacts");
    artifacts[0].workflow_step.consistency_anchor =
        Some("chio:consistency:wf-chio-refund-001:wrong".to_string());
    refresh_runtime_parent_chain(&mut artifacts);

    let error = proof_package_from_runtime_artifacts(&test_seeds(), artifacts).unwrap_err();

    assert!(error.to_string().contains("consistency anchor"));
}

#[test]
fn runtime_receipt_package_rejects_cross_workflow_action_payload() -> Result<(), ChioPackageError> {
    let baseline = fresh_proof_package(&test_seeds())?;
    let mut receipts = baseline.tool_receipts;
    let mut body = receipts[0].body();
    body.action = ToolCallAction::from_parameters(serde_json::json!({
        "workflowId": "wf-other",
        "caseRef": CASE_REF,
        "tool": VENDORS[0].tool_name,
    }))
    .map_err(|error| ChioPackageError::Inconsistent(error.to_string()))?;
    receipts[0] = ChioReceipt::sign(body, &test_seeds().vendor_receipt_signer(0)?)
        .map_err(|error| ChioPackageError::Inconsistent(error.to_string()))?;

    let Err(error) = proof_package_from_runtime_receipts(&test_seeds(), receipts) else {
        return Err(ChioPackageError::Inconsistent(
            "cross-workflow receipt was accepted".to_string(),
        ));
    };

    assert!(error.to_string().contains("workflow"));
    Ok(())
}

#[test]
fn missing_ladder_ref_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).unwrap();
    // Hedged signatures differ per build, so the trust bundle is
    // derived from this package before any mutation.
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    package
        .workflow_intersection
        .pairwise_intersection_refs
        .retain(|peer| peer.peer_kernel_id != "did:chio:vendor-a");
    let context = verification_context();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("pairwise ref") || error.to_string().contains("hash"));
}

#[test]
fn package_peer_pin_not_present_in_trust_bundle_fails_closed() {
    let package = fresh_proof_package(&test_seeds()).unwrap();
    // Hedged signatures differ per build, so the trust bundle document is
    // derived from this package.
    let mut document = verifier_trust_bundle_document_for_package(&test_seeds(), &package).unwrap();
    document
        .peers
        .retain(|binding| binding.kernel_id != "did:chio:vendor-a");
    let trust_bundle = ChioVerifierTrustBundle::from_document(document).unwrap();
    let context = verification_context();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("did:chio:vendor-a"));
    assert!(error.to_string().contains("trusted"));
}

#[test]
fn workflow_intersection_hash_mismatch_fails_closed() {
    let package = fresh_proof_package(&test_seeds()).unwrap();
    // Hedged signatures differ per build, so the trust bundle document is
    // derived from this package.
    let mut document = verifier_trust_bundle_document_for_package(&test_seeds(), &package).unwrap();
    document.workflow_intersections[0].sha256 = "f".repeat(64);
    let trust_bundle = ChioVerifierTrustBundle::from_document(document).unwrap();
    let context = verification_context();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("workflow intersection"));
}

#[test]
fn stale_lease_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).unwrap();
    // Hedged signatures differ per build, so the trust bundle is
    // derived from this package before any mutation.
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    package.capability_leases[0].body.expires_at_unix_ms = GENERATED_AT_UNIX_MS;
    package.lease_scope_bindings[0].expires_at_unix_ms = GENERATED_AT_UNIX_MS;
    package.capability_leases[0].body.scope_digest = package.lease_scope_bindings[0]
        .scope_digest()
        .expect("scope digest rebuilds");
    package.capability_leases[0] = SignedExportEnvelope::sign(
        package.capability_leases[0].body.clone(),
        &role_signer(AuthorityRole::Capability, &test_seeds().lease_authority),
    )
    .expect("lease re-signs");
    let context = verification_context();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("expired") || error.to_string().contains("signature"));
}

#[test]
fn mismatched_governance_receipt_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).unwrap();
    // Hedged signatures differ per build, so the trust bundle is
    // derived from this package before any mutation.
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    package.governance_receipts[0].body.workflow_id = "wf-other".to_string();
    let context = verification_context();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("signature") || error.to_string().contains("workflow"));
}

#[test]
fn tampered_step_parent_hash_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).unwrap();
    // Hedged signatures differ per build, so the trust bundle is
    // derived from this package before any mutation.
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    package.workflow_receipt.steps[1].parent_receipt_sha256 = Some("0".repeat(64));
    resign_workflow_receipt(&test_seeds(), &mut package).expect("workflow resigns");
    let context = verification_context();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(
        error.to_string().contains("parent hash")
            || error.to_string().contains("workflow intersection")
    );
}

#[test]
fn bad_vendor_signature_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).unwrap();
    // Hedged signatures differ per build, so the trust bundle is
    // derived from this package before any mutation.
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    package.workflow_receipt.vendor_signatures[0].signature = Keypair::from_seed(&[99; 32])
        .sign_exempt(
            chio_core_types::crypto::ExemptFormat::JwsSigningInput,
            b"bm90.dGhlLXdvcmtmbG93LWJvZHk",
        )
        .unwrap();
    let context = verification_context();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("vendor signature"));
}

#[test]
fn unsupported_claims_fail_closed() {
    let mut package = fresh_proof_package(&test_seeds()).unwrap();
    // Hedged signatures differ per build, so the trust bundle is
    // derived from this package before any mutation.
    let trust_bundle = trust_bundle_for(&test_seeds(), &package);
    package.claims.zkvm = true;
    let context = verification_context();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("zkVM"));
}

#[test]
fn committed_fixtures_verify() {
    let package =
        proof_package_from_json(include_str!("../fixtures/buyer-auditor-proof-package.json"))
            .expect("package fixture parses");
    let trust_bundle =
        verifier_trust_bundle_from_json(include_str!("../fixtures/verifier-trust-bundle.json"))
            .expect("verifier trust bundle fixture parses");
    let context =
        verification_context_from_json(include_str!("../fixtures/verification-context.json"))
            .expect("verification context fixture parses");
    let report =
        verify_package(&package, &trust_bundle, &context).expect("package fixture verifies");
    let committed_report =
        verifier_report_from_json(include_str!("../fixtures/verifier-report.json"))
            .expect("report fixture parses");
    assert_eq!(report, committed_report);
}

#[test]
fn step_tool_receipt_mismatch_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    package.workflow_receipt.steps[0].tool_receipt_id =
        package.workflow_receipt.steps[1].tool_receipt_id.clone();
    resign_workflow_receipt(&test_seeds(), &mut package).expect("workflow resigns");
    let context = verification_context();
    let trust_bundle = rebuild_verifier_material(&mut package);

    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("tool receipt"));
}

#[test]
fn step_output_hash_mismatch_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    package.workflow_receipt.steps[0].output_hash = Some("0".repeat(64));
    resign_workflow_receipt(&test_seeds(), &mut package).expect("workflow resigns");
    let context = verification_context();
    let trust_bundle = rebuild_verifier_material(&mut package);

    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("output hash"));
}

#[test]
fn step_consistency_anchor_mismatch_fails_closed() {
    let mut package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    package.workflow_receipt.steps[0].consistency_anchor =
        Some("chio:consistency:wf-chio-refund-001:wrong".to_string());
    resign_workflow_receipt(&test_seeds(), &mut package).expect("workflow resigns");
    let context = verification_context();
    let trust_bundle = rebuild_verifier_material(&mut package);

    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("consistency anchor"));
}

#[test]
fn bilateral_envelope_deny_verdict_fails_package_verification() {
    let mut package = fresh_proof_package(&test_seeds()).expect("fresh package builds");
    let seeds = test_seeds();
    let buyer_key = keypair(&seeds.buyer_dsse);
    let vendor_key = keypair(&seeds.vendors[0].dsse);
    resign_bilateral_envelope_unanimous_deny(
        &mut package.bilateral_envelopes[0],
        &buyer_key,
        &vendor_key,
    )
    .expect("deny bilateral envelope resigns");
    package.workflow_receipt.steps[0].bilateral_dsse_sha256 =
        Some(canonical_sha256(&package.bilateral_envelopes[0]).expect("envelope hash computes"));
    refresh_workflow_step_parent_chain(&mut package.workflow_receipt.steps)
        .expect("step parent chain refreshes");
    resign_workflow_receipt(&test_seeds(), &mut package).expect("workflow resigns");
    let context = verification_context();
    let trust_bundle = rebuild_verifier_material(&mut package);

    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("bilateral envelope policy verdict"),
        "expected admission gate failure, got: {message}"
    );
    assert!(
        message.contains("deny"),
        "expected deny verdict, got: {message}"
    );
}

fn trust_bundle_for(
    seeds: &LoopbackRoleSeeds,
    package: &ChioProofPackage,
) -> ChioVerifierTrustBundle {
    ChioVerifierTrustBundle::from_document(
        verifier_trust_bundle_document_for_package(seeds, package)
            .expect("trust bundle document builds"),
    )
    .expect("trust bundle builds")
}
