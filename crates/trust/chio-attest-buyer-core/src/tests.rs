use crate::context::*;
use crate::error::*;
use crate::proof_package::*;
use crate::report::*;
use crate::trust_bundle::*;
use crate::validation::*;
use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_core_types::receipt::lineage::SignedExportEnvelope;
use chio_governance::authorization::SignedGovernanceReceipt;
use chio_governance::lease::SignedCapabilityLease;

#[test]
fn lower_sha256_hex_helper_accepts_exact_lowercase_digest_only() {
    assert!(is_lower_sha256_hex(&"a".repeat(64)));
    assert!(!is_lower_sha256_hex(&"A".repeat(64)));
    assert!(!is_lower_sha256_hex(&"a".repeat(63)));
    assert!(!is_lower_sha256_hex(&format!("{}g", "a".repeat(63))));
}

fn trust_bundle_document_from_fixture() -> ChioVerifierTrustBundleDocument {
    serde_json::from_str(include_str!(
        "../../../../examples/chio-3vendor/fixtures/verifier-trust-bundle.json"
    ))
    .expect("trust bundle fixture parses")
}

fn trust_bundle_from_fixture() -> Result<ChioVerifierTrustBundle, ChioPackageError> {
    ChioVerifierTrustBundle::from_document(trust_bundle_document_from_fixture())
}

fn verification_context_from_fixture() -> ChioVerificationContext {
    verification_context_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/verification-context.json"
    ))
    .expect("verification context fixture parses")
}

fn trust_bundle_with_revocations(revoked_key_fingerprints: Vec<String>) -> ChioVerifierTrustBundle {
    let mut document = trust_bundle_document_from_fixture();
    let mut body = document.revocation.body;
    body.revoked_key_fingerprints = revoked_key_fingerprints;
    document.revocation = SignedExportEnvelope::sign(body, &revocation_signer())
        .expect("revocation checkpoint re-signs");
    ChioVerifierTrustBundle::from_document(document).expect("trust bundle parses")
}

fn role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
}

fn revocation_signer() -> RoleSigner {
    role_signer(AuthorityRole::Revocation, 11)
}

fn resign_lease(lease: &mut SignedCapabilityLease) {
    *lease = SignedExportEnvelope::sign(
        lease.body.clone(),
        &role_signer(AuthorityRole::Capability, 11),
    )
    .expect("lease re-signs");
}

fn resign_governance_receipt(receipt: &mut SignedGovernanceReceipt) {
    *receipt = SignedExportEnvelope::sign(
        receipt.body.clone(),
        &role_signer(AuthorityRole::GovernanceAuthority, 12),
    )
    .expect("governance receipt re-signs");
}

#[test]
fn committed_fixture_verifies_through_production_crate() {
    let package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let trust_bundle = trust_bundle_from_fixture().expect("trust bundle parses");
    let context = verification_context_from_fixture();
    let report =
        verify_package(&package, &trust_bundle, &context).expect("package fixture verifies");
    assert!(report.accepted);
    assert_eq!(report.schema, VERIFIER_REPORT_SCHEMA);
    assert!(report
        .checks
        .iter()
        .any(|check| check.code == "workflow.intersection"));
    let context_sha256 = verification_context_sha256(&context).expect("context hash computes");
    assert_eq!(
        report.context_sha256.as_deref(),
        Some(context_sha256.as_str())
    );
}

#[test]
fn verification_context_rejects_blank_or_padded_fields() {
    let mut context = verification_context_from_fixture();
    context.challenge = " ".to_string();
    let error = context.validate().unwrap_err();
    assert!(error.to_string().contains("verificationContext.challenge"));

    let mut context = verification_context_from_fixture();
    context.audience = format!("{} ", context.audience);
    let error = context.validate().unwrap_err();
    assert!(error.to_string().contains("verificationContext.audience"));

    let mut context = verification_context_from_fixture();
    context.proof_purpose = format!(" {}", context.proof_purpose);
    let error = context.validate().unwrap_err();
    assert!(error
        .to_string()
        .contains("verificationContext.proofPurpose"));
}

#[test]
fn proof_package_parser_rejects_treaty_bilateral_side_channel() {
    let mut package: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses as JSON");
    package["treatyBilateralEnvelopes"] = serde_json::json!([]);
    let err = proof_package_from_json(&package.to_string())
        .expect_err("canonical proof package parser must reject unknown side-channel fields");
    assert_input_field(&err, "treatyBilateralEnvelopes");
}

#[test]
fn verifier_trust_bundle_parser_rejects_unknown_fields() {
    let mut document = serde_json::to_value(trust_bundle_document_from_fixture())
        .expect("trust bundle serializes");
    document["ignoredTrustRoot"] = serde_json::json!({
        "issuer": "did:chio:ignored"
    });
    let error = verifier_trust_bundle_from_json(
        &serde_json::to_string(&document).expect("trust bundle json serializes"),
    )
    .expect_err("trust bundle parser accepted unknown top-level trust field");
    assert_input_field(&error, "ignoredTrustRoot");

    let mut nested = serde_json::to_value(trust_bundle_document_from_fixture())
        .expect("trust bundle serializes");
    nested["leaseAuthorities"][0]["shadowStatus"] = serde_json::json!("active");
    let error = verifier_trust_bundle_from_json(
        &serde_json::to_string(&nested).expect("trust bundle json serializes"),
    )
    .expect_err("trust bundle parser accepted unknown nested authority field");
    assert_input_field(&error, "shadowStatus");
}

#[test]
fn verifier_report_parses_through_production_api() {
    let report = verifier_report_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/verifier-report.json"
    ))
    .expect("report fixture parses");
    assert!(report.accepted);
    assert_eq!(report.schema, VERIFIER_REPORT_SCHEMA);
    assert!(report.context_sha256.is_some());
    assert!(report.revocation_epoch_height.is_some());
}

#[test]
fn verifier_trust_bundle_may_contain_unrelated_trust_roots() {
    let package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let mut document = trust_bundle_document_from_fixture();

    let mut extra_peer = document.peers[0].clone();
    extra_peer.kernel_id = "did:chio:unrelated-peer".to_string();
    extra_peer.ladder_manifest_ref.manifest_id = "ladder:unrelated:v1".to_string();
    document.peers.push(extra_peer);

    let mut extra_vendor = document.vendors[0].clone();
    extra_vendor.vendor_id = "vendor-unrelated".to_string();
    document.vendors.push(extra_vendor);

    let trust_bundle =
        ChioVerifierTrustBundle::from_document(document).expect("trust bundle parses");
    let context = verification_context_from_fixture();
    let report =
        verify_package(&package, &trust_bundle, &context).expect("package fixture verifies");

    assert!(report.accepted);
}

#[test]
fn verifier_trust_bundle_requires_signed_fresh_revocation_checkpoint() {
    let mut document = serde_json::to_value(trust_bundle_document_from_fixture())
        .expect("trust bundle serializes");
    assert_eq!(
        document["schema"],
        serde_json::Value::String(VERIFIER_TRUST_BUNDLE_SCHEMA.to_string())
    );

    document["revocation"]["body"]["expiresAtUnixMs"] =
        serde_json::Value::Number(serde_json::Number::from(1_u64));
    let error = verifier_trust_bundle_from_json(
        &serde_json::to_string(&document).expect("trust bundle json serializes"),
    )
    .unwrap_err();
    assert!(error.to_string().contains("revocation"));

    let mut unsigned = serde_json::to_value(trust_bundle_document_from_fixture())
        .expect("trust bundle serializes");
    unsigned["revocation"]["signature"] = serde_json::Value::String("00".to_string());
    let error = verifier_trust_bundle_from_json(
        &serde_json::to_string(&unsigned).expect("trust bundle json serializes"),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ChioPackageError::Input(chio_core_types::canonical::UntrustedJsonError::Decode(_))
    ));
}

#[test]
fn revocation_checkpoint_must_cover_verifier_context() {
    let package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let context = verification_context_from_fixture();
    let mut document = trust_bundle_document_from_fixture();
    let mut body = document.revocation.body;
    body.expires_at_unix_ms = context.expires_at_unix_ms - 1;
    document.revocation = SignedExportEnvelope::sign(body, &revocation_signer())
        .expect("revocation checkpoint re-signs");
    let trust_bundle = ChioVerifierTrustBundle::from_document(document)
        .expect("trust bundle remains structurally valid");

    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("revocation checkpoint"));
    assert!(error.to_string().contains("stale"));
}

#[test]
fn revoked_trust_roots_fail_closed() {
    let package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let context = verification_context_from_fixture();

    let revoked_peer = package.peer_ladder_bindings[1].public_key.id().to_hex();
    let trust_bundle = trust_bundle_with_revocations(vec![revoked_peer]);
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("revoked"));

    let revoked_vendor = package.vendor_keys[0].public_key.id().to_hex();
    let trust_bundle = trust_bundle_with_revocations(vec![revoked_vendor]);
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("revoked"));
}

#[test]
fn revoked_authority_roots_fail_closed() {
    let package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let context = verification_context_from_fixture();
    let document = trust_bundle_document_from_fixture();

    let revoked_lease_authority = document.lease_authorities[0].public_key.id().to_hex();
    let trust_bundle = trust_bundle_with_revocations(vec![revoked_lease_authority]);
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("revoked"));

    let revoked_governance_authority = document.governance_authorities[0].public_key.id().to_hex();
    let trust_bundle = trust_bundle_with_revocations(vec![revoked_governance_authority]);
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("revoked"));
}

#[test]
fn authority_lifecycle_and_artifact_time_windows_fail_closed() {
    let package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let context = verification_context_from_fixture();
    let mut document = trust_bundle_document_from_fixture();
    document.lease_authorities[0].valid_from_unix_ms = Some(1);
    document.lease_authorities[0].valid_until_unix_ms = Some(2);
    let trust_bundle =
        ChioVerifierTrustBundle::from_document(document).expect("trust bundle parses");
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("not active"));

    let mut inactive = trust_bundle_document_from_fixture();
    inactive.governance_authorities[0].status = Some(ChioAuthorityStatus::Inactive);
    let error = ChioVerifierTrustBundle::from_document(inactive).unwrap_err();
    assert!(error.to_string().contains("status"));

    let mut future_package = package.clone();
    future_package.lease_scope_bindings[0].issued_at_unix_ms = 1_766_000_010_000;
    future_package.capability_leases[0].body.issued_at_unix_ms = 1_766_000_010_000;
    future_package.capability_leases[0].body.scope_digest = future_package.lease_scope_bindings[0]
        .scope_digest()
        .expect("scope digest rebuilds");
    resign_lease(&mut future_package.capability_leases[0]);
    let trust_bundle = trust_bundle_from_fixture().expect("trust bundle parses");
    let error = verify_package(&future_package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("future"));

    let mut outside_lease = package;
    outside_lease.governance_receipts[0].body.expires_at_unix_ms =
        outside_lease.capability_leases[2].body.expires_at_unix_ms + 1;
    resign_governance_receipt(&mut outside_lease.governance_receipts[0]);
    let error = verify_package(&outside_lease, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("outside lease"));
}

#[test]
fn expired_verification_context_fails_closed() {
    let package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let trust_bundle = trust_bundle_from_fixture().expect("trust bundle parses");
    let mut context = verification_context_from_fixture();
    context.expires_at_unix_ms = 1_766_000_000_000;
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("expired"));
}

#[test]
fn verifier_trust_bundle_rejects_empty_and_duplicate_documents() {
    let mut empty = trust_bundle_document_from_fixture();
    empty.revocation_authorities.clear();
    let error = ChioVerifierTrustBundle::from_document(empty).unwrap_err();
    assert!(error.to_string().contains("must contain"));

    let mut duplicate_peer = trust_bundle_document_from_fixture();
    duplicate_peer.peers.push(duplicate_peer.peers[0].clone());
    let error = ChioVerifierTrustBundle::from_document(duplicate_peer).unwrap_err();
    assert!(error.to_string().contains("duplicate trusted peer"));

    let mut duplicate_vendor = trust_bundle_document_from_fixture();
    duplicate_vendor
        .vendors
        .push(duplicate_vendor.vendors[0].clone());
    let error = ChioVerifierTrustBundle::from_document(duplicate_vendor).unwrap_err();
    assert!(error.to_string().contains("duplicate trusted vendor"));

    let mut duplicate_action = trust_bundle_document_from_fixture();
    duplicate_action
        .action_classes
        .push(duplicate_action.action_classes[0].clone());
    let error = ChioVerifierTrustBundle::from_document(duplicate_action).unwrap_err();
    assert!(error.to_string().contains("duplicate trusted action class"));

    let mut duplicate_intersection = trust_bundle_document_from_fixture();
    duplicate_intersection
        .workflow_intersections
        .push(duplicate_intersection.workflow_intersections[0].clone());
    let error = ChioVerifierTrustBundle::from_document(duplicate_intersection).unwrap_err();
    assert!(error
        .to_string()
        .contains("duplicate trusted workflow intersection"));
}

#[test]
fn verifier_trust_bundle_requires_reference_workflow_classes() {
    let mut missing_grant = trust_bundle_document_from_fixture();
    missing_grant
        .action_classes
        .retain(|class| class.action_class_id != WORKFLOW_GRANT_ISSUE_ACTION_CLASS_ID);
    let error = ChioVerifierTrustBundle::from_document(missing_grant).unwrap_err();
    assert!(error
        .to_string()
        .contains(WORKFLOW_GRANT_ISSUE_ACTION_CLASS_ID));

    let mut missing_aggregate = trust_bundle_document_from_fixture();
    missing_aggregate
        .action_classes
        .retain(|class| class.action_class_id != WORKFLOW_AGGREGATE_PUBLISH_ACTION_CLASS_ID);
    let error = ChioVerifierTrustBundle::from_document(missing_aggregate).unwrap_err();
    assert!(error
        .to_string()
        .contains(WORKFLOW_AGGREGATE_PUBLISH_ACTION_CLASS_ID));
}

#[test]
fn verifier_trust_bundle_v3_requires_authority_roots() {
    let mut document = serde_json::to_value(trust_bundle_document_from_fixture())
        .expect("trust bundle serializes");
    document["leaseAuthorities"] = serde_json::Value::Array(Vec::new());
    document["governanceAuthorities"] = serde_json::Value::Array(Vec::new());

    let error = verifier_trust_bundle_from_json(
        &serde_json::to_string(&document).expect("trust bundle json serializes"),
    )
    .unwrap_err();
    assert!(error.to_string().contains("authorit"));
}

#[test]
fn forged_lease_signer_fails_even_when_embedded_signature_is_valid() {
    let mut package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let trust_bundle = trust_bundle_from_fixture().expect("trust bundle parses");
    let forged_key = role_signer(AuthorityRole::Capability, 88);
    package.capability_leases[0] =
        SignedExportEnvelope::sign(package.capability_leases[0].body.clone(), &forged_key)
            .expect("lease re-signs");

    let context = verification_context_from_fixture();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("lease authority"));
}

#[test]
fn forged_governance_signer_fails_even_when_embedded_signature_is_valid() {
    let mut package = proof_package_from_json(include_str!(
        "../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json"
    ))
    .expect("package fixture parses");
    let trust_bundle = trust_bundle_from_fixture().expect("trust bundle parses");
    let forged_key = role_signer(AuthorityRole::GovernanceAuthority, 89);
    package.governance_receipts[0] =
        SignedExportEnvelope::sign(package.governance_receipts[0].body.clone(), &forged_key)
            .expect("governance receipt re-signs");

    let context = verification_context_from_fixture();
    let error = verify_package(&package, &trust_bundle, &context).unwrap_err();
    assert!(error.to_string().contains("governance authority"));
}

#[test]
fn trust_readers_reject_duplicates_before_projection_and_keep_sources() {
    let raw = r#"{"schema":"secret-sentinel","schema":"replacement"}"#;
    for result in [
        verification_context_from_json(raw).map(|_| ()),
        proof_package_from_json(raw).map(|_| ()),
        verifier_report_from_json(raw).map(|_| ()),
        verifier_trust_bundle_from_json(raw).map(|_| ()),
    ] {
        let error = result.expect_err("duplicate input must fail");
        assert!(matches!(
            error,
            ChioPackageError::Input(chio_core_types::canonical::UntrustedJsonError::SignedInput(
                _
            ))
        ));
        assert!(!format!("{error} {error:?}").contains("secret-sentinel"));
        assert!(std::error::Error::source(&error).is_some());
    }
}

#[test]
fn trust_context_preserves_full_width_native_time_and_applies_bound_first() {
    let mut context = verification_context_from_fixture();
    context.issued_at_unix_ms = u64::MAX - 1;
    context.expires_at_unix_ms = u64::MAX;
    let parsed =
        verification_context_from_json(&verification_context_json(&context).unwrap()).unwrap();
    assert_eq!(parsed.expires_at_unix_ms, u64::MAX);
    assert_eq!(
        verification_context_sha256(&parsed).unwrap(),
        verification_context_sha256(&context).unwrap()
    );
    let raw = " ".repeat(crate::input::MAX_DOCUMENT_BYTES + 1);
    assert!(matches!(
        proof_package_from_json(&raw),
        Err(ChioPackageError::Input(
            chio_core_types::canonical::UntrustedJsonError::TooLarge { .. }
        ))
    ));
}

#[test]
fn proof_package_rejects_ambiguous_nested_receipt_parameters() {
    let raw =
        include_str!("../../../../examples/chio-3vendor/fixtures/buyer-auditor-proof-package.json");
    let ambiguous = raw.replacen(
        "\"parameters\": {",
        "\"parameters\": {\"shadow\":1,\"shadow\":2,",
        1,
    );
    assert_ne!(ambiguous, raw);
    assert!(matches!(
        proof_package_from_json(&ambiguous),
        Err(ChioPackageError::Input(
            chio_core_types::canonical::UntrustedJsonError::SignedInput(_)
        ))
    ));
}

fn assert_input_field(error: &ChioPackageError, field: &str) {
    let ChioPackageError::Input(chio_core_types::canonical::UntrustedJsonError::Decode(cause)) =
        error
    else {
        panic!("expected typed JSON rejection: {error:?}");
    };
    assert!(cause.to_string().contains(field));
    assert!(!format!("{error} {error:?}").contains(field));
}
