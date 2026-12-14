use super::*;
use crate::capability::{
    runtime_attestation::{RuntimeAssuranceTier, RuntimeAttestationEvidence},
    trust_policy::{AttestationTrustPolicy, AttestationTrustRule},
    workload_identity::{WorkloadCredentialKind, WorkloadIdentity, WorkloadIdentityScheme},
};
use crate::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner, Signer};
use crate::receipt::lineage::SignedExportEnvelope;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use chio_test_support::prelude::*;

fn test_signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, std::sync::Arc::new(Keypair::generate()))
}

fn enrolled(signer: &RoleSigner) -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([(signer.role(), signer.public_key().test_unwrap())]).test_unwrap()
}

#[path = "tests/authentication.rs"]
mod authentication;

fn sample_evidence() -> RuntimeAttestationEvidence {
    RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
        verifier: "https://maa.contoso.test".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "abc123".to_string(),
        runtime_identity: Some("spiffe://contoso.test/runtime/worker".to_string()),
        workload_identity: Some(WorkloadIdentity {
            scheme: WorkloadIdentityScheme::Spiffe,
            credential_kind: WorkloadCredentialKind::Uri,
            uri: "spiffe://contoso.test/runtime/worker".to_string(),
            trust_domain: "contoso.test".to_string(),
            path: "/runtime/worker".to_string(),
        }),
        claims: Some(json!({
            "azureMaa": {
                "attestationType": "sgx"
            }
        })),
    }
}

fn sample_trust_policy() -> AttestationTrustPolicy {
    AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "azure-contoso".to_string(),
            schema: AZURE_MAA_ATTESTATION_SCHEMA.to_string(),
            verifier: "https://maa.contoso.test".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::AzureMaa),
            max_evidence_age_seconds: Some(120),
            allowed_attestation_types: vec!["sgx".to_string()],
            required_assertions: BTreeMap::new(),
        }],
    }
}

fn sample_nitro_evidence() -> RuntimeAttestationEvidence {
    RuntimeAttestationEvidence {
        schema: AWS_NITRO_ATTESTATION_SCHEMA.to_string(),
        verifier: "https://nitro.aws.example/".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "nitro-digest-1".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(json!({
            "awsNitro": {
                "moduleId": "nitro-enclave-1",
                "digest": "sha384:nitro-measurement",
                "pcrs": {"0": "0123"}
            }
        })),
    }
}

fn sample_nitro_trust_policy() -> AttestationTrustPolicy {
    AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "aws-nitro-contoso".to_string(),
            schema: AWS_NITRO_ATTESTATION_SCHEMA.to_string(),
            verifier: "https://nitro.aws.example".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::AwsNitro),
            max_evidence_age_seconds: Some(120),
            allowed_attestation_types: Vec::new(),
            required_assertions: BTreeMap::from([
                ("moduleId".to_string(), "nitro-enclave-1".to_string()),
                ("digest".to_string(), "sha384:nitro-measurement".to_string()),
            ]),
        }],
    }
}

fn empty_import_policy() -> RuntimeAttestationImportedAppraisalPolicy {
    RuntimeAttestationImportedAppraisalPolicy {
        trusted_issuers: Vec::new(),
        trusted_signer_ids: BTreeSet::new(),
        allowed_verifier_families: Vec::new(),
        max_result_age_seconds: None,
        max_evidence_age_seconds: None,
        maximum_effective_tier: None,
        required_claims: BTreeMap::new(),
    }
}

fn sample_appraisal_result() -> RuntimeAttestationAppraisalResult {
    let appraisal = derive_runtime_attestation_appraisal(&sample_evidence())
        .test_expect("derive sample appraisal");
    let report = RuntimeAttestationAppraisalReport {
        schema: RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA.to_string(),
        generated_at: 150,
        appraisal,
        policy_outcome: RuntimeAttestationPolicyOutcome {
            trust_policy_configured: false,
            accepted: true,
            effective_tier: RuntimeAssuranceTier::Attested,
            reason: None,
        },
    };
    RuntimeAttestationAppraisalResult::from_report("did:chio:test:issuer", &report)
        .test_expect("result from sample report")
}

#[test]
fn verified_runtime_attestation_record_requires_local_trust_boundary_for_tier_promotion() {
    let verified =
        verify_runtime_attestation_record(&sample_evidence(), None, 150).test_expect("record");

    assert_eq!(verified.verified_at, 150);
    assert_eq!(
        verified.subject.runtime_identity.as_deref(),
        Some("spiffe://contoso.test/runtime/worker")
    );
    assert_eq!(
        verified
            .workload_identity()
            .test_expect("verified record should carry canonical workload identity")
            .trust_domain,
        "contoso.test"
    );
    assert_eq!(
        verified.appraisal.effective_tier,
        RuntimeAssuranceTier::Attested
    );
    assert!(!verified.policy_outcome.trust_policy_configured);
    assert!(!verified.policy_outcome.accepted);
    assert!(!verified.is_locally_accepted());
    assert_eq!(verified.effective_tier(), RuntimeAssuranceTier::None);
    assert_eq!(
        verified.provenance.verifier_adapter,
        AZURE_MAA_VERIFIER_ADAPTER
    );
    assert_eq!(
        verified.provenance.canonical_verifier,
        "https://maa.contoso.test"
    );
    assert_eq!(verified.matched_trust_rule(), None);
    assert_eq!(
        verified.policy_outcome.effective_tier,
        RuntimeAssuranceTier::None
    );
    assert_eq!(
        verified.policy_outcome.reason.as_deref(),
        Some("runtime attestation evidence did not cross a local verified trust boundary")
    );
}

#[test]
fn signed_attestation_promotes_tier_only_with_pinned_authority_and_policy() {
    let authority = test_signer(AuthorityRole::AttestationAuthority);
    let signed = SignedExportEnvelope::sign(sample_evidence(), &authority).test_unwrap();
    let verified = verify_signed_runtime_attestation_record(
        &signed,
        &authority.public_key().test_unwrap().id(),
        &enrolled(&authority),
        Some(&sample_trust_policy()),
        150,
    )
    .test_expect("pinned authority-signed record");

    assert!(verified.policy_outcome.trust_policy_configured);
    assert!(verified.policy_outcome.accepted);
    assert!(verified.is_locally_accepted());
    assert_eq!(verified.effective_tier(), RuntimeAssuranceTier::Verified);
    assert_eq!(
        verified.provenance.verifier_family,
        AttestationVerifierFamily::AzureMaa
    );
    assert_eq!(verified.matched_trust_rule(), Some("azure-contoso"));
    assert_eq!(
        verified.policy_outcome.effective_tier,
        RuntimeAssuranceTier::Verified
    );
    assert_eq!(
        verified.policy_outcome.reason.as_deref(),
        Some("matched attestation trust rule `azure-contoso`")
    );
}

#[test]
fn signed_attestation_accepts_nitro_evidence_from_pinned_authority() {
    let evidence = sample_nitro_evidence();
    let authority = test_signer(AuthorityRole::AttestationAuthority);
    let signed = SignedExportEnvelope::sign(evidence.clone(), &authority).test_unwrap();
    let verified = verify_signed_runtime_attestation_record(
        &signed,
        &authority.public_key().test_unwrap().id(),
        &enrolled(&authority),
        Some(&sample_nitro_trust_policy()),
        150,
    )
    .test_expect("nitro record signed by the pinned authority");

    assert!(verified.is_locally_accepted());
    assert_eq!(verified.effective_tier(), RuntimeAssuranceTier::Verified);
    assert_eq!(verified.evidence_schema(), AWS_NITRO_ATTESTATION_SCHEMA);
    assert_eq!(verified.evidence_sha256(), "nitro-digest-1");
    assert_eq!(verified.canonical_verifier(), "https://nitro.aws.example");
    assert_eq!(
        verified.verifier_family(),
        AttestationVerifierFamily::AwsNitro
    );
    assert!(verified.matches_evidence(&evidence));

    let mut modified = evidence.clone();
    modified.evidence_sha256 = "nitro-digest-2".to_string();
    assert!(!verified.matches_evidence(&modified));
}

#[test]
fn runtime_attestation_import_reasons_cover_remaining_policy_fail_closed_paths() {
    let signer = test_signer(AuthorityRole::TrustServiceAttestation);
    let signed_result =
        SignedRuntimeAttestationAppraisalResult::sign(sample_appraisal_result(), &signer)
            .test_expect("sign result");

    let import = evaluate_imported_runtime_attestation_appraisal(
        &RuntimeAttestationAppraisalImportRequest {
            signed_result,
            local_policy: empty_import_policy(),
        },
        160,
        &enrolled(&signer),
    )
    .test_unwrap();

    assert_eq!(
        import.local_policy_outcome.reason_codes,
        vec![
            RuntimeAttestationImportReasonCode::NoLocalPolicy,
            RuntimeAttestationImportReasonCode::UntrustedSigner,
        ]
    );
    assert_eq!(
        import.local_policy_outcome.reasons[0].description,
        RuntimeAttestationImportReasonCode::NoLocalPolicy.description()
    );
}

#[test]
fn imported_runtime_attestation_rejects_untrusted_exporters_and_claim_policy_failures() {
    let mut result = sample_appraisal_result();
    result.exporter_policy_outcome.accepted = false;
    let signer = test_signer(AuthorityRole::TrustServiceAttestation);
    let signed_result =
        SignedRuntimeAttestationAppraisalResult::sign(result, &signer).test_expect("sign result");

    let import = evaluate_imported_runtime_attestation_appraisal(
        &RuntimeAttestationAppraisalImportRequest {
            signed_result,
            local_policy: RuntimeAttestationImportedAppraisalPolicy {
                trusted_issuers: vec!["did:chio:test:trusted".to_string()],
                trusted_signer_ids: BTreeSet::from([signer.public_key().test_unwrap().id()]),
                allowed_verifier_families: vec![AttestationVerifierFamily::GoogleAttestation],
                max_result_age_seconds: None,
                max_evidence_age_seconds: None,
                maximum_effective_tier: None,
                required_claims: BTreeMap::from([
                    (
                        RuntimeAttestationNormalizedClaimCode::ModuleId,
                        "module-1".to_string(),
                    ),
                    (
                        RuntimeAttestationNormalizedClaimCode::AttestationType,
                        "sev".to_string(),
                    ),
                ]),
            },
        },
        160,
        &enrolled(&signer),
    )
    .test_unwrap();

    assert_eq!(
        import.local_policy_outcome.disposition,
        RuntimeAttestationImportDisposition::Reject
    );
    for code in [
        RuntimeAttestationImportReasonCode::ExporterPolicyRejected,
        RuntimeAttestationImportReasonCode::UntrustedIssuer,
        RuntimeAttestationImportReasonCode::UnsupportedVerifierFamily,
        RuntimeAttestationImportReasonCode::MissingRequiredClaim,
        RuntimeAttestationImportReasonCode::ClaimMismatch,
    ] {
        assert!(import.local_policy_outcome.reason_codes.contains(&code));
        assert!(import
            .local_policy_outcome
            .reasons
            .iter()
            .any(|reason| reason.code == code && reason.description == code.description()));
    }
}

#[test]
fn normalized_claim_values_and_result_guards_cover_remaining_branch_paths() {
    assert_eq!(
        normalized_claim_value_string(&RuntimeAttestationNormalizedClaim::new(
            RuntimeAttestationNormalizedClaimCode::SecureBootState,
            Value::Bool(true),
        )),
        Some("true".to_string())
    );
    assert_eq!(
        normalized_claim_value_string(&RuntimeAttestationNormalizedClaim::new(
            RuntimeAttestationNormalizedClaimCode::ModuleId,
            Value::Number(serde_json::Number::from(7)),
        )),
        Some("7".to_string())
    );
    assert_eq!(
        normalized_claim_value_string(&RuntimeAttestationNormalizedClaim::new(
            RuntimeAttestationNormalizedClaimCode::MeasurementRegisters,
            json!({"0": "abcd"}),
        )),
        Some("{\"0\":\"abcd\"}".to_string())
    );

    let appraisal = derive_runtime_attestation_appraisal(&sample_evidence())
        .test_expect("derive appraisal for result guard test");
    let report = RuntimeAttestationAppraisalReport {
        schema: RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA.to_string(),
        generated_at: 150,
        appraisal,
        policy_outcome: RuntimeAttestationPolicyOutcome {
            trust_policy_configured: false,
            accepted: true,
            effective_tier: RuntimeAssuranceTier::Attested,
            reason: None,
        },
    };

    assert!(
        RuntimeAttestationAppraisalResult::from_report("  ", &report)
            .test_expect_err("empty issuer")
            .to_string()
            .contains("issuer must not be empty")
    );
    assert!(
        RuntimeAttestationAppraisalResult::from_report(" did:chio:test:issuer", &report)
            .test_expect_err("spaced issuer")
            .to_string()
            .contains("issuer must not contain surrounding whitespace")
    );

    let mut missing_artifact_report = report.clone();
    missing_artifact_report.appraisal.artifact = None;
    assert!(RuntimeAttestationAppraisalResult::from_report(
        "did:chio:test:issuer",
        &missing_artifact_report,
    )
    .test_expect_err("missing artifact")
    .to_string()
    .contains("missing the nested artifact"));

    assert_eq!(
        verifier_family_for_attestation_schema(ENTERPRISE_VERIFIER_ATTESTATION_SCHEMA),
        Some(AttestationVerifierFamily::EnterpriseVerifier)
    );
    assert_eq!(
        verifier_family_for_attestation_schema("urn:chio:unknown"),
        None
    );
}

#[test]
fn derive_runtime_attestation_appraisal_supports_aws_nitro_and_rejects_unknown_schema() {
    let evidence = RuntimeAttestationEvidence {
        schema: AWS_NITRO_ATTESTATION_SCHEMA.to_string(),
        verifier: "https://nitro.aws.example".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "aws-digest".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(json!({
            "awsNitro": {
                "moduleId": "nitro-enclave-1",
                "digest": "sha384:aws-measurement",
                "pcrs": {"0": "0123"}
            }
        })),
    };

    let appraisal = derive_runtime_attestation_appraisal(&evidence)
        .test_expect("aws nitro evidence should derive");
    assert_eq!(
        appraisal.verifier_family,
        AttestationVerifierFamily::AwsNitro
    );
    assert_eq!(
        appraisal.normalized_assertions["moduleId"],
        "nitro-enclave-1"
    );
    assert_eq!(
        appraisal.normalized_assertions["digest"],
        "sha384:aws-measurement"
    );
    assert_eq!(
        appraisal.normalized_assertions["pcrs"],
        json!({"0": "0123"})
    );
    let artifact = appraisal.artifact.test_expect("aws appraisal artifact");
    assert!(artifact.claims.normalized_claims.iter().any(|claim| {
        claim.code == RuntimeAttestationNormalizedClaimCode::MeasurementRegisters
            && claim.value == json!({"0": "0123"})
    }));

    let mut unsupported = sample_evidence();
    unsupported.schema = "chio.runtime-attestation.unknown.v1".to_string();
    let error = derive_runtime_attestation_appraisal(&unsupported)
        .test_expect_err("unsupported schema should fail");
    assert!(matches!(
        error,
        RuntimeAttestationAppraisalError::UnsupportedSchema { schema }
        if schema == "chio.runtime-attestation.unknown.v1"
    ));
}

#[test]
fn runtime_attestation_appraisal_copies_evidence_descriptor_fields() {
    let evidence = sample_evidence();
    let appraisal = RuntimeAttestationAppraisal::accepted(
        "azure_maa",
        AttestationVerifierFamily::AzureMaa,
        &evidence,
        BTreeMap::new(),
        BTreeMap::new(),
        vec![RuntimeAttestationAppraisalReasonCode::EvidenceVerified],
    );

    assert_eq!(appraisal.schema, RUNTIME_ATTESTATION_APPRAISAL_SCHEMA);
    assert_eq!(appraisal.evidence.schema, evidence.schema);
    assert_eq!(appraisal.evidence.verifier, evidence.verifier);
    assert_eq!(appraisal.evidence.evidence_sha256, evidence.evidence_sha256);
    assert_eq!(
        appraisal.verdict,
        RuntimeAttestationAppraisalVerdict::Accepted
    );
    assert_eq!(appraisal.effective_tier, RuntimeAssuranceTier::Attested);
    let artifact = appraisal
        .artifact
        .test_expect("accepted appraisal should carry artifact");
    assert_eq!(
        artifact.schema,
        RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_SCHEMA
    );
    assert_eq!(artifact.verifier.adapter, "azure_maa");
    assert_eq!(
        artifact.verifier.verifier_family,
        AttestationVerifierFamily::AzureMaa
    );
    assert_eq!(
        artifact.policy.verdict,
        RuntimeAttestationAppraisalVerdict::Accepted
    );
    assert_eq!(
        artifact.policy.effective_tier,
        RuntimeAssuranceTier::Attested
    );
    assert_eq!(
        appraisal.reasons,
        vec![RuntimeAttestationAppraisalReason::from_code(
            RuntimeAttestationAppraisalReasonCode::EvidenceVerified
        )]
    );
}

#[test]
fn rejected_runtime_attestation_appraisal_drops_effective_tier() {
    let evidence = sample_evidence();
    let appraisal = RuntimeAttestationAppraisal::rejected(
        "azure_maa",
        AttestationVerifierFamily::AzureMaa,
        &evidence,
        BTreeMap::new(),
        BTreeMap::new(),
        vec![RuntimeAttestationAppraisalReasonCode::PolicyRejected],
    );

    assert_eq!(
        appraisal.verdict,
        RuntimeAttestationAppraisalVerdict::Rejected
    );
    assert_eq!(appraisal.effective_tier, RuntimeAssuranceTier::None);
    assert_eq!(
        appraisal.reason_codes,
        vec![RuntimeAttestationAppraisalReasonCode::PolicyRejected]
    );
    let artifact = appraisal
        .artifact
        .test_expect("rejected appraisal should carry artifact");
    assert_eq!(
        artifact.policy.verdict,
        RuntimeAttestationAppraisalVerdict::Rejected
    );
    assert_eq!(artifact.policy.effective_tier, RuntimeAssuranceTier::None);
    assert_eq!(
        artifact.policy.reason_codes,
        vec![RuntimeAttestationAppraisalReasonCode::PolicyRejected]
    );
    assert_eq!(
        artifact.policy.reasons,
        vec![RuntimeAttestationAppraisalReason::from_code(
            RuntimeAttestationAppraisalReasonCode::PolicyRejected
        )]
    );
}

#[test]
fn derive_runtime_attestation_appraisal_supports_google_confidential_vm() {
    let evidence = RuntimeAttestationEvidence {
        schema: GOOGLE_CONFIDENTIAL_VM_ATTESTATION_SCHEMA.to_string(),
        verifier: "https://confidentialcomputing.googleapis.com".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "google-digest".to_string(),
        runtime_identity: Some(
            "//compute.googleapis.com/projects/demo/zones/us-central1-a/instances/vm-1".to_string(),
        ),
        workload_identity: None,
        claims: Some(json!({
            "googleAttestation": {
                "attestationType": "confidential_vm",
                "hardwareModel": "GCP_AMD_SEV",
                "secureBoot": "enabled"
            }
        })),
    };

    let appraisal = derive_runtime_attestation_appraisal(&evidence)
        .test_expect("google evidence should derive a canonical appraisal");
    assert_eq!(
        appraisal.verifier_family,
        AttestationVerifierFamily::GoogleAttestation
    );
    assert_eq!(
        appraisal.normalized_assertions["attestationType"],
        "confidential_vm"
    );
    assert_eq!(
        appraisal.normalized_assertions["hardwareModel"],
        "GCP_AMD_SEV"
    );
    assert_eq!(appraisal.normalized_assertions["secureBoot"], "enabled");
    let artifact = appraisal
        .artifact
        .test_expect("derived appraisal should carry artifact");
    assert_eq!(
        artifact.claims.normalized_assertions["secureBoot"],
        "enabled"
    );
    assert!(artifact.claims.normalized_claims.iter().any(|claim| {
        claim.code == RuntimeAttestationNormalizedClaimCode::SecureBootState
            && claim.category == RuntimeAttestationNormalizedClaimCategory::Configuration
            && claim.provenance == RuntimeAttestationClaimProvenance::VendorClaims
            && claim.value == Value::String("enabled".to_string())
    }));
    assert_eq!(
        artifact.verifier.adapter,
        GOOGLE_CONFIDENTIAL_VM_VERIFIER_ADAPTER
    );
}

#[test]
fn derive_runtime_attestation_appraisal_supports_enterprise_verifier() {
    let evidence = RuntimeAttestationEvidence {
        schema: ENTERPRISE_VERIFIER_ATTESTATION_SCHEMA.to_string(),
        verifier: "https://attest.contoso.example".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "enterprise-digest".to_string(),
        runtime_identity: Some("spiffe://chio.example/workloads/enterprise".to_string()),
        workload_identity: Some(
            WorkloadIdentity::parse_spiffe_uri("spiffe://chio.example/workloads/enterprise")
                .test_expect("parse enterprise workload identity"),
        ),
        claims: Some(json!({
            "enterpriseVerifier": {
                "attestationType": "enterprise_confidential_vm",
                "hardwareModel": "AMD_SEV_SNP",
                "secureBoot": "enabled",
                "digest": "sha384:enterprise-measurement",
                "pcrs": {
                    "0": "8f7f1be8"
                }
            }
        })),
    };

    let appraisal = derive_runtime_attestation_appraisal(&evidence)
        .test_expect("enterprise evidence should derive a canonical appraisal");
    assert_eq!(
        appraisal.verifier_family,
        AttestationVerifierFamily::EnterpriseVerifier
    );
    assert_eq!(
        appraisal.normalized_assertions["attestationType"],
        "enterprise_confidential_vm"
    );
    assert_eq!(
        appraisal.normalized_assertions["hardwareModel"],
        "AMD_SEV_SNP"
    );
    assert_eq!(appraisal.normalized_assertions["secureBoot"], "enabled");
    assert_eq!(
        appraisal.normalized_assertions["digest"],
        "sha384:enterprise-measurement"
    );
    let artifact = appraisal
        .artifact
        .test_expect("derived appraisal should carry artifact");
    assert_eq!(artifact.verifier.adapter, ENTERPRISE_VERIFIER_ADAPTER);
    assert!(artifact.claims.normalized_claims.iter().any(|claim| {
        claim.code == RuntimeAttestationNormalizedClaimCode::MeasurementDigest
            && claim.value == Value::String("sha384:enterprise-measurement".to_string())
    }));
}

#[test]
fn runtime_attestation_appraisal_inventory_lists_supported_bridges() {
    let inventory = runtime_attestation_appraisal_artifact_inventory();

    assert_eq!(
        inventory.schema,
        RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_INVENTORY_SCHEMA
    );
    assert_eq!(inventory.entries.len(), 4);
    assert!(inventory
        .entries
        .iter()
        .any(
            |entry| entry.attestation_schema == AZURE_MAA_ATTESTATION_SCHEMA
                && entry.vendor_claim_namespace == "azureMaa"
        ));
    assert!(inventory
        .entries
        .iter()
        .any(
            |entry| entry.attestation_schema == AWS_NITRO_ATTESTATION_SCHEMA
                && entry.vendor_claim_namespace == "awsNitro"
        ));
    assert!(inventory
        .entries
        .iter()
        .any(
            |entry| entry.attestation_schema == GOOGLE_CONFIDENTIAL_VM_ATTESTATION_SCHEMA
                && entry.vendor_claim_namespace == "googleAttestation"
        ));
    assert!(inventory
        .entries
        .iter()
        .any(
            |entry| entry.attestation_schema == ENTERPRISE_VERIFIER_ATTESTATION_SCHEMA
                && entry.vendor_claim_namespace == "enterpriseVerifier"
        ));
    assert!(inventory.entries.iter().any(|entry| {
        entry.attestation_schema == AWS_NITRO_ATTESTATION_SCHEMA
            && entry
                .normalized_claim_codes
                .contains(&RuntimeAttestationNormalizedClaimCode::MeasurementDigest)
    }));
}

#[test]
fn runtime_attestation_claim_vocabulary_lists_portable_codes() {
    let vocabulary = runtime_attestation_normalized_claim_vocabulary();

    assert_eq!(
        vocabulary.schema,
        RUNTIME_ATTESTATION_NORMALIZED_CLAIM_VOCABULARY_SCHEMA
    );
    assert!(vocabulary.entries.iter().any(|entry| {
        entry.code == RuntimeAttestationNormalizedClaimCode::SecureBootState
            && entry.category == RuntimeAttestationNormalizedClaimCategory::Configuration
            && entry
                .supported_verifier_families
                .contains(&AttestationVerifierFamily::GoogleAttestation)
    }));
    assert!(vocabulary.entries.iter().any(|entry| {
        entry.code == RuntimeAttestationNormalizedClaimCode::MeasurementDigest
            && entry
                .supported_verifier_families
                .contains(&AttestationVerifierFamily::EnterpriseVerifier)
    }));
}

#[test]
fn runtime_attestation_normalized_claim_rejects_unknown_fields() {
    let claim = RuntimeAttestationNormalizedClaim::new(
        RuntimeAttestationNormalizedClaimCode::SecureBootState,
        json!("enabled"),
    );
    let mut value = serde_json::to_value(&claim).test_unwrap();
    value
        .as_object_mut()
        .test_expect("claim serializes as an object")
        .insert("legacyAssertionKey".to_string(), json!("secureBoot"));

    let error = serde_json::from_value::<RuntimeAttestationNormalizedClaim>(value)
        .test_expect_err("unknown claim field");
    assert!(error
        .to_string()
        .starts_with("unknown field `legacyAssertionKey`"));

    let entry = runtime_attestation_normalized_claim_vocabulary()
        .entries
        .into_iter()
        .next()
        .test_expect("vocabulary has entries");
    let mut value = serde_json::to_value(&entry).test_unwrap();
    value
        .as_object_mut()
        .test_expect("vocabulary entry serializes as an object")
        .insert("legacyAssertionKey".to_string(), json!("attestationType"));

    let error = serde_json::from_value::<RuntimeAttestationNormalizedClaimVocabularyEntry>(value)
        .test_expect_err("unknown vocabulary field");
    assert!(error
        .to_string()
        .starts_with("unknown field `legacyAssertionKey`"));
}

#[test]
fn runtime_attestation_reason_taxonomy_lists_structured_reasons() {
    let taxonomy = runtime_attestation_reason_taxonomy();

    assert_eq!(taxonomy.schema, RUNTIME_ATTESTATION_REASON_TAXONOMY_SCHEMA);
    assert!(taxonomy.entries.iter().any(|entry| {
        entry.code == RuntimeAttestationAppraisalReasonCode::EvidenceVerified
            && entry.group == RuntimeAttestationAppraisalReasonGroup::Verification
            && entry.disposition == RuntimeAttestationAppraisalReasonDisposition::Pass
    }));
    assert!(taxonomy.entries.iter().any(|entry| {
        entry.code == RuntimeAttestationAppraisalReasonCode::UnsupportedClaimMapping
            && entry.group == RuntimeAttestationAppraisalReasonGroup::Compatibility
            && entry.disposition == RuntimeAttestationAppraisalReasonDisposition::Degrade
    }));
}

#[test]
fn runtime_attestation_appraisal_result_ids_are_deterministic() {
    let evidence = sample_evidence();
    let appraisal = derive_runtime_attestation_appraisal(&evidence).test_expect("derive appraisal");
    let report = RuntimeAttestationAppraisalReport {
        schema: RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA.to_string(),
        generated_at: 150,
        appraisal,
        policy_outcome: RuntimeAttestationPolicyOutcome {
            trust_policy_configured: true,
            accepted: true,
            effective_tier: RuntimeAssuranceTier::Verified,
            reason: None,
        },
    };

    let first = RuntimeAttestationAppraisalResult::from_report("did:chio:test:issuer", &report)
        .test_unwrap();
    let second = RuntimeAttestationAppraisalResult::from_report("did:chio:test:issuer", &report)
        .test_unwrap();

    assert_eq!(
        first.schema,
        RUNTIME_ATTESTATION_APPRAISAL_RESULT_SCHEMA.to_string()
    );
    assert_eq!(first.result_id, second.result_id);
    assert!(first.result_id.starts_with("appraisal-result-"));
}

#[test]
fn imported_runtime_attestation_can_be_attenuated_locally() {
    let evidence = sample_evidence();
    let appraisal = derive_runtime_attestation_appraisal(&evidence).test_expect("derive appraisal");
    let report = RuntimeAttestationAppraisalReport {
        schema: RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA.to_string(),
        generated_at: 150,
        appraisal,
        policy_outcome: RuntimeAttestationPolicyOutcome {
            trust_policy_configured: false,
            accepted: true,
            effective_tier: RuntimeAssuranceTier::Attested,
            reason: None,
        },
    };
    let result = RuntimeAttestationAppraisalResult::from_report("did:chio:test:issuer", &report)
        .test_unwrap();
    let signer = test_signer(AuthorityRole::TrustServiceAttestation);
    let signed = SignedRuntimeAttestationAppraisalResult::sign(result, &signer).test_unwrap();

    let import = evaluate_imported_runtime_attestation_appraisal(
        &RuntimeAttestationAppraisalImportRequest {
            signed_result: signed,
            local_policy: RuntimeAttestationImportedAppraisalPolicy {
                trusted_issuers: vec!["did:chio:test:issuer".to_string()],
                trusted_signer_ids: BTreeSet::from([signer.public_key().test_unwrap().id()]),
                allowed_verifier_families: vec![AttestationVerifierFamily::AzureMaa],
                max_result_age_seconds: Some(300),
                max_evidence_age_seconds: Some(300),
                maximum_effective_tier: Some(RuntimeAssuranceTier::Basic),
                required_claims: BTreeMap::new(),
            },
        },
        160,
        &enrolled(&signer),
    )
    .test_unwrap();

    assert_eq!(
        import.local_policy_outcome.disposition,
        RuntimeAttestationImportDisposition::Attenuate
    );
    assert_eq!(
        import.local_policy_outcome.effective_tier,
        RuntimeAssuranceTier::Basic
    );
    assert_eq!(
        import.local_policy_outcome.reason_codes,
        vec![RuntimeAttestationImportReasonCode::TierAttenuated]
    );
}

#[test]
fn imported_runtime_attestation_refuses_a_valid_signature_when_no_signer_is_trusted() {
    let evidence = sample_evidence();
    let appraisal = derive_runtime_attestation_appraisal(&evidence).test_expect("derive appraisal");
    let report = RuntimeAttestationAppraisalReport {
        schema: RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA.to_string(),
        generated_at: 150,
        appraisal,
        policy_outcome: RuntimeAttestationPolicyOutcome {
            trust_policy_configured: false,
            accepted: true,
            effective_tier: RuntimeAssuranceTier::Attested,
            reason: None,
        },
    };
    let result = RuntimeAttestationAppraisalResult::from_report("did:chio:test:issuer", &report)
        .test_unwrap();
    let signer = test_signer(AuthorityRole::TrustServiceAttestation);
    let signed = SignedRuntimeAttestationAppraisalResult::sign(result, &signer).test_unwrap();

    let import = evaluate_imported_runtime_attestation_appraisal(
        &RuntimeAttestationAppraisalImportRequest {
            signed_result: signed,
            local_policy: RuntimeAttestationImportedAppraisalPolicy {
                trusted_issuers: vec!["did:chio:test:issuer".to_string()],
                trusted_signer_ids: BTreeSet::new(),
                allowed_verifier_families: vec![AttestationVerifierFamily::AzureMaa],
                max_result_age_seconds: Some(300),
                max_evidence_age_seconds: Some(300),
                maximum_effective_tier: Some(RuntimeAssuranceTier::Basic),
                required_claims: BTreeMap::new(),
            },
        },
        160,
        &enrolled(&signer),
    )
    .test_unwrap();

    assert_eq!(
        import.local_policy_outcome.disposition,
        RuntimeAttestationImportDisposition::Reject
    );
    assert_eq!(
        import.local_policy_outcome.reason_codes,
        vec![RuntimeAttestationImportReasonCode::UntrustedSigner]
    );
}

#[test]
fn imported_runtime_attestation_rejects_stale_result_and_evidence() {
    let evidence = sample_evidence();
    let appraisal = derive_runtime_attestation_appraisal(&evidence).test_expect("derive appraisal");
    let report = RuntimeAttestationAppraisalReport {
        schema: RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA.to_string(),
        generated_at: 150,
        appraisal,
        policy_outcome: RuntimeAttestationPolicyOutcome {
            trust_policy_configured: false,
            accepted: true,
            effective_tier: RuntimeAssuranceTier::Attested,
            reason: None,
        },
    };
    let result = RuntimeAttestationAppraisalResult::from_report("did:chio:test:issuer", &report)
        .test_unwrap();
    let signer = test_signer(AuthorityRole::TrustServiceAttestation);
    let signed = SignedRuntimeAttestationAppraisalResult::sign(result, &signer).test_unwrap();

    let import = evaluate_imported_runtime_attestation_appraisal(
        &RuntimeAttestationAppraisalImportRequest {
            signed_result: signed,
            local_policy: RuntimeAttestationImportedAppraisalPolicy {
                trusted_issuers: vec!["did:chio:test:issuer".to_string()],
                trusted_signer_ids: BTreeSet::from([signer.public_key().test_unwrap().id()]),
                allowed_verifier_families: vec![AttestationVerifierFamily::AzureMaa],
                max_result_age_seconds: Some(20),
                max_evidence_age_seconds: Some(20),
                maximum_effective_tier: None,
                required_claims: BTreeMap::new(),
            },
        },
        200,
        &enrolled(&signer),
    )
    .test_unwrap();

    assert_eq!(
        import.local_policy_outcome.disposition,
        RuntimeAttestationImportDisposition::Reject
    );
    assert!(import
        .local_policy_outcome
        .reason_codes
        .contains(&RuntimeAttestationImportReasonCode::ResultStale));
    assert!(import
        .local_policy_outcome
        .reason_codes
        .contains(&RuntimeAttestationImportReasonCode::EvidenceStale));
}

#[test]
fn imported_runtime_attestation_rejects_schema_family_mismatch() {
    let evidence = sample_evidence();
    let appraisal = derive_runtime_attestation_appraisal(&evidence).test_expect("derive appraisal");
    let report = RuntimeAttestationAppraisalReport {
        schema: RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA.to_string(),
        generated_at: 150,
        appraisal,
        policy_outcome: RuntimeAttestationPolicyOutcome {
            trust_policy_configured: false,
            accepted: true,
            effective_tier: RuntimeAssuranceTier::Attested,
            reason: None,
        },
    };
    let mut result =
        RuntimeAttestationAppraisalResult::from_report("did:chio:test:issuer", &report)
            .test_unwrap();
    result.appraisal.verifier.verifier_family = AttestationVerifierFamily::GoogleAttestation;
    let signer = test_signer(AuthorityRole::TrustServiceAttestation);
    let signed = SignedRuntimeAttestationAppraisalResult::sign(result, &signer).test_unwrap();

    let import = evaluate_imported_runtime_attestation_appraisal(
        &RuntimeAttestationAppraisalImportRequest {
            signed_result: signed,
            local_policy: RuntimeAttestationImportedAppraisalPolicy {
                trusted_issuers: vec!["did:chio:test:issuer".to_string()],
                trusted_signer_ids: BTreeSet::from([signer.public_key().test_unwrap().id()]),
                allowed_verifier_families: vec![AttestationVerifierFamily::GoogleAttestation],
                max_result_age_seconds: Some(300),
                max_evidence_age_seconds: Some(300),
                maximum_effective_tier: None,
                required_claims: BTreeMap::new(),
            },
        },
        160,
        &enrolled(&signer),
    )
    .test_unwrap();

    assert_eq!(
        import.local_policy_outcome.disposition,
        RuntimeAttestationImportDisposition::Reject
    );
    assert_eq!(
        import.local_policy_outcome.reason_codes,
        vec![RuntimeAttestationImportReasonCode::UnsupportedAppraisalSchema]
    );
}
