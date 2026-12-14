use super::*;
use chio_test_support::prelude::*;

#[path = "tests/attestation_authentication.rs"]
mod attestation_authentication;
#[path = "tests/enrolled.rs"]
mod enrolled;

use enrolled::{
    current_signer, historical_signer, make_receipt, make_subject_capability, receipt_pin,
    receipt_signer, test_policy, Enrolled, FixedResponseAuthority,
};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chio_core::capability::{
    runtime_attestation::{RuntimeAssuranceTier, RuntimeAttestationEvidence},
    scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core::crypto::Keypair;
use chio_core::receipt::{body::ChioReceipt, decision::Decision};
use chio_kernel::{CapabilityAuthority, KernelError, ReceiptStore};
use chio_security_types::clock::FixedClock;
use chio_store_sqlite::SqliteReceiptStore;

use crate::policy::{RuntimeAssuranceIssuancePolicy, RuntimeAssuranceTierPolicy, TierScopeCeiling};

fn unique_path(prefix: &str, extension: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .test_expect("time before unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("{prefix}-{nonce}{extension}"))
}

fn test_runtime_assurance_policy() -> RuntimeAssuranceIssuancePolicy {
    RuntimeAssuranceIssuancePolicy {
        tiers: vec![
            RuntimeAssuranceTierPolicy {
                name: "baseline".to_string(),
                minimum_attestation_tier: RuntimeAssuranceTier::None,
                max_scope: TierScopeCeiling {
                    operations: vec![Operation::Invoke],
                    max_invocations: Some(5),
                    max_cost_per_invocation: Some(MonetaryAmount {
                        units: 50,
                        currency: "USD".to_string(),
                    }),
                    max_total_cost: Some(MonetaryAmount {
                        units: 100,
                        currency: "USD".to_string(),
                    }),
                    max_delegation_depth: Some(0),
                    ttl_seconds: 30,
                    constraints_required: false,
                },
            },
            RuntimeAssuranceTierPolicy {
                name: "attested".to_string(),
                minimum_attestation_tier: RuntimeAssuranceTier::Attested,
                max_scope: TierScopeCeiling {
                    operations: vec![Operation::Invoke],
                    max_invocations: Some(20),
                    max_cost_per_invocation: Some(MonetaryAmount {
                        units: 250,
                        currency: "USD".to_string(),
                    }),
                    max_total_cost: Some(MonetaryAmount {
                        units: 1_000,
                        currency: "USD".to_string(),
                    }),
                    max_delegation_depth: Some(0),
                    ttl_seconds: 300,
                    constraints_required: false,
                },
            },
        ],
        attestation_trust_policy: None,
    }
}

fn test_trusted_runtime_assurance_policy() -> RuntimeAssuranceIssuancePolicy {
    let mut policy = test_runtime_assurance_policy();
    policy.attestation_trust_policy = Some(
        chio_core::capability::trust_policy::AttestationTrustPolicy {
            rules: vec![
                chio_core::capability::trust_policy::AttestationTrustRule {
                    name: "azure-contoso".to_string(),
                    schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
                    verifier: "https://maa.contoso.test".to_string(),
                    effective_tier: RuntimeAssuranceTier::Verified,
                    verifier_family: Some(
                        chio_core::appraisal::AttestationVerifierFamily::AzureMaa,
                    ),
                    max_evidence_age_seconds: Some(120),
                    allowed_attestation_types: vec!["sgx".to_string()],
                    required_assertions: std::collections::BTreeMap::new(),
                },
                chio_core::capability::trust_policy::AttestationTrustRule {
                    name: "google-confidential".to_string(),
                    schema: "chio.runtime-attestation.google-confidential-vm.jwt.v1".to_string(),
                    verifier: "https://confidentialcomputing.googleapis.com".to_string(),
                    effective_tier: RuntimeAssuranceTier::Verified,
                    verifier_family: Some(
                        chio_core::appraisal::AttestationVerifierFamily::GoogleAttestation,
                    ),
                    max_evidence_age_seconds: Some(120),
                    allowed_attestation_types: vec!["confidential_vm".to_string()],
                    required_assertions: std::collections::BTreeMap::from([
                        ("hardwareModel".to_string(), "GCP_AMD_SEV".to_string()),
                        ("secureBoot".to_string(), "enabled".to_string()),
                    ]),
                },
            ],
        },
    );
    policy.tiers.push(RuntimeAssuranceTierPolicy {
        name: "verified".to_string(),
        minimum_attestation_tier: RuntimeAssuranceTier::Verified,
        max_scope: TierScopeCeiling {
            operations: vec![Operation::Invoke],
            max_invocations: Some(50),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 500,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 5_000,
                currency: "USD".to_string(),
            }),
            max_delegation_depth: Some(0),
            ttl_seconds: 600,
            constraints_required: false,
        },
    });
    policy
}

fn test_azure_runtime_attestation() -> RuntimeAttestationEvidence {
    let now = unix_now();
    RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
        verifier: "https://maa.contoso.test/".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: now.saturating_sub(5),
        expires_at: now + 300,
        evidence_sha256: "attestation-digest-azure".to_string(),
        runtime_identity: Some("spiffe://chio/runtime/test".to_string()),
        workload_identity: None,
        claims: Some(serde_json::json!({
            "azureMaa": {
                "attestationType": "sgx"
            }
        })),
    }
}

fn test_google_runtime_attestation() -> RuntimeAttestationEvidence {
    let now = unix_now();
    RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.google-confidential-vm.jwt.v1".to_string(),
        verifier: "https://confidentialcomputing.googleapis.com".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: now.saturating_sub(5),
        expires_at: now + 300,
        evidence_sha256: "attestation-digest-google".to_string(),
        runtime_identity: Some(
            "//compute.googleapis.com/projects/demo/zones/us-central1-a/instances/vm-1".to_string(),
        ),
        workload_identity: None,
        claims: Some(serde_json::json!({
            "googleAttestation": {
                "attestationType": "confidential_vm",
                "hardwareModel": "GCP_AMD_SEV",
                "secureBoot": "enabled"
            }
        })),
    }
}

#[test]
fn reputation_trust_excludes_an_authority_key_that_is_not_currently_readable() {
    let subject = Keypair::generate().public_key();
    let host = Enrolled::new();
    let local =
        wrap_capability_authority(host.source(), None, None, None, Some(&host.receipts), None);
    assert_eq!(local.trusted_key_ids(), vec![host.issuer.id()]);
    let issued = local
        .issue_capability(&subject, ChioScope::default(), 60)
        .test_unwrap();
    assert_eq!(issued.issuer, host.issuer.id());
    assert!(issued.verify_signature(&host.issuer).test_unwrap());

    // Capability metadata cannot grant reputation trust. The independent
    // Receipt publication remains unchanged when the selector fails.
    let selected = host.receipts.snapshot().test_unwrap();
    assert_eq!(
        selected.ids().copied().collect::<Vec<_>>(),
        vec![receipt_pin().id()]
    );
    assert_ne!(receipt_pin().id(), host.issuer.id());
    let governed = wrap_capability_authority(
        host.unreadable(),
        Some(test_policy()),
        None,
        None,
        Some(&host.receipts),
        None,
    );
    assert!(governed.trusted_key_ids().is_empty());
    assert!(matches!(
        governed.issue_capability(&subject, ChioScope::default(), 60),
        Err(KernelError::CapabilityIssuanceFailed(message))
            if message == "invalid public key: selector unavailable"
    ));
    host.receipts.require_current(&selected).test_unwrap();
    assert_eq!(host.selections(), 4);
}

#[test]
fn probationary_subject_requires_constrained_read_scope_and_persists_snapshot() {
    let receipt_db_path = unique_path("issuance-policy-receipts", ".sqlite3");
    let host = Enrolled::new();
    let authority = wrap_capability_authority(
        host.source(),
        Some(test_policy()),
        None,
        Some(&receipt_db_path),
        Some(&host.receipts),
        None,
    );
    let subject_kp = Keypair::generate();
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "filesystem".to_string(),
            tool_name: "read_file".to_string(),
            operations: vec![Operation::Read],
            constraints: vec![Constraint::PathPrefix("/workspace/safe".to_string())],
            max_invocations: Some(10),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 50,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 500,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };

    let capability = authority
        .issue_capability(&subject_kp.public_key(), scope, 30)
        .test_expect("probationary read capability should issue");

    let store = SqliteReceiptStore::open(&receipt_db_path, host.receipts.clone())
        .test_expect("open receipt store");
    let stored = store
        .get_lineage(&capability.id)
        .test_expect("lineage query")
        .test_expect("snapshot present");
    assert_eq!(stored.subject_key, subject_kp.public_key().id().to_hex());
    assert_eq!(stored.issuer_key, host.issuer.id().to_hex());
    assert!(capability.verify_signature(&host.issuer).test_unwrap());

    let _ = fs::remove_file(receipt_db_path);
}

#[test]
fn deferred_lineage_wrapper_leaves_atomic_federated_projection_to_its_caller() {
    let receipt_db_path = unique_path("issuance-policy-deferred-lineage", ".sqlite3");
    let host = Enrolled::new();
    let authority = wrap_capability_authority_with_deferred_lineage(
        host.source(),
        None,
        None,
        Some(&receipt_db_path),
        Some(&host.receipts),
        None,
    );
    let subject_kp = Keypair::generate();
    let capability = authority
        .issue_capability(
            &subject_kp.public_key(),
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "filesystem".to_owned(),
                    tool_name: "read_file".to_owned(),
                    operations: vec![Operation::Read],
                    constraints: Vec::new(),
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                resource_grants: Vec::new(),
                prompt_grants: Vec::new(),
            },
            30,
        )
        .test_expect("deferred capability issuance");

    let store = SqliteReceiptStore::open(&receipt_db_path, host.receipts.clone())
        .test_expect("open receipt store");
    assert!(store
        .get_lineage(&capability.id)
        .test_expect("lineage query")
        .is_none());

    let _ = fs::remove_file(receipt_db_path);
}

#[test]
fn probationary_subject_denied_broad_issue_request() {
    let receipt_db_path = unique_path("issuance-policy-deny", ".sqlite3");
    let host = Enrolled::new();
    let authority = wrap_capability_authority(
        host.source(),
        Some(test_policy()),
        None,
        Some(&receipt_db_path),
        Some(&host.receipts),
        None,
    );
    let subject_kp = Keypair::generate();
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "filesystem".to_string(),
            tool_name: "read_file".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: Vec::new(),
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };

    let error = authority
        .issue_capability(&subject_kp.public_key(), scope, 300)
        .test_expect_err("broad probationary issuance should be denied");
    assert!(
        matches!(error, KernelError::CapabilityIssuanceDenied(_)),
        "expected denial, got {error:?}"
    );

    let _ = fs::remove_file(receipt_db_path);
}

#[test]
fn control_plane_issues_cumulative_approval_for_atomic_enforcement() {
    let host = Enrolled::new();
    let authority = wrap_capability_authority(host.source(), None, None, None, None, None);
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "payments".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::RequireCumulativeApprovalAbove {
                threshold: MonetaryAmount {
                    units: 100,
                    currency: "USD".to_string(),
                },
                approval_budget_id: "budget-1".to_string(),
                approval_budget_epoch: 1,
                cumulative_approval_root_binding: None,
            }],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };

    let capability = authority
        .issue_capability(&Keypair::generate().public_key(), scope, 300)
        .test_expect("cumulative approval capability should issue");
    assert!(matches!(
        capability.scope.grants[0].constraints.as_slice(),
        [Constraint::RequireCumulativeApprovalAbove {
            threshold: MonetaryAmount {
                units: 100,
                currency,
            },
            approval_budget_id,
            approval_budget_epoch: 1,
            cumulative_approval_root_binding: None,
        }] if currency == "USD" && approval_budget_id == "budget-1"
    ));
}

#[test]
fn policy_authority_rejects_trusted_signed_inner_substitution(
) -> Result<(), Box<dyn std::error::Error>> {
    let clock = Arc::new(FixedClock::from_millis(100_000));
    let host = Enrolled::with_clock(clock.clone());
    let requested_subject = Keypair::generate().public_key();
    let scope = ChioScope::default();
    let response = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-policy-substitution".to_string(),
            issuer: host.issuer.id(),
            subject: Keypair::generate().public_key().id(),
            scope: scope.clone(),
            issued_at: 100,
            expires_at: 130,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &current_signer(),
    )?;
    assert!(response.verify_signature(&host.issuer)?);
    assert_ne!(response.subject, requested_subject.id());
    let authority = wrap_capability_authority_with_clock(
        host.fixed(FixedResponseAuthority {
            response,
            current_issuer: host.issuer.clone(),
            trusted_issuers: vec![host.issuer.clone()],
        }),
        None,
        None,
        None,
        None,
        None,
        clock,
    );

    let result = authority.issue_capability(&requested_subject, scope, 30);

    assert!(matches!(
        result,
        Err(KernelError::CapabilityIssuanceFailed(message))
            if message == "issued capability subject does not match the requested subject"
    ));
    Ok(())
}

#[test]
fn policy_authority_rejects_historical_issuance_key() -> Result<(), Box<dyn std::error::Error>> {
    let clock = Arc::new(FixedClock::from_millis(100_000));
    let host = Enrolled::with_clock(clock.clone());
    let requested_subject = Keypair::generate().public_key();
    let scope = ChioScope::default();
    let response = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-policy-historical-key".to_string(),
            issuer: host.historical.id(),
            subject: requested_subject.id(),
            scope: scope.clone(),
            issued_at: 100,
            expires_at: 130,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &historical_signer(),
    )?;
    assert!(response.verify_signature(&host.historical)?);
    assert_ne!(host.historical.id(), host.issuer.id());
    let authority = wrap_capability_authority_with_clock(
        host.fixed(FixedResponseAuthority {
            response,
            current_issuer: host.issuer.clone(),
            trusted_issuers: vec![host.historical.clone(), host.issuer.clone()],
        }),
        None,
        None,
        None,
        None,
        None,
        clock,
    );
    assert_eq!(authority.trusted_key_ids(), vec![host.issuer.id()]);

    let result = authority.issue_capability(&requested_subject, scope, 30);

    assert!(matches!(result, Err(KernelError::UntrustedIssuer)));
    Ok(())
}

#[test]
fn strong_local_history_allows_trusted_invoke_scope() {
    let receipt_db_path = unique_path("issuance-policy-history", ".sqlite3");
    let host = Enrolled::new();
    let receipt_store = SqliteReceiptStore::open(&receipt_db_path, host.receipts.clone())
        .test_expect("receipt store");
    let subject_kp = Keypair::generate();
    // Historical lineage and Receipt evidence retain distinct signers.
    let now = unix_now();
    let subject_capability = make_subject_capability(
        "cap-history-001",
        &subject_kp.public_key(),
        &host.historical,
        &historical_signer(),
        now - 20 * 86_400,
        Some(200),
    );
    receipt_store
        .record_capability_snapshot(&subject_capability, None)
        .test_expect("record subject capability");
    for day in 0..12 {
        let receipt = make_receipt(
            &format!("rcpt-{day}"),
            &subject_capability,
            now - (11 - day) * 86_400,
        );
        receipt_store
            .append_chio_receipt(&receipt)
            .test_expect("append receipt");
    }
    drop(receipt_store);

    let authority = wrap_capability_authority(
        host.source(),
        Some(test_policy()),
        None,
        Some(&receipt_db_path),
        Some(&host.receipts),
        None,
    );
    let requested_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "filesystem".to_string(),
            tool_name: "read_file".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: Vec::new(),
            max_invocations: Some(250),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 500,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 5_000,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };

    let capability = authority
        .issue_capability(&subject_kp.public_key(), requested_scope, 300)
        .test_expect("trusted issuance should succeed");
    assert_eq!(capability.subject, subject_kp.public_key().id());
    assert!(capability.verify_signature(&host.issuer).test_unwrap());

    let _ = fs::remove_file(receipt_db_path);
}

#[test]
fn runtime_assurance_policy_denies_high_budget_without_attestation() {
    let host = Enrolled::new();
    let authority = wrap_capability_authority(
        host.source(),
        None,
        Some(test_runtime_assurance_policy()),
        None,
        None,
        None,
    );
    let subject_kp = Keypair::generate();
    let requested_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "payments".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::GovernedIntentRequired],
            max_invocations: Some(10),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 250,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 1_000,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };

    let error = authority
        .issue_capability(&subject_kp.public_key(), requested_scope, 120)
        .test_expect_err("baseline runtime tier should not allow the higher monetary ceiling");
    assert!(
        matches!(error, KernelError::CapabilityIssuanceDenied(_)),
        "expected runtime-assurance issuance denial, got {error:?}"
    );
}

#[test]
fn runtime_assurance_policy_denies_raw_attestation_without_local_trust_boundary() {
    let host = Enrolled::new();
    let authority = wrap_capability_authority(
        host.source(),
        None,
        Some(test_runtime_assurance_policy()),
        None,
        None,
        None,
    );
    let subject_kp = Keypair::generate();
    let requested_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "payments".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::GovernedIntentRequired],
            max_invocations: Some(10),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 250,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 1_000,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };

    let error = authority
        .issue_capability_with_attestation(
            &subject_kp.public_key(),
            requested_scope,
            120,
            Some(test_azure_runtime_attestation()),
        )
        .test_expect_err("raw attestation must not unlock attested scope without local trust");

    assert!(
        error
            .to_string()
            .contains("policy tier 'baseline'"),
        "expected local verification boundary to keep raw attestation on the baseline tier, got {error}"
    );
}

#[test]
fn issuance_verification_rejects_matching_claims_without_authentication() {
    let policy = test_trusted_runtime_assurance_policy();
    let error = verify_runtime_attestation_for_issuance(
        Some(&test_azure_runtime_attestation()),
        Some(&policy),
        unix_now(),
    )
    .test_expect_err("matching caller claims must not produce verified provenance");
    assert!(matches!(error, KernelError::CapabilityIssuanceDenied(_)));
    assert!(error.to_string().contains("authenticated"), "{error}");
}

#[test]
fn issuance_verification_returns_verified_record_without_runtime_policy() {
    let evidence = test_azure_runtime_attestation();
    let verified = verify_runtime_attestation_for_issuance(Some(&evidence), None, unix_now())
        .test_expect("attestation should pass local binding validation")
        .test_expect("verified record should still be returned without runtime policy");

    assert!(!verified.policy_outcome.trust_policy_configured);
    assert!(!verified.is_locally_accepted());
    assert_eq!(verified.effective_tier(), RuntimeAssuranceTier::None);
    assert_eq!(
        verified.evidence_schema(),
        "chio.runtime-attestation.azure-maa.jwt.v1"
    );
    assert_eq!(verified.evidence_sha256(), "attestation-digest-azure");
    assert_eq!(verified.canonical_verifier(), "https://maa.contoso.test");
    assert_eq!(
        verified.verifier_family(),
        chio_core::appraisal::AttestationVerifierFamily::AzureMaa
    );
    assert!(verified.matches_evidence(&evidence));
}

#[test]
fn workload_identity_validation_denies_conflicting_attestation_without_policy() {
    let host = Enrolled::new();
    let authority = wrap_capability_authority(host.source(), None, None, None, None, None);
    let subject_kp = Keypair::generate();
    let now = unix_now();
    let requested_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "payments".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::GovernedIntentRequired],
            max_invocations: Some(1),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };
    let runtime_attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.v1".to_string(),
        verifier: "verifier.chio".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: now.saturating_sub(5),
        expires_at: now + 300,
        evidence_sha256: "attestation-digest".to_string(),
        runtime_identity: Some("spiffe://prod.chio/payments/worker".to_string()),
        workload_identity: Some(chio_core::capability::workload_identity::WorkloadIdentity {
            scheme: chio_core::capability::workload_identity::WorkloadIdentityScheme::Spiffe,
            credential_kind:
                chio_core::capability::workload_identity::WorkloadCredentialKind::X509Svid,
            uri: "spiffe://dev.chio/payments/worker".to_string(),
            trust_domain: "dev.chio".to_string(),
            path: "/payments/worker".to_string(),
        }),
        claims: None,
    };

    let error = authority
        .issue_capability_with_attestation(
            &subject_kp.public_key(),
            requested_scope,
            120,
            Some(runtime_attestation),
        )
        .test_expect_err("conflicting workload identity should fail closed");
    assert!(
        matches!(error, KernelError::CapabilityIssuanceDenied(_)),
        "expected issuance denial, got {error:?}"
    );
    assert!(
        error.to_string().contains("workload identity"),
        "expected workload-identity denial, got {error}"
    );
}

#[test]
fn runtime_assurance_policy_denies_unsigned_azure_attestation() {
    let host = Enrolled::new();
    let authority = wrap_capability_authority(
        host.source(),
        None,
        Some(test_trusted_runtime_assurance_policy()),
        None,
        None,
        None,
    );
    let subject_kp = Keypair::generate();
    let requested_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "payments".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::GovernedIntentRequired],
            max_invocations: Some(10),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 500,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 5_000,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };

    let error = authority
        .issue_capability_with_attestation(
            &subject_kp.public_key(),
            requested_scope,
            120,
            Some(test_azure_runtime_attestation()),
        )
        .test_expect_err("unsigned claims cannot unlock the verified tier");
    assert!(matches!(error, KernelError::CapabilityIssuanceDenied(_)));
    assert!(error.to_string().contains("authenticated"), "{error}");
}

#[test]
fn runtime_assurance_policy_denies_untrusted_attestation_when_verifier_rules_exist() {
    let host = Enrolled::new();
    let authority = wrap_capability_authority(
        host.source(),
        None,
        Some(test_trusted_runtime_assurance_policy()),
        None,
        None,
        None,
    );
    let subject_kp = Keypair::generate();
    let requested_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "payments".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::GovernedIntentRequired],
            max_invocations: Some(10),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 250,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 1_000,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };
    let mut untrusted = test_azure_runtime_attestation();
    untrusted.verifier = "https://maa.untrusted.test".to_string();

    let error = authority
        .issue_capability_with_attestation(
            &subject_kp.public_key(),
            requested_scope,
            120,
            Some(untrusted),
        )
        .test_expect_err("untrusted verifier should fail closed");
    assert!(
        error.to_string().contains("trust policy"),
        "expected trust policy denial, got {error}"
    );
}

#[test]
fn runtime_assurance_policy_denies_unsigned_google_attestation() {
    let host = Enrolled::new();
    let authority = wrap_capability_authority(
        host.source(),
        None,
        Some(test_trusted_runtime_assurance_policy()),
        None,
        None,
        None,
    );
    let subject_kp = Keypair::generate();
    let requested_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "payments".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::GovernedIntentRequired],
            max_invocations: Some(10),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 250,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 1_000,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };

    let error = authority
        .issue_capability_with_attestation(
            &subject_kp.public_key(),
            requested_scope,
            120,
            Some(test_google_runtime_attestation()),
        )
        .test_expect_err("unsigned claims cannot unlock the verified tier");
    assert!(matches!(error, KernelError::CapabilityIssuanceDenied(_)));
    assert!(error.to_string().contains("authenticated"), "{error}");
}

#[path = "tests/aggregate.rs"]
mod aggregate;

#[test]
fn injected_policy_authority_uses_the_service_epoch() -> Result<(), Box<dyn std::error::Error>> {
    for now in [3_600_000, 4_000_000_000_000] {
        let clock = Arc::new(FixedClock::from_millis(now));
        let host = Enrolled::with_clock(clock.clone());
        let authority = wrap_capability_authority_with_clock(
            host.source(),
            None,
            None,
            None,
            None,
            None,
            clock,
        );
        let subject = Keypair::generate().public_key();
        let scope = ChioScope {
            grants: vec![ToolGrant {
                server_id: "files".into(),
                tool_name: "read".into(),
                operations: vec![Operation::Read],
                constraints: Vec::new(),
                max_invocations: Some(2),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: Vec::new(),
            prompt_grants: Vec::new(),
        };
        let capability = authority.issue_capability(&subject, scope.clone(), 60)?;
        assert_eq!(capability.issued_at, now / 1000);
        assert_eq!(capability.expires_at, now / 1000 + 60);
        assert!(capability.verify_signature(&host.issuer)?);
        assert_eq!(host.selections(), 1);
        let aggregate = authority.issue_aggregate_family_root(&subject, scope, 60, 2)?;
        assert_eq!(aggregate.issued_at, now / 1000);
        assert!(aggregate.verify_signature(&host.issuer)?);
        assert_eq!(host.selections(), 2);
    }
    Ok(())
}

#[test]
fn injected_reputation_time_cannot_decay_denials_into_authority(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = 31 * 86_400;
    let clock = Arc::new(FixedClock::from_millis(now * 1000));
    let directory = chio_test_support::private_tempdir()?;
    let database = directory.path().join("receipts.db");
    let subject = Keypair::generate();
    let host = Enrolled::with_clock(clock.clone());
    let capability = make_subject_capability(
        "old-parent",
        &subject.public_key(),
        &host.issuer,
        &current_signer(),
        now - 86_400,
        Some(10),
    );
    let store =
        SqliteReceiptStore::open_with_clock(&database, clock.clone(), host.receipts.clone())?;
    store.record_capability_snapshot(&capability, None)?;
    let receipt = make_receipt("recent-denial", &capability, now);
    let mut body = receipt.body();
    body.decision = Some(Decision::Deny {
        reason: "blocked".into(),
        guard: "policy".into(),
    });
    store.append_chio_receipt(&ChioReceipt::sign(body, &receipt_signer())?)?;
    drop(store);
    let mut policy = test_policy();
    policy.probationary_min_days = 0;
    policy.probationary_receipt_count = 0;
    policy.scoring.temporal_decay_half_life_days = 1;
    policy.scoring.weights = chio_reputation::ReputationWeights {
        boundary_pressure: 1.0,
        resource_stewardship: 0.0,
        least_privilege: 0.0,
        history_depth: 0.0,
        tool_diversity: 0.0,
        delegation_hygiene: 0.0,
        reliability: 0.0,
        incident_correlation: 0.0,
    };
    let authority = wrap_capability_authority_with_clock(
        host.source(),
        Some(policy),
        None,
        Some(&database),
        Some(&host.receipts),
        None,
        clock,
    );
    assert!(matches!(
        authority.issue_capability(&subject.public_key(), capability.scope, 30),
        Err(KernelError::CapabilityIssuanceDenied(_))
    ));
    Ok(())
}
