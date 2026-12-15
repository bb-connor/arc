use super::*;
use chio_test_support::prelude::*;

#[path = "tests/enrolled.rs"]
mod enrolled;

use enrolled::{
    capability_issuers, historical_pin, historical_signer, make_receipt, make_subject_capability,
    receipt_signer, receipt_trust, test_policy,
};
use std::path::Path;
use std::sync::Arc;

use chio_core::capability::{
    runtime_attestation::RuntimeAssuranceTier,
    scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core::crypto::Keypair;
use chio_core::receipt::{body::ChioReceipt, decision::Decision};
use chio_kernel::receipt_store::ReceiptTrustSource;
use chio_kernel::{KernelError, ReceiptStore};
use chio_security_types::clock::{Clock, FixedClock};
use chio_store_sqlite::SqliteReceiptStore;

use super::authority::CapabilityIssuanceGate;
use crate::policy::{
    ReputationIssuancePolicy, RuntimeAssuranceIssuancePolicy, RuntimeAssuranceTierPolicy,
    TierScopeCeiling,
};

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

fn gate(
    clock: Arc<dyn Clock>,
    reputation: Option<ReputationIssuancePolicy>,
    runtime_assurance: Option<RuntimeAssuranceIssuancePolicy>,
    receipt_db_path: Option<&Path>,
    receipts: Option<&ReceiptTrustSource>,
) -> CapabilityIssuanceGate {
    CapabilityIssuanceGate::new(
        clock,
        capability_issuers(),
        reputation,
        runtime_assurance,
        receipt_db_path,
        receipts,
        None,
    )
    .test_expect("configure issuance gate")
    .test_expect("a configured policy installs a gate")
}

fn read_scope(operations: Vec<Operation>, constraints: Vec<Constraint>) -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "filesystem".to_string(),
            tool_name: "read_file".to_string(),
            operations,
            constraints,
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
    }
}

#[test]
fn no_configured_policy_installs_no_gate() {
    let configured = CapabilityIssuanceGate::new(
        chio_test_support::clock::clock(),
        capability_issuers(),
        None,
        None,
        None,
        None,
        None,
    )
    .test_expect("no policy is not an error");
    assert!(configured.is_none());
}

#[test]
fn reputation_policy_without_receipt_history_refuses_configuration() {
    let (_controller, receipts) = receipt_trust();
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let database = directory.path().join("receipts.db");
    for (path, trust) in [
        (None, Some(&receipts)),
        (Some(database.as_path()), None),
        (None, None),
    ] {
        let error = CapabilityIssuanceGate::new(
            chio_test_support::clock::clock(),
            capability_issuers(),
            Some(test_policy()),
            None,
            path,
            trust,
            None,
        )
        .err()
        .test_expect("an unevaluable reputation policy refuses");
        assert!(error.to_string().contains("receipt database"), "{error}");
    }
}

#[test]
fn withdrawn_receipt_enrollment_denies_issuance() {
    let (controller, receipts) = receipt_trust();
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let database = directory.path().join("receipts.db");
    let gate = gate(
        chio_test_support::clock::clock(),
        Some(test_policy()),
        None,
        Some(&database),
        Some(&receipts),
    );
    let subject = Keypair::generate().public_key();
    let scope = read_scope(
        vec![Operation::Read],
        vec![Constraint::PathPrefix("/workspace/safe".to_string())],
    );
    gate.authorize(&subject, &scope, 30)
        .test_expect("live enrollment admits the probationary read");

    controller.withdraw().test_unwrap();
    gate.authorize(&subject, &scope, 30)
        .test_expect_err("a withdrawn Receipt enrollment cannot be evaluated");
}

#[test]
fn probationary_subject_admits_constrained_read_scope() {
    let (_controller, receipts) = receipt_trust();
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let database = directory.path().join("receipts.db");
    let gate = gate(
        chio_test_support::clock::clock(),
        Some(test_policy()),
        None,
        Some(&database),
        Some(&receipts),
    );
    let scope = read_scope(
        vec![Operation::Read],
        vec![Constraint::PathPrefix("/workspace/safe".to_string())],
    );
    gate.authorize(&Keypair::generate().public_key(), &scope, 30)
        .test_expect("probationary read capability is admitted");
}

#[test]
fn failing_reputation_policy_denies_broad_issue_request() {
    let (_controller, receipts) = receipt_trust();
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let database = directory.path().join("receipts.db");
    let gate = gate(
        chio_test_support::clock::clock(),
        Some(test_policy()),
        None,
        Some(&database),
        Some(&receipts),
    );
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
    let error = gate
        .authorize(&Keypair::generate().public_key(), &scope, 300)
        .test_expect_err("broad probationary issuance is denied");
    assert!(
        matches!(error, KernelError::CapabilityIssuanceDenied(_)),
        "expected denial, got {error:?}"
    );
}

#[test]
fn strong_local_history_admits_trusted_invoke_scope() {
    let (_controller, receipts) = receipt_trust();
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let database = directory.path().join("receipts.db");
    let receipt_store = SqliteReceiptStore::open(&database, receipts.clone())
        .test_expect("receipt store")
        .with_export_signer_keys(capability_issuers());
    let subject_kp = Keypair::generate();
    // Historical lineage and Receipt evidence retain distinct signers.
    let now = unix_now();
    let subject_capability = make_subject_capability(
        "cap-history-001",
        &subject_kp.public_key(),
        &historical_pin(),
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

    let gate = gate(
        chio_test_support::clock::clock(),
        Some(test_policy()),
        None,
        Some(&database),
        Some(&receipts),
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
    gate.authorize(&subject_kp.public_key(), &requested_scope, 300)
        .test_expect("trusted issuance is admitted");
}

#[test]
fn runtime_assurance_policy_denies_high_budget_without_attestation() {
    let gate = gate(
        chio_test_support::clock::clock(),
        None,
        Some(test_runtime_assurance_policy()),
        None,
        None,
    );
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
    let error = gate
        .authorize(&Keypair::generate().public_key(), &requested_scope, 120)
        .test_expect_err("baseline runtime tier does not allow the higher monetary ceiling");
    assert!(
        matches!(error, KernelError::CapabilityIssuanceDenied(_)),
        "expected runtime-assurance issuance denial, got {error:?}"
    );
}

#[test]
fn runtime_assurance_policy_admits_scope_within_unattested_tier() {
    let gate = gate(
        chio_test_support::clock::clock(),
        None,
        Some(test_runtime_assurance_policy()),
        None,
        None,
    );
    let requested_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "payments".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::GovernedIntentRequired],
            max_invocations: Some(5),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 50,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 100,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };
    gate.authorize(&Keypair::generate().public_key(), &requested_scope, 30)
        .test_expect("a scope within the unattested tier is admitted unchanged");
}

#[test]
fn injected_reputation_time_cannot_decay_denials_into_authority(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = 31 * 86_400;
    let clock = Arc::new(FixedClock::from_millis(now * 1000));
    let directory = chio_test_support::private_tempdir()?;
    let database = directory.path().join("receipts.db");
    let subject = Keypair::generate();
    let (_controller, receipts) = receipt_trust();
    let capability = make_subject_capability(
        "old-parent",
        &subject.public_key(),
        &historical_pin(),
        &historical_signer(),
        now - 86_400,
        Some(10),
    );
    let store = SqliteReceiptStore::open_with_clock(&database, clock.clone(), receipts.clone())?
        .with_export_signer_keys(capability_issuers());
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
    let gate = gate(clock, Some(policy), None, Some(&database), Some(&receipts));
    assert!(matches!(
        gate.authorize(&subject.public_key(), &capability.scope, 30),
        Err(KernelError::CapabilityIssuanceDenied(_))
    ));
    Ok(())
}

#[test]
fn service_policy_admits_a_credential_within_both_gate_lifetimes() {
    let (_controller, receipts) = receipt_trust();
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let database = directory.path().join("receipts.db");
    let gate = gate(
        chio_test_support::clock::clock(),
        Some(test_policy()),
        Some(test_runtime_assurance_policy()),
        Some(&database),
        Some(&receipts),
    );
    gate.authorize_reputation_credential(&crate::test_keys::public_key(44), 30)
        .test_expect("a credential within the probationary and baseline lifetimes is admitted");
}

#[test]
fn service_policy_refuses_a_credential_past_the_reputation_tier_lifetime() {
    let (_controller, receipts) = receipt_trust();
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let database = directory.path().join("receipts.db");
    let gate = gate(
        chio_test_support::clock::clock(),
        Some(test_policy()),
        None,
        Some(&database),
        Some(&receipts),
    );
    assert!(matches!(
        gate.authorize_reputation_credential(&crate::test_keys::public_key(44), 300),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "requested ttl_seconds 300 exceeds policy tier 'probationary' ceiling 60"
    ));
}

#[test]
fn service_policy_refuses_a_credential_past_the_unattested_runtime_lifetime() {
    let gate = gate(
        chio_test_support::clock::clock(),
        None,
        Some(test_runtime_assurance_policy()),
        None,
        None,
    );
    assert!(matches!(
        gate.authorize_reputation_credential(&crate::test_keys::public_key(44), 60),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "requested ttl_seconds 60 exceeds policy tier 'baseline' ceiling 30"
    ));
}

#[test]
fn service_policy_refuses_a_credential_when_no_tier_admits_unattested_runtimes() {
    let mut policy = test_runtime_assurance_policy();
    policy
        .tiers
        .retain(|tier| tier.minimum_attestation_tier > RuntimeAssuranceTier::None);
    let gate = gate(
        chio_test_support::clock::clock(),
        None,
        Some(policy),
        None,
        None,
    );
    assert!(matches!(
        gate.authorize_reputation_credential(&crate::test_keys::public_key(44), 1),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "runtime assurance tier 'None' does not satisfy any configured assurance tier"
    ));
}
