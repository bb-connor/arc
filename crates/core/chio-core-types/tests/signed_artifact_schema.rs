#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use chio_core_types::receipt::lineage::{
    ReceiptLineageEndpoints, ReceiptLineageRelationKind, ReceiptLineageStatement,
    ReceiptLineageStatementBody,
};
use chio_core_types::session::{
    RequestLineageMode, RequestLineageRecord, SessionAnchor, SessionAnchorBody,
    SessionAnchorContext, SessionAnchorReference,
};
use chio_core_types::{
    sha256_hex, Keypair, OperationKind, RequestId, SessionAuthContext, SessionId, Signature,
};

#[path = "support/pending_body_freeze.rs"]
#[allow(dead_code)]
mod pending_body_freeze;

const UNSUPPORTED_SCHEMA: &str = "chio.unsupported_future_schema.v999";
const BBS_PROJECTION_MANIFEST_V1_SCHEMA: &str = "chio.bbs-projection.manifest.v1";
const PROOF_ROOM_FIXTURE_CATALOG_SCHEMA: &str = "chio.proof-room.fixture-catalog.v1";
const PROOF_ROOM_FIXTURE_ROOT_CATALOG_SCHEMA: &str = "chio.proof-room.fixture-root-catalog.v1";

#[test]
fn known_signed_artifact_schemas_are_supported() {
    for schema in chio_core_types::KNOWN_SIGNED_ARTIFACT_SCHEMAS {
        assert!(
            chio_core_types::is_supported_signed_artifact_schema(schema),
            "schema should be supported: {schema}"
        );
    }
}

#[test]
fn agent_web_envelope_registry_accepts_v1_and_refuses_v2() {
    chio_core_types::validate_signed_artifact_schema("chio.agent-web-proof-envelope.v1")
        .expect("the scope-bound envelope schema is supported");
    let error =
        chio_core_types::validate_signed_artifact_schema("chio.agent-web-proof-envelope.v2")
            .expect_err("unsupported envelope schema must be refused");
    let chio_core_types::Error::CanonicalJson(message) = error else {
        panic!("expected an unsupported schema error, got {error}");
    };
    assert_eq!(
        message,
        "unsupported signed-artifact schema: chio.agent-web-proof-envelope.v2"
    );
}

#[test]
fn web3_settlement_registry_accepts_v1_and_refuses_v2() {
    for (current, retired) in [
        (
            "chio.web3-settlement-dispatch.v1",
            "chio.web3-settlement-dispatch.v2",
        ),
        (
            "chio.web3-settlement-execution-receipt.v1",
            "chio.web3-settlement-execution-receipt.v2",
        ),
    ] {
        chio_core_types::validate_signed_artifact_schema(current)
            .expect("the current settlement schema is supported");
        let error = chio_core_types::validate_signed_artifact_schema(retired)
            .expect_err("a retired settlement schema must be refused");
        let chio_core_types::Error::CanonicalJson(message) = error else {
            panic!("expected an unsupported schema error, got {error}");
        };
        assert_eq!(
            message,
            format!("unsupported signed-artifact schema: {retired}")
        );
    }
}

#[test]
fn economic_continuity_schemas_are_registered() {
    for (schema, artifact_kind) in [
        ("chio.economy.state-batch.v1", "economic_state_batch"),
        ("chio.economy.anchor-view.v1", "economic_state_anchor_view"),
        (
            "chio.economy.effect-dispatch-commit.v1",
            "economic_effect_dispatch_commit",
        ),
    ] {
        assert!(chio_core_types::is_supported_signed_artifact_schema(schema));
        assert!(chio_core_types::built_in_signed_artifact_registry()
            .iter()
            .any(|entry| entry.schema == schema
                && entry.artifact_kind == artifact_kind
                && entry.introduced_by == "economic-state-continuity-v1"));
    }
}

#[test]
fn clearing_signed_artifact_schemas_are_registered() {
    for (schema, artifact_kind) in [
        (
            "chio.clearing.participant-snapshot.v1",
            "clearing_participant_snapshot",
        ),
        (
            "chio.clearing.participant-snapshot-acknowledgement.v1",
            "clearing_participant_snapshot_acknowledgement",
        ),
        ("chio.clearing.input-manifest.v1", "clearing_input_manifest"),
        (
            "chio.clearing.netting-round-core.v1",
            "clearing_netting_round_core",
        ),
        (
            "chio.clearing.participant-statement.v1",
            "clearing_participant_statement",
        ),
        (
            "chio.clearing.settlement-intent.v1",
            "clearing_settlement_intent",
        ),
        (
            "chio.clearing.settlement-reconciliation.v1",
            "clearing_settlement_reconciliation",
        ),
        (
            "chio.clearing.round-satisfaction.v1",
            "clearing_round_satisfaction",
        ),
        (
            "chio.clearing.zero-intent-reconciliation.v1",
            "clearing_zero_intent_reconciliation",
        ),
        (
            "chio.clearing.atom-transformation.v1",
            "clearing_atom_transformation",
        ),
        (
            "chio.clearing.output-manifest.v1",
            "clearing_output_manifest",
        ),
        (
            "chio.clearing.participant-acceptance.v1",
            "clearing_participant_acceptance",
        ),
        (
            "chio.clearing.round-finalization.v1",
            "clearing_round_finalization",
        ),
        (
            "chio.clearing.zero-dispatch-proof.v1",
            "clearing_zero_dispatch_proof",
        ),
        ("chio.clearing.round-abort.v1", "clearing_round_abort"),
    ] {
        assert!(chio_core_types::is_supported_signed_artifact_schema(schema));
        assert!(chio_core_types::built_in_signed_artifact_registry()
            .iter()
            .any(|entry| entry.schema == schema
                && entry.artifact_kind == artifact_kind
                && entry.introduced_by == "ws4-clearing-v1"));
    }
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.clearing.round-finalization.v9"
    ));
}

#[test]
fn channel_signed_artifact_schemas_are_registered() {
    for (schema, artifact_kind) in [
        (
            "chio.channel.funding-evidence.v1",
            "channel_funding_evidence",
        ),
        ("chio.channel.open-intent.v1", "channel_open_intent"),
        (
            "chio.channel.funding-acknowledgement.v1",
            "channel_funding_acknowledgement",
        ),
        ("chio.channel.open.v1", "channel_open"),
        ("chio.channel.reservation.v1", "channel_reservation"),
        ("chio.channel.state.v1", "channel_state"),
        ("chio.channel.close.v1", "channel_close"),
        ("chio.channel.dispute.v1", "channel_dispute"),
        (
            "chio.channel.release-authorization.v1",
            "channel_release_authorization",
        ),
        (
            "chio.channel.terminal-outcome-commitment.v1",
            "channel_terminal_outcome_commitment",
        ),
    ] {
        assert!(chio_core_types::is_supported_signed_artifact_schema(schema));
        assert!(chio_core_types::built_in_signed_artifact_registry()
            .iter()
            .any(|entry| entry.schema == schema
                && entry.artifact_kind == artifact_kind
                && entry.introduced_by == "micro-escrow-channels-v1"));
    }
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.channel.open.v9"
    ));
}

#[test]
fn financial_credential_signed_artifact_schemas_are_registered() {
    for (schema, artifact_kind) in [
        (
            "chio.fincred.credit-scorecard.v1",
            "financial_credit_scorecard",
        ),
        (
            "chio.fincred.exposure-history.v1",
            "financial_exposure_history",
        ),
        (
            "chio.fincred.settlement-reliability.v1",
            "financial_settlement_reliability",
        ),
        (
            "chio.fincred.premium-history.v1",
            "financial_premium_history",
        ),
        ("chio.fincred.loss-history.v1", "financial_loss_history"),
        ("chio.fincred.source-member.v1", "financial_source_member"),
        (
            "chio.fincred.source-checkpoint.v1",
            "financial_source_checkpoint",
        ),
        (
            "chio.fincred.source-completeness-attestation.v1",
            "financial_source_completeness_attestation",
        ),
    ] {
        assert!(chio_core_types::is_supported_signed_artifact_schema(schema));
        assert!(chio_core_types::built_in_signed_artifact_registry()
            .iter()
            .any(|entry| entry.schema == schema
                && entry.artifact_kind == artifact_kind
                && entry.introduced_by == "financial-credentials-v1"));
    }
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.fincred.credit-scorecard.v9"
    ));
}

#[test]
fn fiscal_signed_artifact_schemas_are_registered() {
    for (schema, artifact_kind) in [
        ("chio.fiscal.charter.v1", "fiscal_charter"),
        ("chio.fiscal.schedule.v1", "fiscal_schedule"),
        ("chio.fiscal.proposal.v1", "fiscal_proposal"),
        (
            "chio.fiscal.proposal-admission.v1",
            "fiscal_proposal_admission",
        ),
        ("chio.fiscal.approval.v1", "fiscal_approval"),
        ("chio.fiscal.activation.v1", "fiscal_activation"),
        (
            "chio.fiscal.consumer-readiness.v1",
            "fiscal_consumer_readiness",
        ),
        (
            "chio.fiscal.continuity-checkpoint.v1",
            "fiscal_continuity_checkpoint",
        ),
    ] {
        assert!(chio_core_types::is_supported_signed_artifact_schema(schema));
        assert!(chio_core_types::built_in_signed_artifact_registry()
            .iter()
            .any(|entry| entry.schema == schema
                && entry.artifact_kind == artifact_kind
                && entry.introduced_by == "fiscal-constitutions-v1"));
    }
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.fiscal.charter.v9"
    ));
}

#[test]
fn root_authority_signed_artifact_schemas_are_registered() {
    for (schema, artifact_kind) in [
        ("chio.root-policy.v1", "root_policy"),
        ("chio.idp-key-snapshot.v1", "idp_key_snapshot"),
    ] {
        assert!(chio_core_types::is_supported_signed_artifact_schema(schema));
        assert!(chio_core_types::built_in_signed_artifact_registry()
            .iter()
            .any(|entry| entry.schema == schema
                && entry.artifact_kind == artifact_kind
                && entry.introduced_by == "root-authority-v1"));
    }
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.root-policy.v2"
    ));
}

#[test]
fn fiscal_genesis_policy_remains_outside_the_signed_artifact_registry() {
    let schema = "chio.fiscal.genesis-policy.v1";
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        schema
    ));
    assert!(chio_core_types::built_in_signed_artifact_registry()
        .iter()
        .all(|entry| entry.schema != schema));

    let registry: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/registry.json"
    )))
    .expect("schema registry parses");
    assert!(registry
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("registry artifacts are present")
        .iter()
        .all(|entry| entry.get("schema").and_then(serde_json::Value::as_str) != Some(schema)));
}

#[test]
fn econsim_qualification_matrix_is_registered_and_unknown_versions_fail_closed() {
    let schema = "chio.econsim.qualification-matrix.v1";
    assert!(chio_core_types::is_supported_signed_artifact_schema(schema));
    assert!(chio_core_types::built_in_signed_artifact_registry()
        .iter()
        .any(|entry| entry.schema == schema
            && entry.artifact_kind == "economic_simulation_qualification_matrix"
            && entry.introduced_by == "economic-wind-tunnel-v1"));
    assert!(chio_core_types::validate_signed_artifact_schema(schema).is_ok());
    assert!(chio_core_types::validate_signed_artifact_schema(
        "chio.econsim.qualification-matrix.v9"
    )
    .is_err());

    let body: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/chio-econsim/v1/fixtures/qualification-matrix.positive.json"
    )))
    .expect("econsim qualification fixture parses");
    assert_eq!(body["schema"], schema);
    #[derive(Clone, serde::Serialize)]
    #[serde(transparent)]
    struct QualificationMatrix(serde_json::Value);
    impl chio_core_types::receipt::lineage::SignedExportPayload for QualificationMatrix {
        const SCHEMA_ID: &'static str = "chio.econsim.qualification-matrix.v1";
    }
    // Pending removal. Registry membership alone grants no signing role.
    use chio_core_types::crypto::{AuthorityRole, RoleSigner};
    let signer = RoleSigner::new(
        AuthorityRole::Receipt,
        std::sync::Arc::new(Keypair::from_seed(&[91; 32])),
    );
    assert!(matches!(
        chio_core_types::receipt::lineage::SignedExportEnvelope::sign(QualificationMatrix(body), &signer),
        Err(chio_core_types::Error::UnregisteredSchemaId(id)) if id == schema
    ));
}

#[test]
fn fiscal_signed_artifact_registry_names_exact_schema_files() {
    let registry: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/registry.json"
    )))
    .expect("schema registry parses");
    let rows: BTreeMap<&str, &str> = registry
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("registry artifacts are present")
        .iter()
        .filter_map(|entry| {
            let schema = entry.get("schema")?.as_str()?;
            schema.starts_with("chio.fiscal.").then(|| {
                (
                    schema,
                    entry
                        .get("schemaFile")
                        .and_then(serde_json::Value::as_str)
                        .expect("fiscal registry entry has schemaFile"),
                )
            })
        })
        .collect();
    assert_eq!(
        rows,
        BTreeMap::from([
            (
                "chio.fiscal.activation.v1",
                "spec/schemas/chio-fiscal/v1/activation.schema.json",
            ),
            (
                "chio.fiscal.approval.v1",
                "spec/schemas/chio-fiscal/v1/approval.schema.json",
            ),
            (
                "chio.fiscal.charter.v1",
                "spec/schemas/chio-fiscal/v1/charter.schema.json",
            ),
            (
                "chio.fiscal.consumer-readiness.v1",
                "spec/schemas/chio-fiscal/v1/consumer-readiness.schema.json",
            ),
            (
                "chio.fiscal.continuity-checkpoint.v1",
                "spec/schemas/chio-fiscal/v1/continuity-checkpoint.schema.json",
            ),
            (
                "chio.fiscal.proposal-admission.v1",
                "spec/schemas/chio-fiscal/v1/proposal-admission.schema.json",
            ),
            (
                "chio.fiscal.proposal.v1",
                "spec/schemas/chio-fiscal/v1/proposal.schema.json",
            ),
            (
                "chio.fiscal.schedule.v1",
                "spec/schemas/chio-fiscal/v1/schedule.schema.json",
            ),
        ])
    );
}

#[test]
fn new_economy_artifact_families_are_registered_exactly() {
    let registry: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/registry.json"
    )))
    .expect("schema registry parses");
    let mut rows: Vec<(&str, &str, &str, &str)> = registry
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("registry artifacts are present")
        .iter()
        .filter_map(|entry| {
            let schema = entry.get("schema")?.as_str()?;
            matches!(
                schema,
                "chio.obligation.status-proof.v1"
                    | "chio.credit.facility-bind.v1"
                    | "chio.credit.receivable-iou-envelope.v1"
                    | "chio.factor.normalized-assignment-request.v1"
                    | "chio.factor.receivable-claim.v1"
                    | "chio.factor.assignment-offer.v1"
                    | "chio.factor.discount-quote.v1"
                    | "chio.factor.assignment-bind-authorization.v1"
                    | "chio.factor.assignment-agreement.v1"
                    | "chio.factor.assignment-acknowledgement.v1"
                    | "chio.factor.assignment-not-applied.v1"
                    | "chio.parametric.policy.v1"
            )
            .then(|| {
                (
                    schema,
                    entry
                        .get("artifactKind")
                        .and_then(serde_json::Value::as_str)
                        .expect("economy registry entry has artifactKind"),
                    entry
                        .get("introducedBy")
                        .and_then(serde_json::Value::as_str)
                        .expect("economy registry entry has introducedBy"),
                    entry
                        .get("schemaFile")
                        .and_then(serde_json::Value::as_str)
                        .expect("economy registry entry has schemaFile"),
                )
            })
        })
        .collect();

    let mut expected = [
        (
            "chio.obligation.status-proof.v1",
            "obligation_status_proof",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/obligation-status-proof.v1.json",
        ),
        (
            "chio.credit.facility-bind.v1",
            "credit_facility_bind",
            "credit-admission-v1",
            "spec/schemas/chio-economy/credit-facility-bind.v1.json",
        ),
        (
            "chio.credit.receivable-iou-envelope.v1",
            "credit_iou_envelope",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/receivable-iou-envelope.v1.json",
        ),
        (
            "chio.factor.normalized-assignment-request.v1",
            "factor_normalized_assignment_request",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/factor-normalized-assignment-request.v1.json",
        ),
        (
            "chio.factor.receivable-claim.v1",
            "factor_receivable_claim",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/factor-receivable-claim.v1.json",
        ),
        (
            "chio.factor.assignment-offer.v1",
            "factor_assignment_offer",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/factor-assignment-offer.v1.json",
        ),
        (
            "chio.factor.discount-quote.v1",
            "factor_discount_quote",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/factor-discount-quote.v1.json",
        ),
        (
            "chio.factor.assignment-bind-authorization.v1",
            "factor_assignment_bind_authorization",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/factor-assignment-bind-authorization.v1.json",
        ),
        (
            "chio.factor.assignment-agreement.v1",
            "factor_assignment_agreement",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/factor-assignment-agreement.v1.json",
        ),
        (
            "chio.factor.assignment-acknowledgement.v1",
            "factor_assignment_acknowledgement",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/factor-assignment-acknowledgement.v1.json",
        ),
        (
            "chio.factor.assignment-not-applied.v1",
            "factor_assignment_not_applied",
            "receivables-factoring-v1",
            "spec/schemas/chio-economy/factor-assignment-not-applied.v1.json",
        ),
        (
            "chio.parametric.policy.v1",
            "parametric_policy",
            "parametric-insurance-v1",
            "spec/schemas/chio-parametric/v1/policy.schema.json",
        ),
    ];
    rows.sort_unstable();
    expected.sort_unstable();
    assert_eq!(rows, expected);
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        "chio.obligation.status-proof.v1"
    ));
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.obligation.status-proof.v9"
    ));
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        "chio.credit.facility-bind.v1"
    ));
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.credit.facility-bind.v9"
    ));
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        "chio.credit.receivable-iou-envelope.v1"
    ));
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.credit.iou-envelope.v9"
    ));
    for schema in [
        "chio.factor.normalized-assignment-request.v1",
        "chio.factor.receivable-claim.v1",
        "chio.factor.assignment-offer.v1",
        "chio.factor.discount-quote.v1",
    ] {
        assert!(!chio_core_types::is_supported_signed_artifact_schema(
            schema
        ));
    }
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        "chio.factor.assignment-bind-authorization.v1"
    ));
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.factor.assignment-bind-authorization.v9"
    ));
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        "chio.factor.assignment-agreement.v1"
    ));
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.factor.assignment-agreement.v9"
    ));
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        "chio.factor.assignment-acknowledgement.v1"
    ));
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.factor.assignment-acknowledgement.v9"
    ));
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        "chio.factor.assignment-not-applied.v1"
    ));
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.factor.assignment-not-applied.v9"
    ));
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        "chio.parametric.policy.v1"
    ));
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        "chio.parametric.policy.v9"
    ));
}

#[test]
fn outcome_signed_artifact_schemas_are_registered_exactly() {
    let registry: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/registry.json"
    )))
    .expect("schema registry parses");
    let mut rows: Vec<(&str, &str, &str, &str)> = registry
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("registry artifacts are present")
        .iter()
        .filter_map(|entry| {
            let schema = entry.get("schema")?.as_str()?;
            schema.starts_with("chio.outcome.").then(|| {
                (
                    schema,
                    entry
                        .get("artifactKind")
                        .and_then(serde_json::Value::as_str)
                        .expect("outcome registry entry has artifactKind"),
                    entry
                        .get("introducedBy")
                        .and_then(serde_json::Value::as_str)
                        .expect("outcome registry entry has introducedBy"),
                    entry
                        .get("schemaFile")
                        .and_then(serde_json::Value::as_str)
                        .expect("outcome registry entry has schemaFile"),
                )
            })
        })
        .collect();
    let mut expected = [
        (
            chio_core_types::CHIO_OUTCOME_PREDICATE_V1_SCHEMA,
            "outcome_predicate",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/predicate.schema.json",
        ),
        (
            chio_core_types::CHIO_OUTCOME_PRICING_V1_SCHEMA,
            "outcome_pricing",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/pricing.schema.json",
        ),
        (
            chio_core_types::CHIO_OUTCOME_SLA_V1_SCHEMA,
            "outcome_sla",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/sla.schema.json",
        ),
        (
            chio_core_types::CHIO_OUTCOME_ELIGIBILITY_V1_SCHEMA,
            "outcome_eligibility",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/eligibility.schema.json",
        ),
        (
            chio_core_types::CHIO_OUTCOME_DELIVERY_CHECKPOINT_V1_SCHEMA,
            "outcome_delivery_checkpoint",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/delivery-checkpoint.schema.json",
        ),
        (
            chio_core_types::CHIO_OUTCOME_DELIVERY_ACKNOWLEDGEMENT_V1_SCHEMA,
            "outcome_delivery_acknowledgement",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/delivery-acknowledgement.schema.json",
        ),
        (
            chio_core_types::CHIO_OUTCOME_DELIVERY_NONACCEPTANCE_V1_SCHEMA,
            "outcome_delivery_nonacceptance",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/delivery-nonacceptance.schema.json",
        ),
        (
            chio_core_types::CHIO_OUTCOME_OUTPUT_PROVENANCE_V1_SCHEMA,
            "outcome_output_provenance",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/output-provenance.schema.json",
        ),
        (
            chio_core_types::CHIO_OUTCOME_CONTRACTUAL_ZERO_V1_SCHEMA,
            "outcome_contractual_zero",
            "verified-outcome-pricing-v1",
            "spec/schemas/chio-outcome/v1/contractual-zero.schema.json",
        ),
    ];

    rows.sort_unstable();
    expected.sort_unstable();
    assert_eq!(rows, expected);
    for (schema, ..) in expected {
        assert!(chio_core_types::is_supported_signed_artifact_schema(schema));
        let unsupported = format!(
            "{}.v9",
            schema.strip_suffix(".v1").expect("v1 schema suffix")
        );
        assert!(!chio_core_types::is_supported_signed_artifact_schema(
            &unsupported
        ));
    }
    for schema in ["chio.outcome.request.v1", "chio.outcome.verdict.v1"] {
        assert!(!chio_core_types::is_supported_signed_artifact_schema(
            schema
        ));
    }
}

#[test]
fn known_signed_artifact_schemas_match_public_registry_or_internal_exemption() {
    let registry: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/registry.json"
    )))
    .expect("schema registry parses");
    let registered_schemas: BTreeSet<&str> = registry
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("registry artifacts are present")
        .iter()
        .filter_map(|entry| entry.get("schema").and_then(serde_json::Value::as_str))
        .collect();
    let internal_only_schemas: BTreeSet<&str> = [
        "chio.session_anchor.v1",
        "chio.runtime-attestation.azure-maa.jwt.v1",
        "chio.runtime-attestation.aws-nitro-attestation.v1",
        "chio.runtime-attestation.google-confidential-vm.jwt.v1",
        "chio.runtime-attestation.enterprise-verifier.json.v1",
    ]
    .into_iter()
    .collect();
    // Ids registered before their body is frozen have no registry.json row
    // yet; the body freeze adds it and deletes the list.
    let pending = pending_body_freeze::pending_body_freeze_ids();
    let missing_schemas: Vec<&str> = chio_core_types::KNOWN_SIGNED_ARTIFACT_SCHEMAS
        .iter()
        .copied()
        .filter(|schema| {
            !registered_schemas.contains(schema)
                && !internal_only_schemas.contains(schema)
                && !pending.contains(schema)
        })
        .collect();

    assert!(
        missing_schemas.is_empty(),
        "known signed-artifact schemas missing from registry.json or internal exemption list: {missing_schemas:?}"
    );
}

#[test]
#[ignore = "pq-cutover-freeze: spec/schemas/registry.json"]
fn built_in_signed_artifact_registry_matches_public_metadata() {
    let registry: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/registry.json"
    )))
    .expect("schema registry parses");
    let registered_metadata: BTreeMap<&str, (&str, &str)> = registry
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("registry artifacts are present")
        .iter()
        .map(|entry| {
            let schema = entry
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .expect("registry artifact has schema");
            let artifact_kind = entry
                .get("artifactKind")
                .and_then(serde_json::Value::as_str)
                .expect("registry artifact has artifactKind");
            let introduced_by = entry
                .get("introducedBy")
                .and_then(serde_json::Value::as_str)
                .expect("registry artifact has introducedBy");
            (schema, (artifact_kind, introduced_by))
        })
        .collect();
    let internal_only_schemas: BTreeSet<&str> = [
        "chio.session_anchor.v1",
        "chio.runtime-attestation.azure-maa.jwt.v1",
        "chio.runtime-attestation.aws-nitro-attestation.v1",
        "chio.runtime-attestation.google-confidential-vm.jwt.v1",
        "chio.runtime-attestation.enterprise-verifier.json.v1",
    ]
    .into_iter()
    .collect();

    for entry in chio_core_types::built_in_signed_artifact_registry() {
        let Some((artifact_kind, introduced_by)) = registered_metadata.get(entry.schema.as_str())
        else {
            assert!(
                internal_only_schemas.contains(entry.schema.as_str()),
                "built-in signed-artifact registry row missing from registry.json or internal exemption list: {}",
                entry.schema
            );
            continue;
        };
        assert_eq!(
            entry.artifact_kind, *artifact_kind,
            "built-in artifact kind must match registry.json for {}",
            entry.schema
        );
        assert_eq!(
            entry.introduced_by, *introduced_by,
            "built-in introducedBy must match registry.json for {}",
            entry.schema
        );
    }
}

/// Bidirectional schema-registry parity for the cognition-market finding
/// family and for the open-market penalty artifact its challenge lane
/// registers. The generic test above proves allowlist-to-registry
/// correspondence only; a row added to registry.json without a matching
/// allowlist registration (or vice versa) would pass it. This table is the
/// lane's explicit row list: standalone signed schemas carry their exact
/// registration metadata, and registry-only unsigned schemas are enumerated
/// separately. Each change that registers a schema in this lane extends
/// the matching table.
#[test]
#[ignore = "pq-cutover-freeze: spec/schemas/registry.json"]
fn finding_family_schema_registry_parity_is_bidirectional() {
    /// The open-market penalty body is frozen and lives outside the
    /// `chio.finding.` namespace, but the finding challenge lane owns its
    /// public registration, so it belongs to this table.
    const MARKET_PENALTY_SCHEMA: &str = "chio.registry.market-penalty.v1";

    fn in_finding_lane(schema: &str) -> bool {
        schema.starts_with("chio.finding.") || schema == MARKET_PENALTY_SCHEMA
    }

    const EXPECTED_SIGNED: &[(&str, &str, &str, &str)] = &[
        (
            "chio.finding.audit-seed-witness.v1",
            "finding_audit_seed_witness",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/audit-seed-witness.schema.json",
        ),
        (
            "chio.finding.bond-store-snapshot.v1",
            "finding_bond_store_snapshot",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/bond-store-snapshot.schema.json",
        ),
        (
            "chio.finding.current-listing-assertion.v1",
            "finding_current_listing_assertion",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/current-listing-assertion.schema.json",
        ),
        (
            "chio.finding.hosted-api-key-lifecycle.v1",
            "finding_hosted_api_key_lifecycle",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-api-key-lifecycle.schema.json",
        ),
        (
            "chio.finding.hosted-archive-manifest.v1",
            "hosted_archive_manifest",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-archive-manifest.schema.json",
        ),
        (
            "chio.finding.hosted-authority-transition.v1",
            "hosted_authority_transition",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-authority-transition.schema.json",
        ),
        (
            "chio.finding.hosted-canary-observation.v1",
            "finding_hosted_canary_observation",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-canary-observation.schema.json",
        ),
        (
            "chio.finding.hosted-gc-receipt.v1",
            "hosted_gc_receipt",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-gc-receipt.schema.json",
        ),
        (
            "chio.finding.hosted-journal-checkpoint.v1",
            "hosted_journal_checkpoint",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-journal-checkpoint.schema.json",
        ),
        (
            "chio.finding.hosted-legal-hold.v1",
            "hosted_legal_hold",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-legal-hold.schema.json",
        ),
        (
            "chio.finding.hosted-principal-lifecycle.v1",
            "hosted_principal_lifecycle",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-principal-lifecycle.schema.json",
        ),
        (
            "chio.finding.hosted-principal-replication-event.v1",
            "hosted_principal_replication_event",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-principal-replication-event.schema.json",
        ),
        (
            "chio.finding.hosted-quota-alert.v1",
            "hosted_quota_alert",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-quota-alert.schema.json",
        ),
        (
            "chio.finding.hosted-replication-check.v1",
            "hosted_replication_check",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-replication-check.schema.json",
        ),
        (
            "chio.finding.hosted-replication-event.v1",
            "hosted_replication_event",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-replication-event.schema.json",
        ),
        (
            "chio.finding.hosted-restore-verification.v1",
            "hosted_restore_verification",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-restore-verification.schema.json",
        ),
        (
            "chio.finding.hosted-sqlite-import-batch.v1",
            "hosted_sqlite_import_batch",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-sqlite-import-batch.schema.json",
        ),
        (
            "chio.finding.hosted.aggregate-checkpoint.v1",
            "hosted_aggregate_checkpoint",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/hosted-aggregate-checkpoint.schema.json",
        ),
        (
            "chio.finding.operator-purchase-job.v1",
            "finding_operator_purchase_job",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/operator-purchase-job.schema.json",
        ),
        (
            "chio.finding.pool-debit-authorization.v1",
            "finding_pool_debit_authorization",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/pool-debit-authorization.schema.json",
        ),
        (
            "chio.finding.status-intent-submission.v1",
            "finding_status_intent_submission",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/status-intent-submission.schema.json",
        ),
        (
            "chio.finding.voluntary-retraction-receipt.v1",
            "finding_voluntary_retraction_receipt",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/voluntary-retraction-receipt.schema.json",
        ),
        (
            "chio.finding.worker-attested-result.v1",
            "finding_worker_attested_result",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/worker-attested-result.schema.json",
        ),
        (
            "chio.finding.worker-capability.v1",
            "finding_worker_capability",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/worker-capability.schema.json",
        ),
        (
            "chio.finding.anchor-checkpoint-publication.v1",
            "finding_anchor_checkpoint_publication",
            "signing-wrapper-v2",
            "spec/schemas/chio-wire/v1/finding/anchor-checkpoint-publication.schema.json",
        ),
        (
            "chio.finding.v1",
            "finding",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/finding.schema.json",
        ),
        (
            "chio.finding.admission.v1",
            "finding_admission",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/admission.schema.json",
        ),
        (
            "chio.finding.audit-epoch.v1",
            "finding_audit_epoch",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/audit-epoch.schema.json",
        ),
        (
            "chio.finding.audit-report.v1",
            "finding_audit_report",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/audit-report.schema.json",
        ),
        (
            "chio.finding.audit-round-authorization.v1",
            "finding_audit_round_authorization",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/audit-round-authorization.schema.json",
        ),
        (
            "chio.finding.authority-status.v1",
            "finding_authority_status",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/authority-status.schema.json",
        ),
        (
            "chio.finding.bond-backing.v1",
            "finding_bond_backing",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/bond-backing.schema.json",
        ),
        (
            "chio.finding.challenge-enforcement.v1",
            "finding_challenge_enforcement",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/challenge-enforcement.schema.json",
        ),
        (
            "chio.finding.challenge-outcome.v1",
            "finding_challenge_outcome",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/challenge-outcome.schema.json",
        ),
        (
            "chio.finding.challenge-verifier-profile.v1",
            "finding_challenge_verifier_profile",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/challenge-verifier-profile.schema.json",
        ),
        (
            "chio.finding.challenge.v1",
            "finding_challenge",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/challenge.schema.json",
        ),
        (
            "chio.finding.claim-allocation.v1",
            "finding_claim_allocation",
            "cognition-market-hosted-completion",
            "spec/schemas/chio-finding/v1/claim-allocation.schema.json",
        ),
        (
            "chio.finding.failed-delivery.v1",
            "finding_failed_delivery",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/failed-delivery.schema.json",
        ),
        (
            "chio.finding.finalized-bond-snapshot.v1",
            "finding_finalized_bond_snapshot",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/finalized-bond-snapshot.schema.json",
        ),
        (
            "chio.finding.key-revocation.v1",
            "finding_key_revocation",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/key-revocation.schema.json",
        ),
        (
            "chio.finding.liability.v1",
            "finding_liability",
            "cognition-market-hosted-completion",
            "spec/schemas/chio-finding/v1/liability.schema.json",
        ),
        (
            "chio.finding.market-terms.v1",
            "finding_market_terms",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/market-terms.schema.json",
        ),
        (
            "chio.finding.pool-allocation.v1",
            "finding_pool_allocation",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/pool-allocation.schema.json",
        ),
        (
            "chio.finding.purchase-record.v1",
            "finding_purchase_record",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/purchase-record.schema.json",
        ),
        (
            "chio.finding.purchase-result.v1",
            "finding_purchase_result",
            "cognition-market-hosted-completion",
            "spec/schemas/chio-finding/v1/purchase-result.schema.json",
        ),
        (
            "chio.finding.seller-authorization.v1",
            "finding_seller_authorization",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/seller-authorization.schema.json",
        ),
        (
            "chio.finding.status-epoch.v1",
            "finding_status_epoch",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/status-epoch.schema.json",
        ),
        (
            "chio.finding.verified-fix-submission.v1",
            "finding_verified_fix_submission",
            "cognition-market-hosted-completion",
            "spec/schemas/chio-finding/v1/verified-fix-submission.schema.json",
        ),
        (
            "chio.finding.verifier-report.v1",
            "finding_verifier_report",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/verifier-report.schema.json",
        ),
        (
            "chio.finding.voluntary-retraction.v1",
            "finding_voluntary_retraction",
            "cognition-market-hosted-completion",
            "spec/schemas/chio-finding/v1/voluntary-retraction.schema.json",
        ),
        (
            MARKET_PENALTY_SCHEMA,
            "open_market_penalty",
            "finding-market-v1",
            "spec/schemas/chio-finding/v1/market-penalty.schema.json",
        ),
    ];
    const EXPECTED_REGISTRY_ONLY: &[&str] = &[
        "chio.finding.bond-observation-request.v1",
        "chio.finding.bond-observation-response.v1",
        "chio.finding.delivery.v1",
        "chio.finding.hosted-authenticated-delivery.v1",
        "chio.finding.hosted-qualification.v1",
        "chio.finding.impairment-publisher-request.v1",
        "chio.finding.impairment-publisher-response.v1",
        "chio.finding.purchase-context.v1",
        "chio.finding.recovery-context.v1",
        "chio.finding.replay-observation.v1",
        "chio.finding.replay-recipe-input.v1",
        "chio.finding.status-proof-input.v1",
    ];

    let registry: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/registry.json"
    )))
    .expect("schema registry parses");
    let registry_rows: BTreeMap<&str, (&str, &str, &str)> = registry
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("registry artifacts are present")
        .iter()
        .filter_map(|entry| {
            let schema = entry
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .expect("registry artifact has schema");
            if !in_finding_lane(schema) {
                return None;
            }
            let artifact_kind = entry
                .get("artifactKind")
                .and_then(serde_json::Value::as_str)
                .expect("registry artifact has artifactKind");
            let introduced_by = entry
                .get("introducedBy")
                .and_then(serde_json::Value::as_str)
                .expect("registry artifact has introducedBy");
            let schema_file = entry
                .get("schemaFile")
                .and_then(serde_json::Value::as_str)
                .expect("registry artifact has schemaFile");
            Some((schema, (artifact_kind, introduced_by, schema_file)))
        })
        .collect();
    let built_in_rows: BTreeMap<String, (String, String)> =
        chio_core_types::built_in_signed_artifact_registry()
            .into_iter()
            .filter(|entry| in_finding_lane(&entry.schema))
            .map(|entry| (entry.schema, (entry.artifact_kind, entry.introduced_by)))
            .collect();

    for (schema, artifact_kind, introduced_by, schema_file) in EXPECTED_SIGNED {
        assert!(
            chio_core_types::is_supported_signed_artifact_schema(schema),
            "expected signed finding-family schema must be supported: {schema}"
        );
        let (built_kind, built_introduced_by) = built_in_rows
            .get(*schema)
            .unwrap_or_else(|| panic!("expected signed row missing from allowlist: {schema}"));
        assert_eq!(built_kind, artifact_kind, "allowlist kind for {schema}");
        assert_eq!(
            built_introduced_by, introduced_by,
            "allowlist introducedBy for {schema}"
        );
        let (reg_kind, reg_introduced_by, reg_schema_file) = registry_rows
            .get(*schema)
            .unwrap_or_else(|| panic!("expected signed row missing from registry.json: {schema}"));
        assert_eq!(reg_kind, artifact_kind, "registry.json kind for {schema}");
        assert_eq!(
            reg_introduced_by, introduced_by,
            "registry.json introducedBy for {schema}"
        );
        assert_eq!(
            reg_schema_file, schema_file,
            "registry.json schemaFile for {schema}"
        );
    }
    for schema in EXPECTED_REGISTRY_ONLY {
        assert!(
            registry_rows.contains_key(schema),
            "expected registry-only row missing from registry.json: {schema}"
        );
        assert!(
            !built_in_rows.contains_key(*schema),
            "registry-only finding-family schema must stay out of the signed allowlist: {schema}"
        );
    }

    let expected: BTreeSet<&str> = EXPECTED_SIGNED
        .iter()
        .map(|(schema, _, _, _)| *schema)
        .chain(EXPECTED_REGISTRY_ONLY.iter().copied())
        .collect();
    for schema in built_in_rows.keys() {
        assert!(
            expected.contains(schema.as_str()),
            "finding-family allowlist row has no explicit parity entry: {schema}"
        );
    }
    for schema in registry_rows.keys() {
        assert!(
            expected.contains(schema),
            "finding-family registry.json row has no explicit parity entry: {schema}"
        );
    }
}

#[test]
fn public_settlement_dispatch_and_receipt_schemas_are_supported() {
    let registry: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/registry.json"
    )))
    .expect("schema registry parses");
    let settlement_schemas: Vec<&str> = registry
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("registry artifacts are present")
        .iter()
        .filter(|entry| {
            matches!(
                entry
                    .get("artifactKind")
                    .and_then(serde_json::Value::as_str),
                Some("web3_settlement_dispatch" | "web3_settlement_execution_receipt")
            )
        })
        .map(|entry| {
            entry
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .expect("registry artifact has schema")
        })
        .collect();

    assert_eq!(settlement_schemas.len(), 2);
    for schema in settlement_schemas {
        assert!(
            chio_core_types::is_supported_signed_artifact_schema(schema),
            "public settlement schema should be supported by the core signed-artifact gate: {schema}"
        );
    }
}

#[test]
fn governed_action_evidence_schemas_are_registered() {
    for (schema, artifact_kind) in [
        ("chio.capability.proof.v1", "capability_proof"),
        ("chio.guard.decision.v1", "guard_decision"),
        ("chio.policy.bundle.v1", "policy_bundle"),
        ("chio.trust.root.v1", "trust_root"),
    ] {
        assert!(
            chio_core_types::is_supported_signed_artifact_schema(schema),
            "governed-action evidence schema should be supported: {schema}"
        );
        assert!(
            chio_core_types::built_in_signed_artifact_registry()
                .iter()
                .any(|entry| entry.schema == schema
                    && entry.artifact_kind == artifact_kind
                    && entry.introduced_by == "transaction-passport-v1"),
            "governed-action evidence schema should have a built-in registry row: {schema}"
        );
    }
}

#[test]
fn proof_room_fixture_catalog_schema_is_registered() {
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        PROOF_ROOM_FIXTURE_CATALOG_SCHEMA
    ));
    assert!(chio_core_types::built_in_signed_artifact_registry()
        .iter()
        .any(|entry| entry.schema == PROOF_ROOM_FIXTURE_CATALOG_SCHEMA
            && entry.artifact_kind == "proof_room_fixture_catalog"
            && entry.introduced_by == "proof-room-v1"));
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        PROOF_ROOM_FIXTURE_ROOT_CATALOG_SCHEMA
    ));
    assert!(chio_core_types::built_in_signed_artifact_registry()
        .iter()
        .any(
            |entry| entry.schema == PROOF_ROOM_FIXTURE_ROOT_CATALOG_SCHEMA
                && entry.artifact_kind == "proof_room_fixture_root_catalog"
                && entry.introduced_by == "proof-room-v1"
        ));
}

#[test]
fn public_settlement_anchor_evidence_schemas_are_registered() {
    for (schema, artifact_kind, introduced_by) in [
        (
            "chio.anchor-inclusion-proof.v1",
            "anchor_inclusion_proof",
            "checkpoint-transparency-v1",
        ),
        (
            "chio.anchor-proof-bundle.v1",
            "anchor_proof_bundle",
            "checkpoint-transparency-v1",
        ),
    ] {
        assert!(
            chio_core_types::is_supported_signed_artifact_schema(schema),
            "anchor evidence schema should be supported: {schema}"
        );
        assert!(
            chio_core_types::built_in_signed_artifact_registry()
                .iter()
                .any(|entry| entry.schema == schema
                    && entry.artifact_kind == artifact_kind
                    && entry.introduced_by == introduced_by),
            "anchor evidence schema should have a built-in registry row: {schema}"
        );
    }
}

#[test]
fn bbs_projection_manifest_schema_is_registered() {
    assert!(chio_core_types::is_supported_signed_artifact_schema(
        BBS_PROJECTION_MANIFEST_V1_SCHEMA
    ));
    assert!(chio_core_types::built_in_signed_artifact_registry()
        .iter()
        .any(|entry| entry.schema == BBS_PROJECTION_MANIFEST_V1_SCHEMA
            && entry.artifact_kind == "bbs_projection_manifest"
            && entry.introduced_by == "crypto-context-v1"));
}

fn session_anchor_body(kernel: &Keypair) -> SessionAnchorBody {
    let auth = SessionAuthContext::streamable_http_static_bearer(
        "static-bearer:abcd1234",
        "cafebabe",
        Some("https://app.example".to_string()),
    );
    SessionAnchorBody::new(
        "anchor-schema",
        SessionAnchorContext::new(
            SessionId::new("sess-schema"),
            "agent-schema".to_string(),
            auth,
            None,
        ),
        1,
        1_710_000_000,
        kernel.public_key(),
    )
    .expect("session anchor body builds")
}

fn receipt_lineage_body(kernel: &Keypair) -> ReceiptLineageStatementBody {
    let endpoints = ReceiptLineageEndpoints::new(
        "parent-receipt-schema",
        "child-receipt-schema",
        RequestId::new("parent-req-schema"),
        RequestId::new("child-req-schema"),
        SessionAnchorReference::new("parent-anchor", sha256_hex(b"parent-anchor")),
        SessionAnchorReference::new("child-anchor", sha256_hex(b"child-anchor")),
    );
    ReceiptLineageStatementBody::new(
        "lineage-schema",
        endpoints,
        ReceiptLineageRelationKind::LocalChild,
        1_710_000_000,
        kernel.public_key(),
    )
}

fn request_lineage_record() -> RequestLineageRecord {
    RequestLineageRecord::new(
        RequestId::new("request-lineage-schema"),
        SessionAnchorReference::new("anchor-schema", sha256_hex(b"anchor-schema")),
        OperationKind::ToolCall,
        RequestLineageMode::LocalChild,
        1_710_000_000,
    )
}

fn sign_body<T: serde::Serialize>(schema_id: &str, body: &T, keypair: &Keypair) -> Signature {
    keypair
        .sign_wrapped(
            schema_id,
            &chio_core_types::CanonicalBytes::from_serializable(body).expect("body canonicalizes"),
        )
        .expect("body signs")
}

fn session_anchor_from_body(body: SessionAnchorBody, signature: Signature) -> SessionAnchor {
    SessionAnchor {
        schema: body.schema,
        id: body.id,
        session_id: body.session_id,
        agent_id: body.agent_id,
        auth_context: body.auth_context,
        auth_context_hash: body.auth_context_hash,
        auth_method_hash: body.auth_method_hash,
        proof_binding: body.proof_binding,
        auth_epoch: body.auth_epoch,
        issued_at: body.issued_at,
        kernel_key: body.kernel_key,
        signature,
    }
}

fn receipt_lineage_from_body(
    body: ReceiptLineageStatementBody,
    signature: Signature,
) -> ReceiptLineageStatement {
    ReceiptLineageStatement {
        schema: body.schema,
        id: body.id,
        parent_receipt_id: body.parent_receipt_id,
        child_receipt_id: body.child_receipt_id,
        parent_request_id: body.parent_request_id,
        child_request_id: body.child_request_id,
        parent_session_anchor: body.parent_session_anchor,
        child_session_anchor: body.child_session_anchor,
        relation_kind: body.relation_kind,
        evidence_class: body.evidence_class,
        continuation_token_id: body.continuation_token_id,
        issued_at: body.issued_at,
        kernel_key: body.kernel_key,
        signature,
    }
}

// W3a D1 and D2 remove these wire IDs from both sides of the wrapper.
const RETIRED_CALL_CHAIN_SCHEMAS: [&str; 2] = [
    "chio.call_chain_continuation.v1",
    "chio.governed-upstream-call-chain-proof.v1",
];

fn assert_unregistered(schema: &str) {
    assert!(!chio_core_types::is_supported_signed_artifact_schema(
        schema
    ));
    assert!(!chio_core_types::registered_wrapper_schema(schema));
    assert!(!chio_core_types::built_in_signed_artifact_registry()
        .iter()
        .any(|entry| entry.schema == schema));
    assert!(matches!(
        chio_core_types::validate_signed_artifact_schema(schema),
        Err(chio_core_types::Error::CanonicalJson(message))
            if message == format!("unsupported signed-artifact schema: {schema}")
    ));
}

#[test]
fn retired_federation_and_frost_ids_are_unregistered() -> chio_core_types::Result<()> {
    use chio_core_types::crypto::{
        ensure_schema_role, registered_wrapper_schema_role, sign_wrapped, verify_wrapped,
        AuthorityRole,
    };
    use chio_core_types::Error;

    // Keep the body, public key and valid signature fixed. Only the wrapper
    // schema changes, so both operations must fail at schema lookup.
    let keypair = Keypair::generate();
    let body = session_anchor_body(&keypair);
    let active = chio_core_types::session::CHIO_SESSION_ANCHOR_SCHEMA;
    let pin = keypair.public_key();
    let (outcome, _) = sign_wrapped(&keypair, active, &body)?;
    assert_eq!(outcome.public_key, pin);
    verify_wrapped(&pin, active, &body, &outcome.signature)?;

    let retired: [&str; 10] = [
        "chio.federation-activation-exchange.v1",
        "chio.federation-qualification-matrix.v1",
        "chio.federation-quorum-report.v1",
        "chio.federation-reputation-clearing.v1",
        "chio.frost.authorization-slot-checkpoint.v1",
        "chio.frost.authorization.v1",
        "chio.frost.dkg-package.v1",
        "chio.frost.dkg-round2-sealed.v1",
        "chio.frost.epoch-checkpoint.v1",
        "chio.frost.roster.v1",
    ];
    assert_eq!(BTreeSet::from(retired).len(), retired.len());
    for schema in retired {
        assert_unregistered(schema);
        assert_eq!(registered_wrapper_schema_role(schema), None, "{schema}");
        for role in AuthorityRole::ALL {
            assert!(
                matches!(
                    ensure_schema_role(schema, role),
                    Err(Error::RoleRefusedSchema { role: refused }) if refused == role
                ),
                "{role} is trusted for {schema}"
            );
        }
        assert!(
            matches!(
                sign_wrapped(&keypair, schema, &body),
                Err(Error::UnregisteredSchemaId(id)) if id == schema
            ),
            "{schema}"
        );
        assert!(
            matches!(
                verify_wrapped(&pin, schema, &body, &outcome.signature),
                Err(Error::UnregisteredSchemaId(id)) if id == schema
            ),
            "{schema}"
        );
    }
    Ok(())
}

#[test]
fn deleted_credential_flow_ids_are_unregistered() {
    use chio_core_types::crypto::registered_wrapper_schema_role;

    let deleted: [&str; 11] = [
        "chio.cross-issuer-migration.v1",
        "chio.financial-agent-passport-presentation-challenge.v1",
        "chio.financial-agent-passport-presentation-response.v1",
        "chio.financial-agent-passport.source-manifest.v1",
        "chio.financial.cross-issuer-entry-activation-decision.v1",
        "chio.financial.cross-issuer-migration.v1",
        "chio.financial.cross-issuer-trust-pack.v1",
        "chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1",
        "chio.financial.cross-issuer.lifecycle-checkpoint.v1",
        "chio.financial.cross-issuer.lifecycle-generation-pin.v1",
        "chio.financial.cross-issuer.lifecycle-result.v1",
    ];
    assert_eq!(BTreeSet::from(deleted).len(), deleted.len());
    for schema in deleted {
        assert_unregistered(schema);
        assert_eq!(registered_wrapper_schema_role(schema), None, "{schema}");
    }
}

#[test]
fn schema_tagged_signers_reject_unsupported_schema_ids() {
    let keypair = Keypair::generate();

    let mut anchor_body = session_anchor_body(&keypair);
    anchor_body.schema = UNSUPPORTED_SCHEMA.to_string();
    assert!(SessionAnchor::sign(anchor_body, &keypair).is_err());

    let mut lineage_body = receipt_lineage_body(&keypair);
    lineage_body.schema = UNSUPPORTED_SCHEMA.to_string();
    assert!(ReceiptLineageStatement::sign(lineage_body, &keypair).is_err());

    let body = session_anchor_body(&keypair);
    for schema in RETIRED_CALL_CHAIN_SCHEMAS {
        assert_unregistered(schema);
        assert!(matches!(
            chio_core_types::crypto::sign_wrapped(&keypair, schema, &body),
            Err(chio_core_types::Error::UnregisteredSchemaId(id)) if id == schema
        ));
    }
}

#[test]
fn schema_tagged_verifiers_reject_supported_key_with_unsupported_schema() {
    let keypair = Keypair::generate();

    let mut anchor_body = session_anchor_body(&keypair);
    anchor_body.schema = UNSUPPORTED_SCHEMA.to_string();
    let anchor_signature = sign_body(
        chio_core_types::session::CHIO_SESSION_ANCHOR_SCHEMA,
        &anchor_body,
        &keypair,
    );
    let anchor = session_anchor_from_body(anchor_body, anchor_signature);
    assert!(anchor.verify_signature(&keypair.public_key()).is_err());

    let mut lineage_body = receipt_lineage_body(&keypair);
    lineage_body.schema = UNSUPPORTED_SCHEMA.to_string();
    let lineage_signature = sign_body(
        chio_core_types::receipt::lineage::CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA,
        &lineage_body,
        &keypair,
    );
    let lineage = receipt_lineage_from_body(lineage_body, lineage_signature);
    assert!(lineage.verify_integrity_embedded_key().is_err());

    // Use a valid signature and the same body and pin throughout. The
    // retired identifier must fail before signature verification.
    let body = session_anchor_body(&keypair);
    let active = chio_core_types::session::CHIO_SESSION_ANCHOR_SCHEMA;
    let signature = sign_body(active, &body, &keypair);
    let pin = keypair.public_key();
    chio_core_types::crypto::verify_wrapped(&pin, active, &body, &signature)
        .expect("the control signature verifies");
    for schema in RETIRED_CALL_CHAIN_SCHEMAS {
        assert!(matches!(
            chio_core_types::crypto::verify_wrapped(&pin, schema, &body, &signature),
            Err(chio_core_types::Error::UnregisteredSchemaId(id)) if id == schema
        ));
    }
}

#[test]
fn schema_tagged_request_lineage_record_rejects_unsupported_schema_id() {
    let mut record = request_lineage_record();
    assert!(record.validate_schema().is_ok());
    assert_eq!(record.schema, "chio.request_lineage_record.v1");
    assert_unregistered(&record.schema);
    let continued = RequestLineageRecord::new(
        record.request_id.clone(),
        record.session_anchor.clone(),
        OperationKind::ToolCall,
        RequestLineageMode::Continued,
        record.started_at,
    )
    .with_parent_request_id(RequestId::new("parent-request"))
    .with_continuation_token_id("stored-token");
    let stored = serde_json::to_value(&continued).expect("stored lineage serializes");
    assert_eq!(stored["continuationTokenId"], "stored-token");
    assert_eq!(
        serde_json::from_value::<RequestLineageRecord>(stored).expect("stored lineage decodes"),
        continued
    );

    record.schema = UNSUPPORTED_SCHEMA.to_string();
    assert!(record.validate_schema().is_err());
}
