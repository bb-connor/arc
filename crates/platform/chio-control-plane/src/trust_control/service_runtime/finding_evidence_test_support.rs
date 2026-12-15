#![cfg(test)]

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_core::message::{ExecutionNonce, NonceBinding, SignedExecutionNonce};
use chio_core::receipt::authoritative_spend::BudgetAuthorityReceiptRef;
use chio_core::receipt::body::ChioReceipt;
use chio_core::receipt::checkpoint::CheckpointTransparencySummary;
use chio_core::receipt::checkpoint::KernelCheckpoint;
use chio_core::receipt::lineage::SignedExportEnvelope;
use chio_core::receipt::metadata::{
    DeliveryContract, DeliveryResult, DELIVERY_CONTRACT_METADATA_KEY, DELIVERY_CONTRACT_SCHEMA,
};
use chio_finding::{
    Finding, FindingAuthorityKeyPolicy, FindingAuthorityStatus, SignedFindingBondBacking,
    SignedFindingChallengeVerifierProfile, SignedFindingMarketTerms, SignedFindingVerifierReport,
    FINDING_AUTHORITY_STATUS_SCHEMA_V1,
};
use chio_finding_verifier::{
    sign_finding_verifier_report, verify_finding_evidence, FindingBondSnapshot,
    FindingBondStoreSnapshot, FindingCheckpointSignerStatusTrust, FindingEvidenceBundle,
    FindingNonceResolver, FindingVerifierTrustRoots, ResolvedReceiptEvidence,
    FINDING_BOND_STORE_SNAPSHOT_SCHEMA_V1,
};
use chio_kernel::checkpoint::build_checkpoint;
use chio_kernel_core::evidence_verify::{build_checkpoint_transparency, CheckpointSigner};
use chio_open_market::fee_schedule::SignedOpenMarketFeeSchedule;

use crate::test_keys::{keypair, role_signer};

pub(super) struct FindingReportInputs<'a> {
    pub(super) governance: &'a Keypair,
    pub(super) kernel: &'a Keypair,
    pub(super) profile: &'a SignedFindingChallengeVerifierProfile,
    pub(super) finding: &'a Finding,
    pub(super) raw_finding: &'a str,
    pub(super) receipts: &'a [ResolvedReceiptEvidence],
    pub(super) checkpoint: &'a KernelCheckpoint,
    pub(super) recipe_bytes: &'a [u8],
    pub(super) backing: &'a SignedFindingBondBacking,
    pub(super) terms: &'a SignedFindingMarketTerms,
    pub(super) fee_schedule: &'a SignedOpenMarketFeeSchedule,
    pub(super) collateral: &'a Keypair,
    pub(super) fee_schedule_operator: &'a Keypair,
    pub(super) checkpoint_signer: &'a Keypair,
}

/// Verifier report signer, execution-nonce dispatch authority and evidence
/// status authority seeds private to the report fixture.
const VERIFIER_REPORT_SEED: u8 = 15;
const DISPATCH_SEED: u8 = 97;
const EVIDENCE_STATUS_SEED: u8 = 98;

/// A Subject signer over a fixture keypair the caller supplies.
fn subject_signer(key: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(key.clone()))
}

pub(super) fn make_signed_finding_report(
    inputs: &FindingReportInputs<'_>,
    trusted_time: u64,
) -> Result<SignedFindingVerifierReport, Box<dyn std::error::Error>> {
    let evidence_status_authority = keypair(EVIDENCE_STATUS_SEED);
    let evidence_status_signer = role_signer(EVIDENCE_STATUS_SEED, AuthorityRole::Subject);
    let governance_authority_policy = FindingAuthorityKeyPolicy {
        authority_id: "profile-governance".to_owned(),
        key: inputs.governance.public_key().id(),
        key_epoch: 1,
        valid_from: inputs.profile.body.issued_at,
        valid_until: inputs.profile.body.expires_at,
        rotation_policy_ref: "rotation/profile-governance".to_owned(),
        revocation_status_ref: "revocations/profile-governance".to_owned(),
    };
    let collateral_authority = FindingAuthorityKeyPolicy {
        authority_id: "authority-collateral".to_owned(),
        key: inputs.collateral.public_key().id(),
        key_epoch: 1,
        valid_from: inputs.backing.body.issued_at,
        valid_until: inputs.backing.body.expires_at,
        rotation_policy_ref: "rotation/collateral-authority".to_owned(),
        revocation_status_ref: "revocations/collateral-authority".to_owned(),
    };
    let mut signer_status =
        checkpoint_status_trust(inputs.profile, &evidence_status_authority, trusted_time)?;
    signer_status
        .signed_statuses
        .push(SignedExportEnvelope::sign(
            FindingAuthorityStatus {
                schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: governance_authority_policy.revocation_status_ref.clone(),
                authority_id: governance_authority_policy.authority_id.clone(),
                key: governance_authority_policy.key.clone(),
                key_epoch: governance_authority_policy.key_epoch,
                revoked_from: None,
                observed_at: trusted_time,
            },
            &evidence_status_signer,
        )?);
    signer_status
        .signed_statuses
        .push(SignedExportEnvelope::sign(
            FindingAuthorityStatus {
                schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: collateral_authority.revocation_status_ref.clone(),
                authority_id: collateral_authority.authority_id.clone(),
                key: collateral_authority.key.clone(),
                key_epoch: collateral_authority.key_epoch,
                revoked_from: None,
                observed_at: trusted_time,
            },
            &evidence_status_signer,
        )?);
    let verifier_report = keypair(VERIFIER_REPORT_SEED);
    let dispatch = keypair(DISPATCH_SEED);
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, inputs.governance.public_key()),
        (AuthorityRole::Subject, inputs.collateral.public_key()),
        (AuthorityRole::Subject, verifier_report.public_key()),
        (
            AuthorityRole::Subject,
            evidence_status_authority.public_key(),
        ),
        (
            AuthorityRole::OperatorConfig,
            inputs.fee_schedule_operator.public_key(),
        ),
        (AuthorityRole::Receipt, inputs.kernel.public_key()),
        (AuthorityRole::Dispatch, dispatch.public_key()),
        (
            AuthorityRole::Checkpoint,
            inputs.checkpoint_signer.public_key(),
        ),
    ])?;
    let trust = FindingVerifierTrustRoots {
        keys: Arc::new(keys),
        governance_authority: inputs.governance.public_key().id(),
        governance_authority_policy,
        profile: inputs.profile.clone(),
        dispatch_authority: dispatch.public_key().id(),
        collateral_authority,
        fee_schedule_authorities: vec![inputs.fee_schedule_operator.public_key().id()],
        runtime_attestation_authority: None,
        appraisal_authority: None,
        attestation_trust_policy: None,
        status_operator_authorization: None,
        status_freshness_policy: None,
        checkpoint_signer_status: Some(signer_status),
        trusted_time,
        trust_root_snapshot_sha256: hex64(),
        resolver_policy_sha256: hex64(),
        trusted_time_input_sha256: hex64(),
    };
    let nonce_resolver = signed_nonce_resolver(inputs.receipts, &dispatch)?;
    let bundle = FindingEvidenceBundle {
        receipts: inputs
            .receipts
            .iter()
            .map(|evidence| ResolvedReceiptEvidence {
                receipt: evidence.receipt.clone(),
                canonical_receipt_bytes: evidence.canonical_receipt_bytes.clone(),
                inclusion_proof: evidence.inclusion_proof.clone(),
            })
            .collect(),
        checkpoints: vec![inputs.checkpoint.clone()],
        checkpoint_transparency: build_checkpoint_transparency(
            std::slice::from_ref(inputs.checkpoint),
            &*trust.keys,
        )?,
        finding_delivery: None,
        recipe_preimage: Some(inputs.recipe_bytes),
        status_proof_input: None,
        runtime_attestation: None,
        runtime_appraisal: None,
        bond_snapshot: Some(FindingBondSnapshot {
            backing: inputs.backing.clone(),
            terms: inputs.terms.clone(),
            fee_schedule: inputs.fee_schedule.clone(),
            store_snapshot: SignedExportEnvelope::sign(
                FindingBondStoreSnapshot {
                    schema: FINDING_BOND_STORE_SNAPSHOT_SCHEMA_V1.to_owned(),
                    finding_id: inputs.backing.body.finding_id.clone(),
                    bond_ref: inputs.finding.bond_ref.clone(),
                    allocation_id: inputs.backing.body.allocation_id.clone(),
                    backing_ref: inputs.backing.body_ref()?,
                    live: true,
                    accepted_at: trusted_time.saturating_sub(7_200),
                    observed_at: trusted_time,
                },
                &subject_signer(inputs.collateral),
            )?,
        }),
        nonce_resolver: &nonce_resolver,
    };
    let draft = verify_finding_evidence(inputs.raw_finding, &trust, &bundle)?;
    if !draft.satisfies_required_facets(&trust.profile.body) {
        return Err(std::io::Error::other(format!(
            "draft does not satisfy the required profile facets: {:?}",
            draft.facets()
        ))
        .into());
    }
    Ok(sign_finding_verifier_report(
        &draft,
        &trust,
        "chio-finding-verifier/0.1",
        &role_signer(VERIFIER_REPORT_SEED, AuthorityRole::Subject),
    )?)
}

fn hex64() -> String {
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned()
}

pub(super) fn checkpoint_at(
    mut checkpoint: KernelCheckpoint,
    issued_at: u64,
    signer: &Keypair,
) -> Result<KernelCheckpoint, Box<dyn std::error::Error>> {
    checkpoint.body.issued_at = issued_at;
    checkpoint.signature = signer.sign_wrapped(
        chio_core_types::receipt::checkpoint::CHECKPOINT_SCHEMA,
        &chio_core::CanonicalBytes::from_serializable(&checkpoint.body)?,
    )?;
    Ok(checkpoint)
}

pub(super) fn checkpoint_status_trust(
    profile: &SignedFindingChallengeVerifierProfile,
    status_authority: &Keypair,
    observed_at: u64,
) -> Result<FindingCheckpointSignerStatusTrust, Box<dyn std::error::Error>> {
    let checkpoint_signer = &profile
        .body
        .checkpoint_logs
        .first()
        .ok_or("checkpoint signer policy missing")?
        .signer;
    let policies = std::iter::once(checkpoint_signer).chain(
        profile
            .body
            .receipt_signers
            .iter()
            .map(|signer| &signer.policy),
    );
    let status_signer = subject_signer(status_authority);
    let mut signed_statuses = Vec::new();
    for policy in policies {
        let already_present =
            signed_statuses
                .iter()
                .any(|signed: &chio_finding::SignedFindingAuthorityStatus| {
                    signed.body.status_ref == policy.revocation_status_ref
                        && signed.body.authority_id == policy.authority_id
                        && signed.body.key == policy.key
                        && signed.body.key_epoch == policy.key_epoch
                });
        if already_present {
            continue;
        }
        signed_statuses.push(SignedExportEnvelope::sign(
            FindingAuthorityStatus {
                schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: policy.revocation_status_ref.clone(),
                authority_id: policy.authority_id.clone(),
                key: policy.key.clone(),
                key_epoch: policy.key_epoch,
                revoked_from: None,
                observed_at,
            },
            &status_signer,
        )?);
    }
    Ok(FindingCheckpointSignerStatusTrust {
        signed_statuses,
        status_authority: FindingAuthorityKeyPolicy {
            authority_id: "checkpoint-status-authority".to_owned(),
            key: status_authority.public_key().id(),
            key_epoch: 1,
            valid_from: observed_at.saturating_sub(86_400),
            valid_until: observed_at.saturating_add(86_400),
            rotation_policy_ref: "rotation/checkpoint-status-authority".to_owned(),
            revocation_status_ref: "revocations/checkpoint-status-authority".to_owned(),
        },
        max_age_secs: 300,
    })
}

fn add_mediated_spend_metadata(
    metadata: &mut serde_json::Map<String, serde_json::Value>,
    index: u32,
) {
    metadata.insert(
        "budget_authority".to_owned(),
        serde_json::json!({
            "guarantee_level": "single_node_atomic",
            "authority_profile": "authoritative_hold_event",
            "metering_profile": "max_cost_preauthorize_then_reconcile_actual",
            "hold_id": format!("hold-evidence-{index}"),
            "execution_nonce_id": format!("nonce-evidence-{index}"),
            "mediated_spend": { "profile": "chio.mediated_spend.v1" },
            "authorize": {
                "event_id": format!("hold-evidence-{index}:authorize"),
                "exposure_units": 5,
                "committed_cost_units_after": 5
            },
            "terminal": {
                "disposition": "reconciled",
                "event_id": format!("hold-evidence-{index}:reconcile"),
                "exposure_units": 5,
                "realized_spend_units": 5,
                "committed_cost_units_after": 5
            }
        }),
    );
    metadata.insert(
        "financial".to_owned(),
        serde_json::json!({
            "grant_index": 0,
            "cost_charged": 5,
            "currency": "USD",
            "budget_remaining": 95,
            "budget_total": 100,
            "delegation_depth": 0,
            "root_budget_holder": "finding-producer",
            "settlement_status": "settled"
        }),
    );
}

pub(super) fn matched_delivery_metadata(
    content_hash: &str,
    index: u32,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut metadata = serde_json::Map::new();
    add_mediated_spend_metadata(&mut metadata, index);
    metadata.insert(
        DELIVERY_CONTRACT_METADATA_KEY.to_owned(),
        serde_json::to_value(DeliveryContract {
            schema: DELIVERY_CONTRACT_SCHEMA.to_owned(),
            expected_digest: content_hash.to_owned(),
            observed_digest: content_hash.to_owned(),
            result: DeliveryResult::Matched,
        })?,
    );
    Ok(serde_json::Value::Object(metadata))
}

pub(super) struct TestFindingNonceResolver {
    nonces: Vec<SignedExecutionNonce>,
}

impl FindingNonceResolver for TestFindingNonceResolver {
    fn nonce_for(&self, receipt: &ChioReceipt) -> Option<&SignedExecutionNonce> {
        let nonce_id = BudgetAuthorityReceiptRef::from_receipt(receipt)?.execution_nonce_id?;
        self.nonces
            .iter()
            .find(|nonce| nonce.nonce.nonce_id == nonce_id)
    }
}

pub(super) fn signed_nonce_resolver(
    receipts: &[ResolvedReceiptEvidence],
    dispatch: &Keypair,
) -> Result<TestFindingNonceResolver, Box<dyn std::error::Error>> {
    let nonces = receipts
        .iter()
        .map(|evidence| signed_nonce(&evidence.receipt, dispatch))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(TestFindingNonceResolver { nonces })
}

fn signed_nonce(
    receipt: &ChioReceipt,
    dispatch: &Keypair,
) -> Result<SignedExecutionNonce, Box<dyn std::error::Error>> {
    let budget = BudgetAuthorityReceiptRef::from_receipt(receipt)
        .ok_or("receipt budget authority missing")?;
    let nonce = ExecutionNonce {
        schema: "chio.execution_nonce.v1".to_owned(),
        nonce_id: budget
            .execution_nonce_id
            .ok_or("receipt execution nonce id missing")?,
        issued_at: i64::try_from(receipt.timestamp.saturating_sub(1))?,
        expires_at: i64::try_from(receipt.timestamp.saturating_add(60))?,
        bound_to: NonceBinding {
            subject_id: "finding-producer".to_owned(),
            request_id: format!("request-{}", receipt.id),
            capability_id: receipt.capability_id.clone(),
            tool_server: receipt.tool_server.clone(),
            tool_name: receipt.tool_name.clone(),
            parameter_hash: receipt.action.parameter_hash.clone(),
        },
        reserved_hold_id: Some(budget.hold_id),
        reserving_request_id: None,
    };
    let signature = dispatch.sign_wrapped(
        chio_core::message::CHIO_EXECUTION_NONCE_SCHEMA,
        &chio_core::CanonicalBytes::from_serializable(&nonce)?,
    )?;
    Ok(SignedExecutionNonce { nonce, signature })
}

/// Builds a checkpoint signed by `signer` under the Checkpoint role.
pub(super) fn log_checkpoint(
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    leaves: &[Vec<u8>],
    signer: &Keypair,
) -> Result<KernelCheckpoint, Box<dyn std::error::Error>> {
    let role = RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(signer.clone()));
    Ok(build_checkpoint(
        checkpoint_seq,
        batch_start_seq,
        batch_end_seq,
        leaves,
        CheckpointSigner::new(&role)?,
    )?)
}

/// Transparency summary for one checkpoint with `signer` pinned as Checkpoint.
pub(super) fn log_transparency(
    checkpoint: &KernelCheckpoint,
    signer: &Keypair,
) -> Result<CheckpointTransparencySummary, Box<dyn std::error::Error>> {
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Checkpoint, signer.public_key())])?;
    Ok(build_checkpoint_transparency(
        std::slice::from_ref(checkpoint),
        &keys,
    )?)
}
