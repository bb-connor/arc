//! Chio anchoring runtime and multi-lane proof normalization.
//!
//! This crate anchors the frozen checkpoint and web3 artifact family:
//!
//! - direct EVM root-registry publication requests plus confirmation helpers
//! - checkpoint-to-Bitcoin super-root aggregation and OTS linkage
//! - canonical Solana memo publication records
//! - fail-closed multi-lane proof bundle verification

#![forbid(unsafe_code)]
#![cfg(feature = "web3")]

mod automation;
mod batch;
mod bitcoin;
mod bundle;
mod discovery;
mod evm;
mod functions;
pub mod metrics;
mod ops;
mod solana;
mod witness;

#[cfg(kani)]
mod kani_public_harnesses;

#[cfg(test)]
mod test_fixture;

pub use metrics::{
    anchor_round_count, observe_anchor_round_latency_nanos, render_anchor_metrics_prometheus,
    ANCHOR_OUTCOME_ERROR, ANCHOR_OUTCOME_SUCCESS, CHIO_ANCHOR_ROUND_LATENCY_SECONDS,
};

#[cfg(feature = "fuzz")]
pub mod fuzz;

use chio_core::crypto::RoleKeyResolver;
use chio_core::receipt::checkpoint::{KernelCheckpoint, ReceiptInclusionProof};
use chio_core::receipt::evidence::{EvidenceExportBundle, EvidenceToolReceiptRecord};
use chio_core::web3::anchors::{
    validate_anchor_inclusion_proof, verify_anchor_inclusion_proof, AnchorInclusionProof,
    Web3ChainAnchorRecord, Web3CheckpointStatement, Web3OperatorPins, Web3ReceiptInclusion,
    CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA, CHIO_CHECKPOINT_STATEMENT_SCHEMA,
};
use chio_core::web3::error::Web3ContractError;
use chio_core::web3::identity::SignedWeb3IdentityBinding;
use chio_kernel_core::evidence_verify::validate_checkpoint;
use serde::{Deserialize, Serialize};

pub use automation::{
    assess_anchor_automation_execution, build_anchor_publication_job, AnchorAutomationExecution,
    AnchorAutomationExecutionOutcome, AnchorAutomationJob, AnchorAutomationTriggerKind,
    CHIO_ANCHOR_AUTOMATION_JOB_SCHEMA,
};
pub use batch::{
    build_anchor_batch, build_anchor_batch_body, verify_anchor_batch, AnchorBatch, AnchorBatchBody,
    AnchorBatchInclusion, AnchorBatchWitness, AnchorBatchWitnessKind,
};
pub use batch::{
    verify_anchor_batch_with_witness_policy, verify_anchor_batch_with_witness_policy_async,
};
pub use bitcoin::{
    attach_bitcoin_anchor, inspect_ots_proof, prepare_ots_submission,
    verify_bitcoin_anchor_for_proof, verify_ots_proof_for_submission, BitcoinAnchorAggregation,
    ParsedOtsProof, PreparedOtsSubmission,
};
pub use bundle::{
    verify_checkpoint_publication_records, verify_proof_bundle, AnchorLaneKind, AnchorProofBundle,
    AnchorVerificationLane, AnchorVerificationReport, CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA,
};
pub use discovery::{
    build_anchor_discovery_artifact, build_anchor_discovery_artifact_with_runtime,
    verify_proof_bundle_with_discovery, AnchorDiscoveryArtifact, AnchorDiscoveryChain,
    AnchorDiscoveryChainRuntimeState, AnchorDiscoveryFreshnessState,
    AnchorDiscoveryFreshnessStatus, AnchorDiscoveryPublicationPolicy, AnchorDiscoveryService,
    AnchorDiscoveryServiceEndpoint, RootPublicationOwnership, CHIO_ANCHOR_DISCOVERY_SCHEMA,
    CHIO_ANCHOR_SERVICE_TYPE,
};
pub use evm::{
    anchor_id, build_chain_anchor_record, confirm_root_publication, ensure_publication_ready,
    evm_anchor_devnet_rpc_egress_contract, inspect_publication_guard, operator_key_id,
    operator_key_id_hex, prepare_root_publication, publish_root, verify_inclusion_onchain,
    EvmAnchorTarget, EvmPublicationGuard, EvmPublicationReceipt, PreparedEvmRootPublication,
};
pub use functions::{
    assess_functions_verification, prepare_functions_batch_verification, ChainlinkFunctionsTarget,
    FunctionsBatchItem, FunctionsFallbackAssessment, FunctionsFallbackStatus,
    FunctionsVerificationPolicy, FunctionsVerificationPurpose, FunctionsVerificationResponse,
    PreparedFunctionsVerificationRequest,
};
pub use ops::{
    classify_anchor_lane, ensure_anchor_operation_allowed, AnchorAlertSeverity,
    AnchorControlChangeRecord, AnchorControlState, AnchorEmergencyControls, AnchorEmergencyMode,
    AnchorIncidentAlert, AnchorIndexerCursor, AnchorIndexerCursorInput, AnchorIndexerStatus,
    AnchorLaneHealthStatus, AnchorLaneRuntimeStatus, AnchorLaneRuntimeStatusInput,
    AnchorOperationKind, AnchorRuntimeReport, CHIO_ANCHOR_RUNTIME_REPORT_SCHEMA,
};
pub use solana::{
    prepare_solana_memo_publication, verify_solana_anchor, PreparedSolanaMemoPublication,
    SolanaMemoAnchorRecord, SOLANA_MEMO_PROGRAM_ID,
};
pub use witness::ots::{
    build_ots_inclusion_proof, build_ots_inclusion_proof_b64,
    build_ots_inclusion_proof_with_forged_digest, OtsClient,
};
pub use witness::{
    batch_body_hash, batch_body_hash_from_body, evaluate_witness_policy,
    evaluate_witness_policy_with_verifier, AnchorWitnessClient, AnchorWitnessError, BatchHashInput,
    VerifiedWitnessCache, WitnessPolicy, WitnessPolicyError, WitnessReceipt, WitnessState,
};

#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    #[error("invalid anchor input: {0}")]
    InvalidInput(String),

    #[error("invalid binding: {0}")]
    InvalidBinding(String),

    #[error("rpc error: {0}")]
    Rpc(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("verification error: {0}")]
    Verification(String),

    /// The artifact names a signer other than the key the caller pinned for
    /// that role. Raised before any signature is verified.
    #[error("anchor_signer_untrusted: signer {0} is not the key pinned for its role")]
    SignerUntrusted(String),

    /// when the caller passes a [`crate::WitnessPolicy`] with
    /// `require_public_witness=true`. Per PROTOCOL.md section
    /// [`crate::verify_anchor_batch_with_witness_policy_async`]. The sync
    /// wrapper is reserved for advisory mode (`require_public_witness=false`).
    #[error("synchronous witness-policy path requires advisory mode (require_public_witness=false); use verify_anchor_batch_with_witness_policy_async")]
    SyncRouteRequiresAdvisoryPolicy,
}

impl From<Web3ContractError> for AnchorError {
    fn from(error: Web3ContractError) -> Self {
        match error {
            Web3ContractError::SignerKeyMismatch => {
                Self::SignerUntrusted("the artifact signer".to_string())
            }
            other => Self::Verification(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorServiceConfig {
    pub evm_targets: Vec<EvmAnchorTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ots_calendars: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solana_cluster: Option<String>,
}

/// Require the Web3 checkpoint statement and the kernel checkpoint to cover
/// the same checkpoint: the statement is signed by the kernel checkpoint's
/// key and every signed field agrees. Each signature is verified separately
/// under the pinned Checkpoint key; this comparison binds them together.
pub fn ensure_checkpoint_statement_matches_kernel(
    statement: &Web3CheckpointStatement,
    checkpoint: &KernelCheckpoint,
) -> Result<(), AnchorError> {
    let body = &checkpoint.body;
    let tree_size = u64::try_from(body.tree_size).map_err(|_| {
        AnchorError::Verification("kernel checkpoint tree_size does not fit u64".to_string())
    })?;
    if statement.signer != body.signer {
        return Err(AnchorError::SignerUntrusted(statement.signer.to_hex()));
    }
    if statement.schema != body.schema
        || statement.checkpoint_seq != body.checkpoint_seq
        || statement.batch_start_seq != body.batch_start_seq
        || statement.batch_end_seq != body.batch_end_seq
        || statement.tree_size != tree_size
        || statement.merkle_root != body.merkle_root
        || statement.issued_at != body.issued_at
        || statement.previous_checkpoint_sha256 != body.previous_checkpoint_sha256
        || statement.chain_root != body.chain_root
    {
        return Err(AnchorError::Verification(format!(
            "checkpoint statement {} does not cover the kernel checkpoint it claims",
            statement.checkpoint_seq
        )));
    }
    Ok(())
}

pub fn receipt_inclusion_from_kernel(proof: &ReceiptInclusionProof) -> Web3ReceiptInclusion {
    Web3ReceiptInclusion {
        checkpoint_seq: proof.checkpoint_seq,
        merkle_root: proof.merkle_root,
        proof: proof.proof.clone(),
    }
}

/// Build an anchor inclusion proof and verify it under the caller's pinned
/// operator roles before returning it. `expected_operator` comes from the
/// builder's own configuration, never from the inputs.
pub fn build_anchor_inclusion_proof(
    receipt: chio_core::receipt::body::ChioReceipt,
    inclusion: &ReceiptInclusionProof,
    checkpoint_statement: Web3CheckpointStatement,
    chain_anchor: Option<Web3ChainAnchorRecord>,
    binding: SignedWeb3IdentityBinding,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
) -> Result<AnchorInclusionProof, AnchorError> {
    if checkpoint_statement.schema != CHIO_CHECKPOINT_STATEMENT_SCHEMA {
        return Err(AnchorError::Verification(format!(
            "unsupported checkpoint statement schema {}",
            checkpoint_statement.schema
        )));
    }
    let proof = AnchorInclusionProof {
        schema: CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA.to_string(),
        receipt,
        receipt_inclusion: receipt_inclusion_from_kernel(inclusion),
        checkpoint_statement,
        chain_anchor,
        bitcoin_anchor: None,
        super_root_inclusion: None,
        key_binding_certificate: binding,
    };
    expected_operator.check_anchor(&proof)?;
    validate_anchor_inclusion_proof(&proof)?;
    verify_anchor_inclusion_proof(&proof, expected_operator, keys)?;
    Ok(proof)
}

/// Build an anchor inclusion proof for one receipt of a canonical evidence
/// bundle. The bundle's kernel checkpoint must be signed by the pinned
/// Checkpoint key and cover the same checkpoint as `checkpoint_statement`.
pub fn build_anchor_inclusion_proof_from_evidence_bundle(
    bundle: &EvidenceExportBundle,
    receipt_id: &str,
    checkpoint_statement: Web3CheckpointStatement,
    chain_anchor: Option<Web3ChainAnchorRecord>,
    binding: SignedWeb3IdentityBinding,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
) -> Result<AnchorInclusionProof, AnchorError> {
    if bundle
        .uncheckpointed_receipts
        .iter()
        .any(|receipt| receipt.receipt_id == receipt_id)
    {
        return Err(AnchorError::Verification(format!(
            "receipt `{receipt_id}` is not checkpointed in the canonical evidence bundle"
        )));
    }

    let record = exactly_one_tool_receipt(bundle, receipt_id)?;
    let inclusion = exactly_one_inclusion_proof(bundle, record.seq, receipt_id)?;
    let checkpoint = exactly_one_checkpoint(bundle, inclusion.checkpoint_seq, receipt_id)?;
    if checkpoint.body.signer != expected_operator.checkpoint {
        return Err(AnchorError::SignerUntrusted(
            checkpoint.body.signer.to_hex(),
        ));
    }
    ensure_checkpoint_statement_matches_kernel(&checkpoint_statement, checkpoint)?;
    validate_checkpoint(checkpoint, keys)
        .map_err(|error| AnchorError::Verification(error.to_string()))?;

    build_anchor_inclusion_proof(
        record.receipt.clone(),
        inclusion,
        checkpoint_statement,
        chain_anchor,
        binding,
        expected_operator,
        keys,
    )
}

fn exactly_one_tool_receipt<'a>(
    bundle: &'a EvidenceExportBundle,
    receipt_id: &str,
) -> Result<&'a EvidenceToolReceiptRecord, AnchorError> {
    let mut matches = bundle
        .tool_receipts
        .iter()
        .filter(|record| record.receipt.id == receipt_id);
    let Some(record) = matches.next() else {
        return Err(AnchorError::Verification(format!(
            "receipt `{receipt_id}` is missing from the canonical evidence bundle"
        )));
    };
    if matches.next().is_some() {
        return Err(AnchorError::Verification(format!(
            "receipt `{receipt_id}` appears multiple times in the canonical evidence bundle"
        )));
    }
    Ok(record)
}

fn exactly_one_inclusion_proof<'a>(
    bundle: &'a EvidenceExportBundle,
    receipt_seq: u64,
    receipt_id: &str,
) -> Result<&'a ReceiptInclusionProof, AnchorError> {
    let mut matches = bundle
        .inclusion_proofs
        .iter()
        .filter(|proof| proof.receipt_seq == receipt_seq);
    let Some(inclusion) = matches.next() else {
        return Err(AnchorError::Verification(format!(
            "receipt `{receipt_id}` is missing an inclusion proof in the canonical evidence bundle"
        )));
    };
    if matches.next().is_some() {
        return Err(AnchorError::Verification(format!(
            "receipt `{receipt_id}` has multiple inclusion proofs in the canonical evidence bundle"
        )));
    }
    Ok(inclusion)
}

fn exactly_one_checkpoint<'a>(
    bundle: &'a EvidenceExportBundle,
    checkpoint_seq: u64,
    receipt_id: &str,
) -> Result<&'a KernelCheckpoint, AnchorError> {
    let mut matches = bundle
        .checkpoints
        .iter()
        .filter(|checkpoint| checkpoint.body.checkpoint_seq == checkpoint_seq);
    let Some(checkpoint) = matches.next() else {
        return Err(AnchorError::Verification(format!(
            "receipt `{receipt_id}` is missing checkpoint `{checkpoint_seq}` in the canonical evidence bundle"
        )));
    };
    if matches.next().is_some() {
        return Err(AnchorError::Verification(format!(
            "receipt `{receipt_id}` has multiple checkpoint records for `{checkpoint_seq}` in the canonical evidence bundle"
        )));
    }
    Ok(checkpoint)
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair};
    use chio_core::receipt::checkpoint::CheckpointTransparencySummary;
    use chio_core::receipt::evidence::{
        EvidenceChildReceiptScope, EvidenceExportBundle, EvidenceExportQuery,
        EvidenceRetentionMetadata, EvidenceToolReceiptRecord, EvidenceUncheckpointedReceipt,
    };
    use chio_core::receipt::{
        checkpoint::CheckpointPublicationIdentity, checkpoint::CheckpointPublicationIdentityKind,
        checkpoint::CheckpointPublicationTrustAnchorBinding,
        checkpoint::CheckpointTrustAnchorIdentity, checkpoint::CheckpointTrustAnchorIdentityKind,
    };
    use chio_kernel_core::evidence_verify::{
        build_checkpoint_transparency, build_trust_anchored_checkpoint_publication,
    };
    use opentimestamps::attestation::Attestation;
    use opentimestamps::ser::{DetachedTimestampFile, DigestType};
    use opentimestamps::timestamp::{Step, StepData, Timestamp};

    use super::{
        attach_bitcoin_anchor, build_anchor_discovery_artifact,
        build_anchor_discovery_artifact_with_runtime, build_anchor_inclusion_proof,
        build_anchor_inclusion_proof_from_evidence_bundle,
        ensure_checkpoint_statement_matches_kernel, inspect_ots_proof, prepare_ots_submission,
        prepare_root_publication, prepare_solana_memo_publication, verify_bitcoin_anchor_for_proof,
        verify_checkpoint_publication_records, verify_ots_proof_for_submission,
        verify_proof_bundle, verify_proof_bundle_with_discovery, AnchorEmergencyControls,
        AnchorEmergencyMode, AnchorInclusionProof, AnchorLaneHealthStatus, AnchorLaneKind,
        AnchorLaneRuntimeStatus, AnchorProofBundle, AnchorRuntimeReport, AnchorServiceConfig,
        EvmAnchorTarget, SolanaMemoAnchorRecord, CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA,
        CHIO_ANCHOR_RUNTIME_REPORT_SCHEMA,
    };

    use crate::test_fixture::{
        checkpoint_for, checkpoint_keypair, fixture_keys, inclusion_for, operator_pins,
        sample_binding, sample_checkpoint, sample_primary_proof, sample_receipt, sign_receipt,
        signed_checkpoint, statement_for, subject_keypair, CONTRACT_ADDRESS, OPERATOR_ADDRESS,
    };
    use chio_test_support::prelude::*;

    mod reference_artifacts;
    mod versioning;

    fn checkpoint_keys() -> DisjointRoleKeys {
        DisjointRoleKeys::from_pins([(
            AuthorityRole::Checkpoint,
            checkpoint_keypair().public_key(),
        )])
        .test_unwrap()
    }

    fn sample_statement() -> chio_core::web3::anchors::Web3CheckpointStatement {
        statement_for(&sample_checkpoint(), checkpoint_keypair())
    }

    fn synthetic_ots_proof(start_digest: &[u8; 32], bitcoin_height: u64) -> String {
        let ots = DetachedTimestampFile {
            digest_type: DigestType::Sha256,
            timestamp: Timestamp {
                start_digest: start_digest.to_vec(),
                first_step: Step {
                    data: StepData::Attestation(Attestation::Bitcoin {
                        height: bitcoin_height as usize,
                    }),
                    output: start_digest.to_vec(),
                    next: Vec::new(),
                },
            },
        };
        let mut bytes = Vec::new();
        ots.to_writer(&mut bytes).test_unwrap();
        BASE64_STANDARD.encode(bytes)
    }

    fn sample_evidence_bundle() -> EvidenceExportBundle {
        let receipt = sample_receipt();
        let checkpoint = checkpoint_for(&receipt, checkpoint_keypair());
        let inclusion = inclusion_for(&receipt);
        let proof = sample_primary_proof();

        EvidenceExportBundle {
            query: EvidenceExportQuery::default(),
            tool_receipts: vec![EvidenceToolReceiptRecord {
                seq: inclusion.receipt_seq,
                receipt: proof.receipt.clone(),
            }],
            child_receipts: vec![],
            child_receipt_scope: EvidenceChildReceiptScope::OmittedNoJoinPath,
            checkpoints: vec![checkpoint],
            capability_lineage: vec![],
            inclusion_proofs: vec![inclusion],
            uncheckpointed_receipts: vec![],
            retention: EvidenceRetentionMetadata {
                live_db_size_bytes: Some(0),
                oldest_live_receipt_timestamp: None,
            },
        }
    }

    fn sample_bitcoin_bundle() -> AnchorProofBundle {
        bitcoin_bundle_for(sample_primary_proof())
    }

    /// The Bitcoin bundle over `proof`, whose checkpoint commits its receipt.
    fn bitcoin_bundle_for(proof: AnchorInclusionProof) -> AnchorProofBundle {
        let checkpoint = checkpoint_for(&proof.receipt, checkpoint_keypair());
        let submission = prepare_ots_submission(
            std::slice::from_ref(&checkpoint),
            &[String::from(
                "https://alice.btc.calendar.opentimestamps.org",
            )],
        )
        .test_unwrap();
        let ots_proof = synthetic_ots_proof(submission.document_digest.as_bytes(), 900_000);
        let upgraded = attach_bitcoin_anchor(
            &proof,
            &submission,
            900_000,
            "0000000000000000000abc".to_string(),
            ots_proof,
        )
        .test_unwrap();

        AnchorProofBundle {
            schema: CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA.to_string(),
            primary_proof: upgraded,
            secondary_lanes: vec![AnchorLaneKind::BitcoinOts],
            solana_anchor: None,
            note: None,
        }
    }

    fn sample_discovery_config(include_solana_lane: bool) -> AnchorServiceConfig {
        AnchorServiceConfig {
            evm_targets: vec![EvmAnchorTarget {
                chain_id: "eip155:8453".to_string(),
                rpc_url: "http://127.0.0.1:8545".to_string(),
                contract_address: "0x1000000000000000000000000000000000000001".to_string(),
                operator_key_id: operator_pins().subject,
                publisher_address: "0x2000000000000000000000000000000000000002".to_string(),
            }],
            ots_calendars: vec![String::from(
                "https://alice.btc.calendar.opentimestamps.org",
            )],
            solana_cluster: include_solana_lane.then(|| "solana:mainnet-beta".to_string()),
        }
    }

    fn sample_runtime_report(
        mode: AnchorEmergencyMode,
        status: AnchorLaneHealthStatus,
        indexed_checkpoint_seq: u64,
        last_published_at: Option<u64>,
    ) -> AnchorRuntimeReport {
        AnchorRuntimeReport {
            schema: CHIO_ANCHOR_RUNTIME_REPORT_SCHEMA.to_string(),
            generated_at: 1_775_137_800,
            controls: AnchorEmergencyControls {
                mode,
                changed_at: 1_775_137_700,
                reason: None,
            },
            lanes: vec![AnchorLaneRuntimeStatus {
                lane: AnchorLaneKind::EvmPrimary,
                chain_id: Some("eip155:8453".to_string()),
                status,
                latest_checkpoint_seq: 42,
                indexed_checkpoint_seq,
                reorg_depth: 0,
                last_published_at,
                next_action: Some("publish checkpoint 42".to_string()),
                note: None,
            }],
            indexers: Vec::new(),
            incidents: Vec::new(),
        }
    }

    #[test]
    fn root_publication_request_matches_primary_example() {
        let proof = sample_primary_proof();
        let checkpoint = sample_checkpoint();
        let request = prepare_root_publication(
            &EvmAnchorTarget {
                chain_id: "eip155:8453".to_string(),
                rpc_url: "http://127.0.0.1:8545".to_string(),
                contract_address: CONTRACT_ADDRESS.to_string(),
                operator_key_id: operator_pins().subject,
                publisher_address: OPERATOR_ADDRESS.to_string(),
            },
            &checkpoint,
            &proof.key_binding_certificate,
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap();

        assert_eq!(
            request.checkpoint_seq,
            proof.checkpoint_statement.checkpoint_seq
        );
        assert_eq!(request.merkle_root, proof.checkpoint_statement.merkle_root);
        assert!(request.call_data.starts_with("0x"));
    }

    #[test]
    fn bitcoin_attachment_builds_super_root_linkage() {
        let proof = sample_primary_proof();
        let checkpoint = sample_checkpoint();
        let submission = prepare_ots_submission(
            std::slice::from_ref(&checkpoint),
            &[String::from(
                "https://alice.btc.calendar.opentimestamps.org",
            )],
        )
        .test_unwrap();
        let ots_proof = synthetic_ots_proof(submission.document_digest.as_bytes(), 900_000);

        let upgraded = attach_bitcoin_anchor(
            &proof,
            &submission,
            900_000,
            "0000000000000000000abc".to_string(),
            ots_proof,
        )
        .test_unwrap();

        assert!(upgraded.bitcoin_anchor.is_some());
        assert!(upgraded.super_root_inclusion.is_some());
    }

    #[test]
    fn ots_proof_inspection_tracks_digest_and_attestation() {
        let checkpoint = sample_checkpoint();
        let submission = prepare_ots_submission(
            std::slice::from_ref(&checkpoint),
            &[String::from(
                "https://alice.btc.calendar.opentimestamps.org",
            )],
        )
        .test_unwrap();
        let ots_proof = synthetic_ots_proof(submission.document_digest.as_bytes(), 900_000);

        let inspection = inspect_ots_proof(&ots_proof).test_unwrap();
        assert_eq!(inspection.digest_algorithm, "sha256");
        assert_eq!(
            inspection.start_digest,
            submission.document_digest.to_hex_prefixed()
        );
        assert_eq!(inspection.bitcoin_attestation_heights, vec![900_000]);

        let verified =
            verify_ots_proof_for_submission(&submission, &ots_proof, Some(900_000)).test_unwrap();
        assert_eq!(verified.bitcoin_attestation_heights, vec![900_000]);
    }

    #[test]
    fn bitcoin_bundle_verifies_ots_commitment_against_super_root() {
        let proof = sample_primary_proof();
        let checkpoint = sample_checkpoint();
        let submission = prepare_ots_submission(
            std::slice::from_ref(&checkpoint),
            &[String::from(
                "https://alice.btc.calendar.opentimestamps.org",
            )],
        )
        .test_unwrap();
        let ots_proof = synthetic_ots_proof(submission.document_digest.as_bytes(), 900_000);
        let upgraded = attach_bitcoin_anchor(
            &proof,
            &submission,
            900_000,
            "0000000000000000000abc".to_string(),
            ots_proof,
        )
        .test_unwrap();

        let inspection = verify_bitcoin_anchor_for_proof(&upgraded).test_unwrap();
        assert_eq!(
            inspection.start_digest,
            submission.document_digest.to_hex_prefixed()
        );

        let bundle = AnchorProofBundle {
            schema: CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA.to_string(),
            primary_proof: upgraded,
            secondary_lanes: vec![AnchorLaneKind::BitcoinOts],
            solana_anchor: None,
            note: None,
        };

        let report = verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap();
        assert!(report.verified);
        assert!(report
            .lanes
            .iter()
            .any(|lane| lane.lane == AnchorLaneKind::BitcoinOts && lane.verified));
    }

    #[test]
    fn bitcoin_bundle_rejects_wrong_super_root_digest() {
        let proof = sample_primary_proof();
        let checkpoint = sample_checkpoint();
        let submission = prepare_ots_submission(
            std::slice::from_ref(&checkpoint),
            &[String::from(
                "https://alice.btc.calendar.opentimestamps.org",
            )],
        )
        .test_unwrap();
        let ots_proof = synthetic_ots_proof(submission.document_digest.as_bytes(), 900_000);
        let mut upgraded = attach_bitcoin_anchor(
            &proof,
            &submission,
            900_000,
            "0000000000000000000abc".to_string(),
            ots_proof,
        )
        .test_unwrap();
        upgraded
            .super_root_inclusion
            .as_mut()
            .test_unwrap()
            .super_root = chio_core::hashing::sha256(b"wrong-super-root");

        let error = verify_bitcoin_anchor_for_proof(&upgraded).test_unwrap_err();
        assert!(error
            .to_string()
            .contains("does not commit to the expected Chio super-root digest"));
    }

    #[test]
    fn solana_bundle_verifies_when_root_matches() {
        let proof = sample_primary_proof();
        let checkpoint = sample_checkpoint();
        let prepared = prepare_solana_memo_publication(
            &checkpoint,
            "solana:mainnet-beta",
            "7xKXtg2CW9Q4hN7kD6A6tVWyQGm9Xxq6u9rY2T6yQkZp",
        )
        .test_unwrap();

        let bundle = AnchorProofBundle {
            schema: CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA.to_string(),
            primary_proof: proof,
            secondary_lanes: vec![AnchorLaneKind::SolanaMemo],
            solana_anchor: Some(SolanaMemoAnchorRecord::from_prepared(
                &prepared,
                "5W8D7gF9w3mP2nL6e1c4k7T9y2V6a1b3s5d7f9g2h4j6k8m1n3p5q7r9t1u3v5w7".to_string(),
                310_045_221,
                1_743_600_000,
            )),
            note: None,
        };

        let report = verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap();
        assert!(report.verified);
        assert!(report
            .lanes
            .iter()
            .any(|lane| lane.lane == AnchorLaneKind::SolanaMemo && lane.verified));
    }

    #[test]
    fn solana_bundle_rejects_mismatched_roots() {
        let proof = sample_primary_proof();
        let checkpoint = sample_checkpoint();
        let prepared = prepare_solana_memo_publication(
            &checkpoint,
            "solana:mainnet-beta",
            "7xKXtg2CW9Q4hN7kD6A6tVWyQGm9Xxq6u9rY2T6yQkZp",
        )
        .test_unwrap();
        let mut solana = SolanaMemoAnchorRecord::from_prepared(
            &prepared,
            "5W8D7gF9w3mP2nL6e1c4k7T9y2V6a1b3s5d7f9g2h4j6k8m1n3p5q7r9t1u3v5w7".to_string(),
            310_045_221,
            1_743_600_000,
        );
        solana.anchored_checkpoint_seq += 1;

        let bundle = AnchorProofBundle {
            schema: CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA.to_string(),
            primary_proof: proof,
            secondary_lanes: vec![AnchorLaneKind::SolanaMemo],
            solana_anchor: Some(solana),
            note: None,
        };

        let error =
            verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap_err();
        assert!(error.to_string().contains("Solana anchor"));
    }

    #[test]
    fn example_proof_projects_back_into_anchor_inclusion() {
        let proof = sample_primary_proof();
        let inclusion = chio_core::receipt::checkpoint::ReceiptInclusionProof {
            checkpoint_seq: proof.receipt_inclusion.checkpoint_seq,
            receipt_seq: proof.checkpoint_statement.batch_start_seq,
            leaf_index: proof.receipt_inclusion.proof.leaf_index,
            merkle_root: proof.receipt_inclusion.merkle_root,
            proof: proof.receipt_inclusion.proof.clone(),
        };
        let projected = build_anchor_inclusion_proof(
            proof.receipt.clone(),
            &inclusion,
            proof.checkpoint_statement.clone(),
            proof.chain_anchor.clone(),
            proof.key_binding_certificate.clone(),
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap();
        assert_eq!(projected.checkpoint_statement.checkpoint_seq, 1_042);
    }

    #[test]
    fn discovery_aware_bundle_verification_rejects_paused_freshness_state() {
        let bundle = sample_bitcoin_bundle();
        let discovery = build_anchor_discovery_artifact_with_runtime(
            &sample_discovery_config(false),
            &bundle.primary_proof.key_binding_certificate,
            &operator_pins().subject,
            &fixture_keys(),
            &sample_runtime_report(
                AnchorEmergencyMode::PublishPaused,
                AnchorLaneHealthStatus::Healthy,
                42,
                Some(1_775_137_760),
            ),
            120,
        )
        .test_unwrap();

        let error = verify_proof_bundle_with_discovery(
            &bundle,
            &discovery,
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap_err();

        assert!(error.to_string().contains("freshness state paused"));
    }

    #[test]
    fn discovery_aware_bundle_verification_rejects_secondary_lane_mismatch() {
        let bundle = sample_bitcoin_bundle();
        let discovery = build_anchor_discovery_artifact_with_runtime(
            &sample_discovery_config(true),
            &bundle.primary_proof.key_binding_certificate,
            &operator_pins().subject,
            &fixture_keys(),
            &sample_runtime_report(
                AnchorEmergencyMode::Normal,
                AnchorLaneHealthStatus::Healthy,
                42,
                Some(1_775_137_760),
            ),
            120,
        )
        .test_unwrap();

        let error = verify_proof_bundle_with_discovery(
            &bundle,
            &discovery,
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap_err();

        assert!(error.to_string().contains("secondary lanes"));
        assert!(error.to_string().contains("solana_memo"));
    }

    #[test]
    fn evidence_bundle_projects_back_into_anchor_inclusion() {
        let proof = sample_primary_proof();
        let bundle = sample_evidence_bundle();

        let projected = build_anchor_inclusion_proof_from_evidence_bundle(
            &bundle,
            &proof.receipt.id,
            proof.checkpoint_statement.clone(),
            proof.chain_anchor.clone(),
            proof.key_binding_certificate.clone(),
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap();

        assert_eq!(projected.receipt.id, proof.receipt.id);
        assert_eq!(projected.checkpoint_statement.checkpoint_seq, 1_042);
    }

    #[test]
    fn evidence_bundle_rejects_uncheckpointed_receipts() {
        let proof = sample_primary_proof();
        let mut bundle = sample_evidence_bundle();
        bundle
            .uncheckpointed_receipts
            .push(EvidenceUncheckpointedReceipt {
                seq: proof.checkpoint_statement.batch_start_seq,
                receipt_id: proof.receipt.id.clone(),
            });

        let error = build_anchor_inclusion_proof_from_evidence_bundle(
            &bundle,
            &proof.receipt.id,
            proof.checkpoint_statement.clone(),
            proof.chain_anchor.clone(),
            proof.key_binding_certificate.clone(),
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap_err();

        assert!(error.to_string().contains("not checkpointed"));
    }

    #[test]
    fn evidence_bundle_rejects_missing_checkpoint_records() {
        let proof = sample_primary_proof();
        let mut bundle = sample_evidence_bundle();
        bundle.checkpoints.clear();

        let error = build_anchor_inclusion_proof_from_evidence_bundle(
            &bundle,
            &proof.receipt.id,
            proof.checkpoint_statement.clone(),
            proof.chain_anchor.clone(),
            proof.key_binding_certificate.clone(),
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap_err();

        assert!(error.to_string().contains("missing checkpoint"));
    }

    #[test]
    fn discovery_artifact_projects_binding_and_service_inventory() {
        let proof = sample_primary_proof();
        let discovery = build_anchor_discovery_artifact(
            &AnchorServiceConfig {
                evm_targets: vec![
                    EvmAnchorTarget {
                        chain_id: "eip155:8453".to_string(),
                        rpc_url: "http://127.0.0.1:8545".to_string(),
                        contract_address: "0x1000000000000000000000000000000000000001".to_string(),
                        operator_key_id: operator_pins().subject,
                        publisher_address: "0x1111111111111111111111111111111111111111".to_string(),
                    },
                    EvmAnchorTarget {
                        chain_id: "eip155:42161".to_string(),
                        rpc_url: "http://127.0.0.1:8546".to_string(),
                        contract_address: "0x2000000000000000000000000000000000000001".to_string(),
                        operator_key_id: operator_pins().subject,
                        publisher_address: "0x2222222222222222222222222222222222222222".to_string(),
                    },
                ],
                ots_calendars: vec![String::from(
                    "https://alice.btc.calendar.opentimestamps.org",
                )],
                solana_cluster: Some("solana:mainnet-beta".to_string()),
            },
            &proof.key_binding_certificate,
            &operator_pins().subject,
            &fixture_keys(),
        )
        .test_unwrap();

        assert_eq!(
            discovery.chio_identity,
            proof.key_binding_certificate.certificate.chio_identity
        );
        assert_eq!(discovery.service.service_type, "ChioAnchorService");
        assert_eq!(discovery.service.service_endpoint.chains.len(), 2);
        assert_eq!(
            discovery
                .service
                .service_endpoint
                .bitcoin_anchor_method
                .as_deref(),
            Some("opentimestamps")
        );
        assert_eq!(
            discovery.root_publication_ownership[1].operator_key_id,
            operator_pins().subject
        );
    }

    #[test]
    fn publication_record_requires_witness_or_immutable_anchor_reference() {
        let checkpoint = signed_checkpoint(
            1,
            1,
            2,
            &[b"one".to_vec(), b"two".to_vec()],
            checkpoint_keypair(),
        );
        let transparency =
            build_checkpoint_transparency(std::slice::from_ref(&checkpoint), &checkpoint_keys())
                .test_expect("transparency summary");

        let error = verify_checkpoint_publication_records(&transparency).test_unwrap_err();

        assert!(error
            .to_string()
            .contains("requires a trust-anchor binding or successor witness"));
    }

    #[test]
    fn checkpoint_verifier_requires_trust_anchor_and_signer_chain() {
        let checkpoint = signed_checkpoint(
            1,
            1,
            2,
            &[b"one".to_vec(), b"two".to_vec()],
            checkpoint_keypair(),
        );
        let mut publication = build_trust_anchored_checkpoint_publication(
            &checkpoint,
            CheckpointPublicationTrustAnchorBinding {
                publication_identity: CheckpointPublicationIdentity::new(
                    CheckpointPublicationIdentityKind::TransparencyService,
                    "transparency.example/checkpoints/1",
                ),
                trust_anchor_identity: CheckpointTrustAnchorIdentity::new(
                    CheckpointTrustAnchorIdentityKind::Did,
                    "did:chio:operator-root",
                ),
                trust_anchor_ref: "chio_checkpoint_witness_chain".to_string(),
                signer_cert_ref: "did:web:chio.example#checkpoint-signer".to_string(),
                publication_profile_version: "phase4-preview.v1".to_string(),
            },
            &checkpoint_keys(),
        )
        .test_expect("trust-anchored publication");
        publication
            .trust_anchor_binding
            .as_mut()
            .test_expect("binding")
            .signer_cert_ref
            .clear();
        let transparency = CheckpointTransparencySummary {
            publications: vec![publication],
            witnesses: Vec::new(),
            consistency_proofs: Vec::new(),
            equivocations: Vec::new(),
        };

        let error = verify_checkpoint_publication_records(&transparency).test_unwrap_err();

        assert!(error.to_string().contains("signer_cert_ref"));
    }

    #[test]
    fn witness_rejects_conflicting_checkpoint_same_log_and_tree_size() {
        let first = signed_checkpoint(
            1,
            1,
            2,
            &[b"one".to_vec(), b"two".to_vec()],
            checkpoint_keypair(),
        );
        let conflicting = signed_checkpoint(
            2,
            1,
            2,
            &[b"one".to_vec(), b"changed".to_vec()],
            checkpoint_keypair(),
        );
        let transparency =
            build_checkpoint_transparency(&[first.clone(), conflicting], &checkpoint_keys())
                .test_expect("transparency summary");

        let error = verify_checkpoint_publication_records(&transparency).test_unwrap_err();

        assert!(error
            .to_string()
            .contains("conflicting checkpoints at cumulative tree size"));
    }

    fn attacker_proof() -> (
        chio_core::web3::anchors::AnchorInclusionProof,
        chio_core::web3::anchors::Web3OperatorPins,
        DisjointRoleKeys,
    ) {
        crate::test_fixture::proof_signed_by(
            Keypair::from_seed(&[31; 32]),
            Keypair::from_seed(&[37; 32]),
            Keypair::from_seed(&[41; 32]),
        )
    }

    fn evm_only_bundle(proof: chio_core::web3::anchors::AnchorInclusionProof) -> AnchorProofBundle {
        let checkpoint = sample_checkpoint();
        let prepared = prepare_solana_memo_publication(
            &checkpoint,
            "solana:mainnet-beta",
            "7xKXtg2CW9Q4hN7kD6A6tVWyQGm9Xxq6u9rY2T6yQkZp",
        )
        .test_unwrap();
        AnchorProofBundle {
            schema: CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA.to_string(),
            primary_proof: proof,
            secondary_lanes: vec![AnchorLaneKind::SolanaMemo],
            solana_anchor: Some(SolanaMemoAnchorRecord::from_prepared(
                &prepared,
                "5W8D7gF9w3mP2nL6e1c4k7T9y2V6a1b3s5d7f9g2h4j6k8m1n3p5q7r9t1u3v5w7".to_string(),
                310_045_221,
                1_743_600_000,
            )),
            note: None,
        }
    }

    #[test]
    fn bundle_signed_by_the_pinned_operator_verifies() {
        let bundle = sample_bitcoin_bundle();
        let report = verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap();
        assert!(report.verified);
        assert!(report.lanes.iter().all(|lane| !lane.chain_state_checked));
        let evm = report
            .lanes
            .iter()
            .find(|lane| lane.lane == AnchorLaneKind::EvmPrimary)
            .test_expect("EVM primary lane");
        assert!(evm.note.contains("the chain was not read"));
    }

    #[test]
    fn empty_trusted_operator_key_set_is_refused() {
        let bundle = sample_bitcoin_bundle();
        let empty = DisjointRoleKeys::from_pins([]).test_unwrap();
        let error = verify_proof_bundle(&bundle, &operator_pins(), &empty).test_unwrap_err();
        assert!(error.to_string().contains("signer not enrolled"), "{error}");
    }

    #[test]
    fn self_consistent_bundle_from_an_attacker_key_is_refused() {
        let (proof, attacker_pins, attacker_keys) = attacker_proof();
        // The attacker's proof is valid under the attacker's own keys.
        chio_core::web3::anchors::verify_anchor_inclusion_proof(
            &proof,
            &attacker_pins,
            &attacker_keys,
        )
        .test_unwrap();
        let bundle = evm_only_bundle(proof);
        let error =
            verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );
    }

    #[test]
    fn untrusted_key_is_refused_before_any_signature_check() {
        let (mut proof, _, _) = attacker_proof();
        // A corrupted signature would fail verification; the pin refuses first.
        proof.receipt.signature = proof.checkpoint_statement.signature.clone();
        let bundle = evm_only_bundle(proof);
        let error =
            verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );
    }

    #[test]
    fn operator_key_id_mismatch_is_refused_before_any_signature_is_verified() {
        // A valid signature from an unrelated key of the pinned set does not
        // stand in for the role it was not pinned for.
        // Pin a Checkpoint key the proof was not signed by.
        let mut pins = operator_pins();
        pins.checkpoint = Keypair::from_seed(&[71; 32]).public_key().id();
        let error =
            verify_proof_bundle(&sample_bitcoin_bundle(), &pins, &fixture_keys()).test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );

        let mut bundle = sample_bitcoin_bundle();
        bundle
            .primary_proof
            .chain_anchor
            .as_mut()
            .test_unwrap()
            .operator_key_id = operator_pins().receipt;
        let error =
            verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );
    }

    #[test]
    fn binding_signed_by_an_unpinned_key_is_refused() {
        let mut proof = sample_primary_proof();
        let foreign = Keypair::from_seed(&[43; 32]);
        // The certificate still names the pinned Subject but another key signed it.
        proof.key_binding_certificate = crate::test_fixture::sign_binding(
            proof.key_binding_certificate.certificate.clone(),
            foreign,
        );
        let bundle = evm_only_bundle(proof);
        let error =
            verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap_err();
        assert!(
            error
                .to_string()
                .contains("identity binding signature verification failed"),
            "{error}"
        );
    }

    #[test]
    fn unsigned_anchor_containers_cannot_be_signed() {
        let signer = subject_keypair();
        let proof = sample_primary_proof();
        for schema in [
            chio_core::web3::anchors::CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA,
            CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA,
        ] {
            assert!(chio_core::crypto::sign_wrapped(&signer, schema, &proof).is_err());
            let canonical =
                chio_core::canonical::CanonicalBytes::from_serializable(&proof).test_unwrap();
            assert!(signer.sign_wrapped(schema, &canonical).is_err());
        }
    }

    #[test]
    fn discovery_aware_verification_takes_the_same_pin() {
        let bundle = sample_bitcoin_bundle();
        let discovery = build_anchor_discovery_artifact_with_runtime(
            &sample_discovery_config(false),
            &bundle.primary_proof.key_binding_certificate,
            &operator_pins().subject,
            &fixture_keys(),
            &sample_runtime_report(
                AnchorEmergencyMode::Normal,
                AnchorLaneHealthStatus::Healthy,
                42,
                Some(1_775_137_760),
            ),
            120,
        )
        .test_unwrap();

        let empty = DisjointRoleKeys::from_pins([]).test_unwrap();
        assert!(
            verify_proof_bundle_with_discovery(&bundle, &discovery, &operator_pins(), &empty)
                .is_err()
        );
        let (_, attacker_pins, attacker_keys) = attacker_proof();
        let error =
            verify_proof_bundle_with_discovery(&bundle, &discovery, &attacker_pins, &attacker_keys)
                .test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );
        verify_proof_bundle_with_discovery(&bundle, &discovery, &operator_pins(), &fixture_keys())
            .test_unwrap();
    }

    #[test]
    fn discovery_artifact_not_signed_by_the_pinned_operator_cannot_change_the_result() {
        let bundle = sample_bitcoin_bundle();
        let mut discovery = build_anchor_discovery_artifact_with_runtime(
            &sample_discovery_config(false),
            &bundle.primary_proof.key_binding_certificate,
            &operator_pins().subject,
            &fixture_keys(),
            &sample_runtime_report(
                AnchorEmergencyMode::Normal,
                AnchorLaneHealthStatus::Healthy,
                42,
                Some(1_775_137_760),
            ),
            120,
        )
        .test_unwrap();
        discovery.operator_binding = crate::test_fixture::sign_binding(
            discovery.operator_binding.certificate.clone(),
            Keypair::from_seed(&[47; 32]),
        );

        let error = verify_proof_bundle_with_discovery(
            &bundle,
            &discovery,
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap_err();
        assert!(
            error
                .to_string()
                .contains("identity binding signature verification failed"),
            "{error}"
        );
    }

    #[test]
    fn checkpoint_statement_must_cover_the_kernel_checkpoint() {
        let checkpoint = sample_checkpoint();
        let statement = sample_statement();
        ensure_checkpoint_statement_matches_kernel(&statement, &checkpoint).test_unwrap();

        let mut moved = statement.clone();
        moved.issued_at += 1;
        assert!(ensure_checkpoint_statement_matches_kernel(&moved, &checkpoint).is_err());

        let other = statement_for(&checkpoint, Keypair::from_seed(&[53; 32]));
        assert!(matches!(
            ensure_checkpoint_statement_matches_kernel(&other, &checkpoint),
            Err(crate::AnchorError::SignerUntrusted(_))
        ));
    }

    #[test]
    fn evidence_bundle_checkpoint_from_an_unpinned_key_is_refused() {
        let proof = sample_primary_proof();
        let mut bundle = sample_evidence_bundle();
        let receipt = bundle.tool_receipts[0].receipt.clone();
        bundle.checkpoints = vec![checkpoint_for(&receipt, Keypair::from_seed(&[59; 32]))];

        let error = build_anchor_inclusion_proof_from_evidence_bundle(
            &bundle,
            &proof.receipt.id,
            proof.checkpoint_statement.clone(),
            proof.chain_anchor.clone(),
            proof.key_binding_certificate.clone(),
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );
    }

    #[test]
    fn foreign_receipt_log_with_same_size_and_seal_key_is_refused() {
        // A second receipt log at the same checkpoint sequence and tree size,
        // signed by the same Checkpoint key, cannot stand in for the receipt
        // the statement covers.
        let proof = sample_primary_proof();
        let foreign_receipt = sign_receipt(crate::test_fixture::receipt_keypair(), "rcpt-foreign");
        let foreign_checkpoint = checkpoint_for(&foreign_receipt, checkpoint_keypair());
        assert_eq!(foreign_checkpoint.body.tree_size, 1);
        let foreign_statement = statement_for(&foreign_checkpoint, checkpoint_keypair());

        let error = build_anchor_inclusion_proof(
            proof.receipt.clone(),
            &inclusion_for(&proof.receipt),
            foreign_statement,
            None,
            sample_binding(),
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::Verification(_)),
            "{error}"
        );
    }
}
