//! Typed fixtures for package verification tests: receipts, checkpoints,
//! bundles, trust files and written packages, all at fixed times.

#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;

use chio_bundle_verify::package::{write_package, PackageContents};
use chio_bundle_verify::verify::verify_transparency;
use chio_core_types::canonical::{canonical_json_bytes, CanonicalBytes};
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use chio_core_types::hashing::Hash;
use chio_core_types::merkle::MerkleTree;
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::checkpoint::{CheckpointTransparencySummary, KernelCheckpoint};
use chio_core_types::receipt::decision::{Decision, ToolCallAction};
use chio_core_types::receipt::evidence::{
    EvidenceChildReceiptScope, EvidenceDisclosureNotice, EvidenceExportBundle,
    EvidenceExportCounts, EvidenceExportManifest, EvidenceExportQuery, EvidenceProofCoverage,
    EvidenceRetentionMetadata, EvidenceToolReceiptRecord, EVIDENCE_EXPORT_MANIFEST_SCHEMA,
};
use chio_core_types::receipt::kinds::TrustLevel;
use chio_core_types::root_authority::{PinnedKernel, VerifierTrust, CHIO_VERIFIER_TRUST_SCHEMA};
use chio_kernel_core::evidence_verify::{
    build_checkpoint_with_previous_at, build_evidence_transparency_claims, build_inclusion_proof,
    CheckpointError, CheckpointSigner, CheckpointSigningContext, SignatureVerifiedCheckpoint,
};
use chio_security_types::clock::UnixMillis;
use chio_test_support::prelude::*;

/// Fixed issuance and export time of every fixture.
pub const ISSUED_AT: u64 = 1_792_234_800;

/// The Receipt key: it signs receipts and the export envelope.
pub fn package_keypair() -> Keypair {
    Keypair::from_seed(&[72; 32])
}

/// The Checkpoint key: it signs checkpoint statements.
pub fn checkpoint_keypair() -> Keypair {
    kernel_checkpoint_keypair(0)
}

/// The Checkpoint key paired with the `index`th pinned kernel.
pub fn kernel_checkpoint_keypair(index: u8) -> Keypair {
    Keypair::from_seed(&[73 + index; 32])
}

pub fn receipt_signer(keypair: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair.clone()))
}

pub fn package_signer() -> RoleSigner {
    receipt_signer(&package_keypair())
}

/// One pinned kernel per key in `receipt_keys`, the `i`th with
/// [`kernel_checkpoint_keypair`]`(i)` as its Checkpoint key.
pub fn trust_for(receipt_keys: Vec<PublicKey>) -> VerifierTrust {
    let kernels = receipt_keys
        .into_iter()
        .enumerate()
        .map(|(index, receipt)| PinnedKernel {
            receipt,
            checkpoint: Some(
                kernel_checkpoint_keypair(u8::try_from(index).test_unwrap()).public_key(),
            ),
        })
        .collect();
    trust_with(kernels)
}

pub fn trust_with(kernels: Vec<PinnedKernel>) -> VerifierTrust {
    let trust = VerifierTrust {
        schema: CHIO_VERIFIER_TRUST_SCHEMA.to_string(),
        kernels,
        exchange_keys: Vec::new(),
        root_policy_keys: Vec::new(),
        idp_keys: Default::default(),
        pep_keys: Default::default(),
        checkpoint_trust_anchor: None,
        required_columns: Vec::new(),
    };
    if let Err(error) = trust.validate() {
        panic!("fixture trust file: {error}");
    }
    trust
}

pub fn package_trust() -> VerifierTrust {
    trust_for(vec![package_keypair().public_key()])
}

pub fn sample_receipt() -> ChioReceipt {
    sample_receipt_with_key(&Keypair::generate())
}

pub fn sample_receipt_with_key(keypair: &Keypair) -> ChioReceipt {
    ChioReceipt::sign(
        ChioReceiptBody {
            id: "receipt-export-1".to_string(),
            timestamp: ISSUED_AT,
            capability_id: "cap-export-1".to_string(),
            tool_server: "export".to_string(),
            tool_name: "publish".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({"release":"candidate-1"}))
                .test_unwrap(),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: "content-export-1".to_string(),
            policy_hash: "policy-export-1".to_string(),
            evidence: Vec::new(),
            metadata: None,
            trust_level: TrustLevel::default(),
            tenant_id: None,
            signer: keypair.public_key().id(),
            subject: None,
        },
        keypair,
    )
    .test_unwrap()
}

pub fn build_checkpoint_with_previous(
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    batch: &[Vec<u8>],
    keypair: &Keypair,
    previous: Option<&SignatureVerifiedCheckpoint<'_>>,
    prior_chain: &[Hash],
) -> Result<KernelCheckpoint, CheckpointError> {
    let signer = RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(keypair.clone()));
    build_checkpoint_with_previous_at(
        checkpoint_seq,
        batch_start_seq,
        batch_end_seq,
        batch,
        CheckpointSigningContext {
            signer: CheckpointSigner::new(&signer)?,
            issued_at: UnixMillis::new(ISSUED_AT * 1000),
        },
        previous,
        prior_chain,
    )
}

pub fn build_checkpoint(
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    batch: &[Vec<u8>],
    keypair: &Keypair,
) -> Result<KernelCheckpoint, CheckpointError> {
    build_checkpoint_with_previous(
        checkpoint_seq,
        batch_start_seq,
        batch_end_seq,
        batch,
        keypair,
        None,
        &[],
    )
}

/// One receipt signed by the package key and checkpointed by the
/// checkpoint key, admin-all scoped.
pub fn sample_bundle() -> EvidenceExportBundle {
    let receipt = sample_receipt_with_key(&package_keypair());
    let canonical = canonical_json_bytes(&receipt).test_unwrap();
    let checkpoint = build_checkpoint(
        1,
        1,
        1,
        std::slice::from_ref(&canonical),
        &checkpoint_keypair(),
    )
    .test_unwrap();
    let tree = MerkleTree::from_leaves(&[canonical]).test_unwrap();
    let proof = build_inclusion_proof(&tree, 0, checkpoint.body.checkpoint_seq, 1).test_unwrap();
    EvidenceExportBundle {
        query: EvidenceExportQuery::admin_all(),
        tool_receipts: vec![EvidenceToolReceiptRecord { seq: 1, receipt }],
        child_receipts: Vec::new(),
        child_receipt_scope: EvidenceChildReceiptScope::FullQueryWindow,
        checkpoints: vec![checkpoint],
        capability_lineage: Vec::new(),
        inclusion_proofs: vec![proof],
        uncheckpointed_receipts: Vec::new(),
        retention: EvidenceRetentionMetadata {
            live_db_size_bytes: Some(512),
            oldest_live_receipt_timestamp: Some(ISSUED_AT),
        },
    }
}

/// The manifest `write_package` would derive, without file entries.
pub fn manifest_for_bundle(bundle: &EvidenceExportBundle) -> EvidenceExportManifest {
    let count = |len: usize| u64::try_from(len).test_unwrap();
    let counts = EvidenceExportCounts {
        tool_receipts: count(bundle.tool_receipts.len()),
        child_receipts: count(bundle.child_receipts.len()),
        checkpoints: count(bundle.checkpoints.len()),
        capability_lineage: count(bundle.capability_lineage.len()),
        inclusion_proofs: count(bundle.inclusion_proofs.len()),
        uncheckpointed_receipts: count(bundle.uncheckpointed_receipts.len()),
    };
    EvidenceExportManifest {
        schema: EVIDENCE_EXPORT_MANIFEST_SCHEMA.to_string(),
        exported_at: ISSUED_AT,
        query: bundle.query.clone(),
        proof_coverage: EvidenceProofCoverage {
            checkpointed_receipts: counts
                .tool_receipts
                .saturating_sub(counts.uncheckpointed_receipts),
            uncheckpointed_receipts: counts.uncheckpointed_receipts,
        },
        receipt_semantics: chio_bundle_verify::verify::receipt_semantic_summary(
            &bundle.tool_receipts,
        ),
        counts,
        child_receipt_scope: bundle.child_receipt_scope,
        claim_boundary: None,
        files: Vec::new(),
        policy: None,
        federation_policy: None,
        disclosure_notice: EvidenceDisclosureNotice::for_query(&bundle.query),
    }
}

/// The fixture Checkpoint keys the signers of `checkpoints` name, pinned as
/// Checkpoint keys. A checkpoint names its signer by id only, so each id is
/// looked up among [`kernel_checkpoint_keypair`]s.
pub fn carried_keys(checkpoints: &[KernelCheckpoint]) -> DisjointRoleKeys {
    let mut keys: Vec<PublicKey> = Vec::new();
    for checkpoint in checkpoints {
        let key = (0..8)
            .map(|index| kernel_checkpoint_keypair(index).public_key())
            .find(|key| key.id() == checkpoint.body.signer)
            .test_unwrap();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    DisjointRoleKeys::from_pins(keys.into_iter().map(|key| (AuthorityRole::Checkpoint, key)))
        .test_unwrap()
}

/// Write `bundle` as a package signed by `signer`, with the transparency the
/// checkpoints derive.
pub fn write(dir: &Path, bundle: &EvidenceExportBundle, signer: &RoleSigner) {
    let transparency = verify_transparency(
        &bundle.checkpoints,
        None,
        &carried_keys(&bundle.checkpoints),
    )
    .test_unwrap();
    write_with_transparency(dir, bundle, &transparency, signer);
}

pub fn write_with_transparency(
    dir: &Path,
    bundle: &EvidenceExportBundle,
    transparency: &CheckpointTransparencySummary,
    signer: &RoleSigner,
) {
    write_package(
        dir,
        PackageContents {
            bundle,
            transparency,
            claim_boundary: build_evidence_transparency_claims(bundle, transparency, None),
            readme: "fixture package\n",
            policy: None,
            federation_policy: None,
            exported_at: ISSUED_AT,
        },
        signer,
    )
    .test_unwrap();
}

/// A JWS signing input whose payload run carries `canonical`: a validly
/// signed exempt-format message that is not the signing wrapper.
pub fn jws_signing_input(canonical: &CanonicalBytes) -> Vec<u8> {
    let payload: String = canonical
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("e30.{payload}").into_bytes()
}
