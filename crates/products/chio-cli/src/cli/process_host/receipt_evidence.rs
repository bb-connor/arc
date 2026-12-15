//! Membership of the original call receipt in its owning host's signed log.

use chio_core::receipt::checkpoint::{KernelCheckpoint, ReceiptInclusionProof};
use chio_core::{crypto::canonical_json_bytes, receipt::body::ChioReceipt, PublicKey};
use chio_kernel_core::evidence_verify::validate_checkpoint;
use serde::{Deserialize, Serialize};

use super::state::error;
use crate::CliError;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    pub checkpoint: KernelCheckpoint,
    pub inclusion: ReceiptInclusionProof,
}

impl Evidence {
    pub fn verify(
        &self,
        receipt: &ChioReceipt,
        keys: &dyn chio_core::crypto::RoleKeyResolver,
        observed_at: u64,
    ) -> Result<(), CliError> {
        let checkpoint = validate_checkpoint(&self.checkpoint, keys).map_err(error)?;
        let body = &checkpoint.body;
        let proof = &self.inclusion;
        if body.issued_at < receipt.timestamp
            || body.issued_at > observed_at / 1000
            || proof.checkpoint_seq != body.checkpoint_seq
            || proof.merkle_root != body.merkle_root
            || proof.receipt_seq < body.batch_start_seq
            || proof.receipt_seq > body.batch_end_seq
            || u64::try_from(proof.leaf_index).ok()
                != proof.receipt_seq.checked_sub(body.batch_start_seq)
            || proof.proof.tree_size != body.tree_size
            || !proof.verify(
                &canonical_json_bytes(receipt).map_err(error)?,
                &body.merkle_root,
            )
        {
            return Err(error("receipt log inclusion differs from original call"));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn export(
    host: &super::state::Host,
    receipt: &ChioReceipt,
    observed_at: u64,
) -> Result<Evidence, CliError> {
    use chio_core::receipt::evidence::EvidenceExportQuery;

    let bundle = host
        .receipts
        .build_evidence_export_bundle(&EvidenceExportQuery {
            capability_id: Some(receipt.capability_id.clone()),
            since: Some(receipt.timestamp),
            until: Some(receipt.timestamp),
            ..EvidenceExportQuery::admin_all()
        })
        .map_err(error)?;
    let mut records = bundle
        .tool_receipts
        .iter()
        .filter(|record| record.receipt.id == receipt.id);
    let record = records
        .next()
        .ok_or_else(|| error("original call is missing from its receipt log"))?;
    if records.next().is_some()
        || canonical_json_bytes(&record.receipt).map_err(error)?
            != canonical_json_bytes(receipt).map_err(error)?
    {
        return Err(error("receipt log has a substituted or duplicate call"));
    }
    let inclusion = bundle
        .inclusion_proofs
        .into_iter()
        .find(|proof| proof.receipt_seq == record.seq)
        .ok_or_else(|| error("original call lacks receipt log inclusion"))?;
    let checkpoint = bundle
        .checkpoints
        .into_iter()
        .find(|checkpoint| checkpoint.body.checkpoint_seq == inclusion.checkpoint_seq)
        .ok_or_else(|| error("original call lacks its signed checkpoint"))?;
    let evidence = Evidence {
        checkpoint,
        inclusion,
    };
    evidence.verify(receipt, &host.evidence_keys()?.roles, observed_at)?;
    Ok(evidence)
}

/// Refusal while offline verification cannot check execution nonce custody.
/// KNOWN GAP: nonce verification needs the live kernel's authority snapshot
/// until a verify-only Dispatch-role check exists (L7 queue).
pub(super) const PROCESS_NONCE_EVIDENCE_OFFLINE_UNVERIFIABLE: &str =
    "PROCESS_NONCE_EVIDENCE_OFFLINE_UNVERIFIABLE";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KernelKeysFile {
    receipt: String,
    capability: String,
    #[serde(default)]
    dispatch: Option<String>,
    #[serde(default)]
    checkpoint: Option<String>,
    #[serde(default)]
    swarm: Option<String>,
}

/// The kernel role keys process evidence verifies under: Receipt for
/// receipts, Capability for capabilities and aggregate budgets, and when
/// present Dispatch, Checkpoint (receipt-log checkpoints) and Swarm
/// (authority bundles). A key under two roles is refused.
pub(super) struct KernelEvidenceKeys {
    pub receipt: PublicKey,
    pub capability: PublicKey,
    pub roles: chio_core::crypto::DisjointRoleKeys,
}

impl KernelEvidenceKeys {
    pub(super) fn new(
        receipt: PublicKey,
        capability: PublicKey,
        dispatch: Option<PublicKey>,
        checkpoint: Option<PublicKey>,
        swarm: Option<PublicKey>,
        source: &str,
    ) -> Result<Self, CliError> {
        use chio_core::crypto::AuthorityRole;
        let pins = [
            Some((AuthorityRole::Receipt, receipt.clone())),
            Some((AuthorityRole::Capability, capability.clone())),
            dispatch.map(|key| (AuthorityRole::Dispatch, key)),
            checkpoint.map(|key| (AuthorityRole::Checkpoint, key)),
            swarm.map(|key| (AuthorityRole::Swarm, key)),
        ];
        let roles = crate::pinned_keys::enroll_disjoint(pins.into_iter().flatten(), source)
            .map_err(error)?;
        Ok(Self {
            receipt,
            capability,
            roles,
        })
    }

    /// Read the operator's role-keyed kernel keys file
    /// (`{"receipt": "pk1..", "capability": "pk1..", "dispatch"?, "checkpoint"?, "swarm"?}`).
    pub(super) fn load(path: &std::path::Path) -> Result<Self, CliError> {
        const FLAG: &str = "--trusted-kernel-keys-file";
        const MAX_KERNEL_KEYS_BYTES: usize = 64 * 1024;
        let bytes = crate::input::read_regular(path, MAX_KERNEL_KEYS_BYTES)?;
        let file: KernelKeysFile = crate::input::decode(&bytes, MAX_KERNEL_KEYS_BYTES)
            .map_err(|cause| error(format!("{FLAG} is invalid: {cause}")))?;
        let key = |text: &str| {
            PublicKey::from_text(text)
                .map_err(|cause| error(format!("{FLAG} holds an invalid pk1 key: {cause}")))
        };
        let optional = |text: Option<&String>| text.map(|text| key(text)).transpose();
        Self::new(
            key(&file.receipt)?,
            key(&file.capability)?,
            optional(file.dispatch.as_ref())?,
            optional(file.checkpoint.as_ref())?,
            optional(file.swarm.as_ref())?,
            FLAG,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::Keypair;
    use chio_test_support::prelude::*;

    fn write(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().test_unwrap();
        let path = dir.path().join("kernel-keys.json");
        std::fs::write(&path, text).test_unwrap();
        (dir, path)
    }

    fn pin(seed: u8) -> String {
        Keypair::from_seed(&[seed; 32]).public_key().to_text()
    }

    #[test]
    fn kernel_keys_file_refuses_a_member_given_twice() {
        let text = format!(
            "{{\"receipt\":\"{}\",\"receipt\":\"{}\",\"capability\":\"{}\"}}",
            pin(1),
            pin(2),
            pin(3)
        );
        let (_dir, path) = write(&text);
        let error = KernelEvidenceKeys::load(&path)
            .err()
            .test_unwrap()
            .to_string();
        assert!(error.contains("signed-json-invalid-input"), "{error}");
    }

    #[test]
    fn kernel_keys_file_refuses_an_oversized_file() {
        let mut text = format!(
            "{{\"receipt\":\"{}\",\"capability\":\"{}\"}}",
            pin(1),
            pin(3)
        );
        text.push_str(&" ".repeat(64 * 1024));
        let (_dir, path) = write(&text);
        assert!(KernelEvidenceKeys::load(&path).is_err());
    }
}
