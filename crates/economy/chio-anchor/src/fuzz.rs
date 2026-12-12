//! libFuzzer entry-point module for `chio-anchor`. Gated behind `fuzz` feature.

use chio_core::receipt::checkpoint::CheckpointTransparencySummary;
use chio_core::PublicKey;

use crate::{verify_checkpoint_publication_records, verify_proof_bundle, AnchorProofBundle};

/// Kernel key of `docs/standards/CHIO_ANCHOR_INCLUSION_PROOF_EXAMPLE.json`,
/// the fixed trusted key for the pinned path.
const FUZZ_TRUSTED_KERNEL_KEY_HEX: &str =
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

pub fn fuzz_anchor_bundle_verify(data: &[u8]) {
    if let Ok(bundle) = serde_json::from_slice::<AnchorProofBundle>(data) {
        // Empty set: the refusal path.
        let _ = verify_proof_bundle(&bundle, &[]);
        // One fixed key: the pinned path.
        if let Ok(trusted) = PublicKey::from_hex(FUZZ_TRUSTED_KERNEL_KEY_HEX) {
            let _ = verify_proof_bundle(&bundle, std::slice::from_ref(&trusted));
        }
    }
    if let Ok(transparency) = serde_json::from_slice::<CheckpointTransparencySummary>(data) {
        let _ = verify_checkpoint_publication_records(&transparency);
    }
}
