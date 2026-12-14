//! libFuzzer entry-point module for `chio-anchor`. Gated behind `fuzz` feature.

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair};
use chio_core::receipt::checkpoint::CheckpointTransparencySummary;
use chio_core::web3::anchors::Web3OperatorPins;

use crate::{verify_checkpoint_publication_records, verify_proof_bundle, AnchorProofBundle};

/// Role keys of `docs/standards/CHIO_ANCHOR_INCLUSION_PROOF_EXAMPLE.json`
/// (Subject, Receipt, Checkpoint), the fixed trust for the pinned path.
fn fuzz_operator_trust() -> Option<(Web3OperatorPins, DisjointRoleKeys)> {
    let subject = Keypair::from_seed(&[7; 32]).public_key();
    let receipt = Keypair::from_seed(&[17; 32]).public_key();
    let checkpoint = Keypair::from_seed(&[19; 32]).public_key();
    let pins = Web3OperatorPins {
        subject: subject.id(),
        receipt: receipt.id(),
        checkpoint: checkpoint.id(),
    };
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, subject),
        (AuthorityRole::Receipt, receipt),
        (AuthorityRole::Checkpoint, checkpoint),
    ])
    .ok()?;
    Some((pins, keys))
}

pub fn fuzz_anchor_bundle_verify(data: &[u8]) {
    if let Ok(bundle) = serde_json::from_slice::<AnchorProofBundle>(data) {
        if let Some((pins, keys)) = fuzz_operator_trust() {
            // No enrolled keys: the refusal path.
            if let Ok(empty) = DisjointRoleKeys::from_pins([]) {
                let _ = verify_proof_bundle(&bundle, &pins, &empty);
            }
            // The example operator's pinned keys: the verified path.
            let _ = verify_proof_bundle(&bundle, &pins, &keys);
        }
    }
    if let Ok(transparency) = serde_json::from_slice::<CheckpointTransparencySummary>(data) {
        let _ = verify_checkpoint_publication_records(&transparency);
    }
}
