//! Unit tests for checkpoint issuance, verification and transparency.

extern crate std;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;

use chio_core_types::crypto::{ExemptFormat, KeySet, Keypair, PublicKey, Signature};
use chio_core_types::receipt::checkpoint::{
    CHECKPOINT_CONSISTENCY_PROOF_SCHEMA, CHECKPOINT_SCHEMA,
};
use chio_security_types::clock::UnixMillis;

use super::*;
use crate::test_keys::PinnedRoleKeys;

/// Fixed issuance time for every checkpoint these tests build.
const ISSUED_AT_SECS: u64 = 1_792_234_800;

std::thread_local! {
    static MINTED_KEYS: core::cell::RefCell<Vec<PublicKey>> =
        const { core::cell::RefCell::new(Vec::new()) };
}

/// Record a key these tests sign checkpoints with. A checkpoint names its
/// signer by id only; `signer_key` answers with the minted key.
pub(super) fn remember(keypair: &Keypair) {
    MINTED_KEYS.with(|keys| keys.borrow_mut().push(keypair.public_key()));
}

/// The minted key behind a checkpoint's signer id.
pub(super) fn signer_key(checkpoint: &KernelCheckpoint) -> PublicKey {
    MINTED_KEYS.with(|keys| {
        keys.borrow()
            .iter()
            .find(|key| key.id() == checkpoint.body.signer)
            .cloned()
            .expect("checkpoint signer was minted by this test")
    })
}

/// `keypair` bound to the `Checkpoint` role.
pub(super) fn checkpoint_role(keypair: &Keypair) -> RoleSigner {
    remember(keypair);
    RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(keypair.clone()))
}

fn signing(role: &RoleSigner) -> CheckpointSigningContext<'_> {
    CheckpointSigningContext {
        signer: CheckpointSigner::new(role).expect("checkpoint-role signer"),
        issued_at: UnixMillis::new(ISSUED_AT_SECS * 1000),
    }
}

/// A resolver pinning every key in `keys` for the `Checkpoint` role.
pub(super) fn trusting<I>(keys: I) -> PinnedRoleKeys
where
    I: IntoIterator,
    I::Item: core::borrow::Borrow<PublicKey>,
{
    PinnedRoleKeys::pinned(
        AuthorityRole::Checkpoint,
        keys.into_iter()
            .map(|key| core::borrow::Borrow::borrow(&key).clone()),
    )
}

pub(super) fn build_checkpoint(
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    receipt_canonical_bytes_batch: &[Vec<u8>],
    keypair: &Keypair,
) -> Result<KernelCheckpoint, CheckpointError> {
    build_checkpoint_with_previous(
        checkpoint_seq,
        batch_start_seq,
        batch_end_seq,
        receipt_canonical_bytes_batch,
        keypair,
        None,
        &[],
    )
}

pub(super) fn build_checkpoint_with_previous(
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    receipt_canonical_bytes_batch: &[Vec<u8>],
    keypair: &Keypair,
    previous_checkpoint: Option<&SignatureVerifiedCheckpoint<'_>>,
    prior_chain_leaf_hashes: &[Hash],
) -> Result<KernelCheckpoint, CheckpointError> {
    let role = checkpoint_role(keypair);
    build_checkpoint_with_previous_at(
        checkpoint_seq,
        batch_start_seq,
        batch_end_seq,
        receipt_canonical_bytes_batch,
        signing(&role),
        previous_checkpoint,
        prior_chain_leaf_hashes,
    )
}

fn build_checkpoint_with_chain_frontier(
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    receipt_canonical_bytes_batch: &[Vec<u8>],
    keypair: &Keypair,
    previous_checkpoint: Option<&SignatureVerifiedCheckpoint<'_>>,
    prior_chain: &CheckpointChainFrontier,
) -> Result<KernelCheckpoint, CheckpointError> {
    let role = checkpoint_role(keypair);
    build_checkpoint_with_chain_frontier_at(
        checkpoint_seq,
        batch_start_seq,
        batch_end_seq,
        receipt_canonical_bytes_batch,
        signing(&role),
        previous_checkpoint,
        prior_chain,
    )
}

#[test]
fn checkpoint_signature_refuses_signer_outside_trusted_set(
) -> Result<(), Box<dyn std::error::Error>> {
    let signer = Keypair::generate();
    let checkpoint = build_checkpoint(1, 1, 1, &[b"receipt".to_vec()], &signer)?;
    let foreign_key = Keypair::generate().public_key();
    let foreign = trusting([&foreign_key]);

    assert!(matches!(
        verify_checkpoint_signature(&checkpoint, &foreign),
        Err(CheckpointError::UntrustedSigner)
    ));
    assert!(matches!(
        validate_checkpoint(&checkpoint, &foreign),
        Err(CheckpointError::UntrustedSigner)
    ));
    assert!(matches!(
        validate_checkpoint(&checkpoint, &PinnedRoleKeys::empty()),
        Err(CheckpointError::UntrustedSigner)
    ));
    Ok(())
}

#[test]
fn checkpoint_validates_under_trusted_signer() -> Result<(), Box<dyn std::error::Error>> {
    let signer = Keypair::generate();
    let checkpoint = build_checkpoint(1, 1, 1, &[b"receipt".to_vec()], &signer)?;
    let other = Keypair::generate().public_key();
    let signer_key = signer.public_key();
    let trusted = trusting([&other, &signer_key]);

    verify_checkpoint_signature(&checkpoint, &trusted)?;
    validate_checkpoint(&checkpoint, &trusted)?;
    Ok(())
}

fn sign_checkpoint_body(key: &Keypair, body: &KernelCheckpointBody) -> Signature {
    key.sign_wrapped(
        CHECKPOINT_SCHEMA,
        &CanonicalBytes::from_serializable(body).expect("canonical checkpoint body"),
    )
    .expect("sign checkpoint body")
}

fn make_receipt_bytes(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| format!("{{\"receipt_id\":\"rcpt-{i:04}\",\"seq\":{i}}}").into_bytes())
        .collect()
}

fn chain_leaves(checkpoints: &[&KernelCheckpoint]) -> Vec<Hash> {
    checkpoints
        .iter()
        .map(|checkpoint| checkpoint_chain_leaf_hash(&checkpoint.body).expect("chain leaf"))
        .collect()
}

#[test]
fn build_checkpoint_100_has_tree_size_100() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(100);
    let cp = build_checkpoint(1, 1, 100, &batch, &kp).expect("build_checkpoint failed");
    assert_eq!(cp.body.tree_size, 100);
}

#[test]
fn build_checkpoint_signature_verifies() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(10);
    let cp = build_checkpoint(1, 1, 10, &batch, &kp).expect("build_checkpoint failed");
    verify_checkpoint_signature(&cp, &trusting([&signer_key(&cp)]))
        .expect("signature should be valid");
}

#[test]
fn checkpoint_validation_refuses_unwrapped_and_foreign_id_signatures() {
    use chio_core_types::crypto::{kat::KatSigner, verify_wrapped_bytes, Signer};

    let seed = [31; 32];
    let kp = Keypair::from_seed(&seed);
    let mut cp = build_checkpoint(1, 1, 5, &make_receipt_bytes(5), &kp).unwrap();
    let canonical = CanonicalBytes::from_serializable(&cp.body).unwrap();
    let trusted = trusting([&kp.public_key()]);
    assert!(validate_checkpoint(&cp, &trusted).is_ok());
    // The ordinary signer must refuse to treat a bare body as an exempt
    // message. Produce that negative example through the test-only signer.
    assert!(matches!(
        kp.sign_exempt(ExemptFormat::JwsSigningInput, canonical.as_bytes()),
        Err(chio_core_types::Error::ExemptFormatRejected(_))
    ));
    let raw = {
        let bytes = canonical.as_bytes().to_vec();
        let expected = kp.public_key();
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let signer = KatSigner::from_seed(&seed);
                assert_eq!(signer.public_key().unwrap(), expected);
                signer.sign_message(&bytes).unwrap()
            })
            .unwrap()
            .join()
            .unwrap()
    };
    let other_schema = chio_core_types::CHIO_DECLASSIFICATION_GRANT_SCHEMA;
    let foreign = kp.sign_wrapped(other_schema, &canonical).unwrap();
    verify_wrapped_bytes(&kp.public_key(), other_schema, &canonical, &foreign).unwrap();
    let refused = [("raw canonical body", raw), ("foreign schema id", foreign)];
    for (label, signature) in refused {
        cp.signature = signature;
        assert!(
            matches!(
                verify_checkpoint_signature(&cp, &trusted),
                Err(CheckpointError::InvalidSignature)
            ),
            "{label}"
        );
        assert!(
            matches!(
                validate_checkpoint(&cp, &trusted),
                Err(CheckpointError::InvalidSignature)
            ),
            "{label}"
        );
    }
}

#[test]
fn build_checkpoint_wrong_key_fails_verification() {
    let kp1 = Keypair::generate();
    let kp2 = Keypair::generate();
    let batch = make_receipt_bytes(5);
    let mut cp = build_checkpoint(1, 1, 5, &batch, &kp1).expect("build_checkpoint failed");
    // Replace the signer with a different key id -- signature no longer matches.
    remember(&kp2);
    cp.body.signer = kp2.public_key().id();
    assert!(
        matches!(
            verify_checkpoint_signature(&cp, &trusting([&signer_key(&cp)])),
            Err(CheckpointError::InvalidSignature)
        ),
        "tampered key should fail"
    );
}

#[test]
fn build_checkpoint_single_receipt() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(1);
    let cp = build_checkpoint(1, 1, 1, &batch, &kp).expect("build_checkpoint failed");
    assert_eq!(cp.body.tree_size, 1);
    verify_checkpoint_signature(&cp, &trusting([&signer_key(&cp)]))
        .expect("single-receipt checkpoint should have valid signature");
}

#[test]
fn build_checkpoint_rejects_receipt_count_that_disagrees_with_batch_bounds() {
    let kp = Keypair::generate();
    let error = build_checkpoint(1, 10, 12, &make_receipt_bytes(2), &kp)
        .expect_err("builder must not sign inconsistent batch bounds");

    assert!(
        error
            .to_string()
            .contains("receipt batch length 2 does not match covered entry count 3"),
        "unexpected error: {error}"
    );
}

#[test]
fn build_checkpoint_single_receipt_merkle_root_equals_leaf_hash() {
    // Degenerate case: a single-receipt batch must produce a Merkle root
    // equal to the leaf hash of that receipt's canonical bytes (per RFC 6962:
    // LeafHash(bytes) = SHA256(0x00 || bytes)).
    use chio_core_types::merkle::leaf_hash;

    let kp = Keypair::generate();
    let leaf_bytes = b"single-receipt-canonical-bytes";
    let batch = vec![leaf_bytes.to_vec()];
    let cp = build_checkpoint(1, 1, 1, &batch, &kp).expect("build_checkpoint failed");

    let expected_root = leaf_hash(leaf_bytes);
    assert_eq!(
        cp.body.merkle_root, expected_root,
        "single-receipt checkpoint merkle_root must equal leaf_hash of the receipt bytes"
    );
    assert_eq!(cp.body.tree_size, 1);
    verify_checkpoint_signature(&cp, &trusting([&signer_key(&cp)]))
        .expect("single-receipt checkpoint signature should verify");
}

#[test]
fn builder_uses_current_checkpoint_schema() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(3);
    let cp = build_checkpoint(1, 1, 3, &batch, &kp).expect("build_checkpoint failed");
    assert_eq!(cp.body.schema, CHECKPOINT_SCHEMA);
    assert!(cp.body.previous_checkpoint_sha256.is_none());
}

#[test]
fn build_checkpoint_with_previous_sets_continuity_hash() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp)
        .expect("first checkpoint build failed");
    let second = build_checkpoint_with_previous(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("second checkpoint build failed");
    let expected_previous_checkpoint_sha256 =
        checkpoint_body_sha256(&first.body).expect("previous digest");

    assert_eq!(
        second.body.previous_checkpoint_sha256.as_deref(),
        Some(expected_previous_checkpoint_sha256.as_str())
    );
    assert!(
        verify_checkpoint_continuity(&first, &second, &trusting([&signer_key(&first)]))
            .expect("continuity verification"),
        "second checkpoint should extend the first"
    );
}

#[test]
fn build_checkpoint_with_chain_frontier_accepts_canonical_successor() -> Result<(), CheckpointError>
{
    let keypair = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &keypair)?;
    let first_leaf = checkpoint_chain_leaf_hash(&first.body)?;
    let frontier = CheckpointChainFrontier::from_leaves(&[first_leaf]);

    let second = build_checkpoint_with_chain_frontier(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &keypair,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &frontier,
    )?;

    validate_checkpoint_predecessor(&first, &second, &trusting([&signer_key(&first)]))?;
    assert!(second.body.chain_root.is_some());
    Ok(())
}

#[test]
fn build_checkpoint_with_chain_frontier_rejects_a_rootless_predecessor(
) -> Result<(), CheckpointError> {
    let keypair = Keypair::generate();
    let detached = build_checkpoint(2, 4, 6, &make_receipt_bytes(3), &keypair)?;
    assert_eq!(detached.body.chain_root, None);
    let frontier = CheckpointChainFrontier::from_leaves(&[
        Hash::zero(),
        checkpoint_chain_leaf_hash(&detached.body)?,
    ]);

    let result = build_checkpoint_with_chain_frontier(
        3,
        7,
        9,
        &make_receipt_bytes(3),
        &keypair,
        Some(
            &validate_checkpoint(&detached, &trusting([&signer_key(&detached)]))
                .expect("verified predecessor"),
        ),
        &frontier,
    );

    assert!(matches!(
        result,
        Err(CheckpointError::Continuity(message))
            if message == "predecessor 2 carries no chain commitment to extend"
    ));
    Ok(())
}

#[test]
fn build_checkpoint_with_chain_frontier_rejects_invalid_predecessor() -> Result<(), CheckpointError>
{
    let keypair = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &keypair)?;
    let first_leaf = checkpoint_chain_leaf_hash(&first.body)?;
    let frontier = CheckpointChainFrontier::from_leaves(&[first_leaf]);

    let mut invalid_signature = first.clone();
    invalid_signature.body.issued_at = invalid_signature.body.issued_at.saturating_add(1);
    assert!(matches!(
        validate_checkpoint(
            &invalid_signature,
            &trusting([&signer_key(&invalid_signature)])
        ),
        Err(CheckpointError::InvalidSignature)
    ));

    let mut invalid_body = first;
    invalid_body.body.tree_size = invalid_body.body.tree_size.saturating_add(1);
    invalid_body.signature = sign_checkpoint_body(&keypair, &invalid_body.body);
    let signed_invalid_body =
        verify_checkpoint_signature(&invalid_body, &trusting([&signer_key(&invalid_body)]))?;
    let result = build_checkpoint_with_chain_frontier(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &keypair,
        Some(&signed_invalid_body),
        &frontier,
    );
    assert!(matches!(
        result,
        Err(CheckpointError::Invalid(message))
            if message.contains("tree_size 4 does not match covered entry count 3")
    ));

    Ok(())
}

#[test]
fn build_checkpoint_with_chain_frontier_rejects_discontinuous_successor(
) -> Result<(), CheckpointError> {
    let keypair = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &keypair)?;
    let first_leaf = checkpoint_chain_leaf_hash(&first.body)?;
    let frontier = CheckpointChainFrontier::from_leaves(&[first_leaf]);

    let result = build_checkpoint_with_chain_frontier(
        3,
        4,
        6,
        &make_receipt_bytes(3),
        &keypair,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &frontier,
    );
    assert!(matches!(
        result,
        Err(CheckpointError::Continuity(message))
            if message.contains("checkpoint_seq 3 does not immediately follow predecessor 1")
    ));

    let result = build_checkpoint_with_chain_frontier(
        2,
        5,
        6,
        &make_receipt_bytes(2),
        &keypair,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &frontier,
    );
    assert!(matches!(
        result,
        Err(CheckpointError::Continuity(message))
            if message.contains(
                "batch_start_seq 5 does not immediately follow predecessor batch_end_seq 3"
            )
    ));

    let result = build_checkpoint_with_chain_frontier(
        2,
        3,
        3,
        &make_receipt_bytes(1),
        &keypair,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &frontier,
    );
    assert!(matches!(
        result,
        Err(CheckpointError::Continuity(message))
            if message.contains(
                "batch_start_seq 3 does not immediately follow predecessor batch_end_seq 3"
            )
    ));

    Ok(())
}

#[test]
fn build_checkpoint_with_chain_frontier_rejects_successor_overflow() -> Result<(), CheckpointError>
{
    let keypair = Keypair::generate();
    let maximum_sequence = build_checkpoint(u64::MAX, 1, 1, &make_receipt_bytes(1), &keypair)?;
    let result = build_checkpoint_with_chain_frontier(
        u64::MAX,
        2,
        2,
        &make_receipt_bytes(1),
        &keypair,
        Some(
            &validate_checkpoint(
                &maximum_sequence,
                &trusting([&signer_key(&maximum_sequence)]),
            )
            .expect("verified predecessor"),
        ),
        &CheckpointChainFrontier::empty(),
    );
    assert!(matches!(
        result,
        Err(CheckpointError::Continuity(message))
            if message.contains("predecessor checkpoint_seq overflowed u64")
    ));

    let maximum_batch = build_checkpoint(1, u64::MAX, u64::MAX, &make_receipt_bytes(1), &keypair)?;
    let maximum_batch_leaf = checkpoint_chain_leaf_hash(&maximum_batch.body)?;
    let frontier = CheckpointChainFrontier::from_leaves(&[maximum_batch_leaf]);
    let result = build_checkpoint_with_chain_frontier(
        2,
        u64::MAX,
        u64::MAX,
        &make_receipt_bytes(1),
        &keypair,
        Some(
            &validate_checkpoint(&maximum_batch, &trusting([&signer_key(&maximum_batch)]))
                .expect("verified predecessor"),
        ),
        &frontier,
    );
    assert!(matches!(
        result,
        Err(CheckpointError::Continuity(message))
            if message.contains("predecessor batch_end_seq overflowed u64")
    ));

    Ok(())
}

#[test]
fn build_checkpoint_transparency_derives_publications_and_witnesses() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build first");
    let second = build_checkpoint_with_previous(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("build second");

    let transparency = validate_checkpoint_transparency(
        &[first.clone(), second.clone()],
        &trusting([&signer_key(&first)]),
    )
    .expect("summary");

    assert_eq!(transparency.publications.len(), 2);
    assert_eq!(transparency.witnesses.len(), 1);
    assert_eq!(transparency.consistency_proofs.len(), 1);
    assert!(transparency.equivocations.is_empty());
    assert_eq!(
        transparency.publications[0].log_id,
        checkpoint_log_id(&first)
    );
    assert_eq!(transparency.publications[0].log_tree_size, 3);
    assert_eq!(transparency.publications[1].entry_start_seq, 4);
    assert_eq!(transparency.publications[1].entry_end_seq, 6);
    assert_eq!(
        transparency.publications[0].checkpoint_sha256,
        checkpoint_body_sha256(&first.body).expect("first digest")
    );
    assert_eq!(transparency.witnesses[0].log_id, checkpoint_log_id(&first));
    assert_eq!(transparency.witnesses[0].checkpoint_seq, 1);
    assert_eq!(transparency.witnesses[0].witness_checkpoint_seq, 2);
    assert_eq!(transparency.consistency_proofs[0].from_log_tree_size, 3);
    assert_eq!(transparency.consistency_proofs[0].to_log_tree_size, 6);
}

#[test]
fn transparency_verifies_each_checkpoint_once_for_a_large_prefix() {
    const CHECKPOINT_COUNT: u64 = 128;

    let keypair = Keypair::generate();
    let mut frontier = CheckpointChainFrontier::empty();
    let mut checkpoints = Vec::<KernelCheckpoint>::with_capacity(CHECKPOINT_COUNT as usize);
    for checkpoint_seq in 1..=CHECKPOINT_COUNT {
        let receipt = format!("receipt-{checkpoint_seq}").into_bytes();
        let checkpoint = build_checkpoint_with_chain_frontier(
            checkpoint_seq,
            checkpoint_seq,
            checkpoint_seq,
            &[receipt],
            &keypair,
            checkpoints
                .last()
                .map(|previous| validate_checkpoint(previous, &trusting([&signer_key(&previous)])))
                .transpose()
                .expect("verified predecessor")
                .as_ref(),
            &frontier,
        )
        .expect("build checkpoint prefix");
        frontier
            .append(checkpoint_chain_leaf_hash(&checkpoint.body).expect("checkpoint chain leaf"));
        checkpoints.push(checkpoint);
    }

    let verifications_before = checkpoint_signature_verification_count_for_test();
    let inspections_before = checkpoint_equivocation_inspection_count_for_test();
    let transparency = validate_checkpoint_transparency(
        &checkpoints,
        &trusting(checkpoints.iter().map(|checkpoint| signer_key(checkpoint))),
    )
    .expect("validate checkpoint prefix");
    let verification_count =
        checkpoint_signature_verification_count_for_test() - verifications_before;
    let inspection_count = checkpoint_equivocation_inspection_count_for_test() - inspections_before;

    assert_eq!(transparency.publications.len(), CHECKPOINT_COUNT as usize);
    assert_eq!(transparency.witnesses.len(), CHECKPOINT_COUNT as usize - 1);
    assert_eq!(
        verification_count, CHECKPOINT_COUNT as usize,
        "transparency validation must verify each checkpoint signature exactly once"
    );
    assert_eq!(
        inspection_count, 0,
        "a clean prefix must not inspect any checkpoint pairs for equivocation"
    );

    let conflicting = build_checkpoint(1, 1, 1, &[b"conflicting-receipt".to_vec()], &keypair)
        .expect("build conflicting checkpoint");
    let inspections_before = checkpoint_equivocation_inspection_count_for_test();
    let conflict_summary = build_checkpoint_transparency(
        &[checkpoints[0].clone(), conflicting],
        &trusting([&signer_key(&checkpoints[0])]),
    )
    .expect("derive conflicting transparency");
    let inspection_count = checkpoint_equivocation_inspection_count_for_test() - inspections_before;
    assert_eq!(inspection_count, 1, "one indexed pair must be inspected");
    assert_eq!(conflict_summary.equivocations.len(), 1);
    assert_eq!(
        conflict_summary.equivocations[0].kind,
        CheckpointEquivocationKind::ConflictingCheckpointSeq
    );

    let duplicate_checkpoints = vec![checkpoints[0].clone(); CHECKPOINT_COUNT as usize];
    let verifications_before = checkpoint_signature_verification_count_for_test();
    let inspections_before = checkpoint_equivocation_inspection_count_for_test();
    let duplicate_summary = build_checkpoint_transparency(
        &duplicate_checkpoints,
        &trusting(
            duplicate_checkpoints
                .iter()
                .map(|checkpoint| signer_key(checkpoint)),
        ),
    )
    .expect("derive duplicate checkpoint transparency");
    let verification_count =
        checkpoint_signature_verification_count_for_test() - verifications_before;
    let inspection_count = checkpoint_equivocation_inspection_count_for_test() - inspections_before;
    assert_eq!(
        duplicate_summary.publications.len(),
        CHECKPOINT_COUNT as usize
    );
    assert!(duplicate_summary.equivocations.is_empty());
    assert_eq!(verification_count, CHECKPOINT_COUNT as usize);
    assert_eq!(
        inspection_count, 0,
        "identical bodies must not create quadratic candidate scans"
    );
}

#[test]
fn validate_checkpoint_transparency_rejects_duplicate_signed_checkpoints() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 2, &make_receipt_bytes(2), &kp).expect("build first");
    let second = build_checkpoint_with_previous(
        2,
        3,
        4,
        &make_receipt_bytes(2),
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("build second");

    let error = validate_checkpoint_transparency(
        &[first.clone(), first.clone(), second],
        &trusting([&signer_key(&first)]),
    )
    .expect_err("duplicate signed checkpoints must fail closed");
    assert!(
        error
            .to_string()
            .contains("duplicate checkpoint sequence 1"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_transparency_requires_the_first_receipt_prefix() {
    let keypair = Keypair::generate();
    let checkpoint = build_checkpoint(1, 5, 5, &make_receipt_bytes(1), &keypair)
        .expect("build signed late-starting checkpoint");
    validate_checkpoint(&checkpoint, &trusting([&signer_key(&checkpoint)]))
        .expect("single-checkpoint integrity remains valid");

    let error = validate_checkpoint_transparency(
        core::slice::from_ref(&checkpoint),
        &trusting([&signer_key(&checkpoint)]),
    )
    .expect_err("transparency must reject a prefix that starts after receipt one");
    assert!(
        error
            .to_string()
            .contains("checkpoint 1 must start at receipt 1, got 5"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_rejects_zero_time_and_malformed_predecessor_digest() {
    let keypair = Keypair::generate();
    let checkpoint = build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &keypair)
        .expect("build signed checkpoint");

    let mut zero_time = checkpoint.clone();
    zero_time.body.issued_at = 0;
    let error = validate_checkpoint(&zero_time, &trusting([&signer_key(&zero_time)]))
        .expect_err("zero issued_at must fail closed");
    assert!(error
        .to_string()
        .contains("issued_at must be greater than zero"));

    let mut malformed_predecessor = checkpoint;
    malformed_predecessor.body.previous_checkpoint_sha256 = Some("not-a-digest".to_string());
    let error = validate_checkpoint(
        &malformed_predecessor,
        &trusting([&signer_key(&malformed_predecessor)]),
    )
    .expect_err("malformed predecessor digest must fail closed");
    assert!(error
        .to_string()
        .contains("must be 64 lowercase hex characters"));
}

#[test]
fn checkpoint_body_rejects_explicit_null_options_at_deserialization() {
    let keypair = Keypair::generate();
    let checkpoint = build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &keypair)
        .expect("build signed checkpoint");

    for field in ["previous_checkpoint_sha256", "chain_root"] {
        let mut document =
            serde_json::to_value(&checkpoint).expect("serialize signed checkpoint fixture");
        document["body"][field] = serde_json::Value::Null;
        let error = serde_json::from_value::<KernelCheckpoint>(document)
            .expect_err("explicit null checkpoint options must fail closed");
        assert!(
            error.to_string().contains("explicit null is not permitted"),
            "unexpected {field} error: {error}"
        );
    }
}

#[test]
fn build_trust_anchored_checkpoint_publication_records_binding() {
    let kp = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build checkpoint");
    let publication = build_trust_anchored_checkpoint_publication(
        &checkpoint,
        CheckpointPublicationTrustAnchorBinding {
            publication_identity: chio_core_types::receipt::checkpoint::CheckpointPublicationIdentity::new(
                chio_core_types::receipt::checkpoint::CheckpointPublicationIdentityKind::TransparencyService,
                "transparency.example/checkpoints/1",
            ),
            trust_anchor_identity: chio_core_types::receipt::checkpoint::CheckpointTrustAnchorIdentity::new(
                chio_core_types::receipt::checkpoint::CheckpointTrustAnchorIdentityKind::Did,
                "did:chio:operator-root",
            ),
            trust_anchor_ref: "chio_checkpoint_witness_chain".to_string(),
            signer_cert_ref: "did:web:chio.example#checkpoint-signer".to_string(),
            publication_profile_version: "phase4-preview.v1".to_string(),
        }, &trusting([&signer_key(&checkpoint)]),
    )
    .expect("build trust-anchored publication");

    assert_eq!(
        publication
            .trust_anchor_binding
            .as_ref()
            .expect("binding")
            .trust_anchor_ref,
        "chio_checkpoint_witness_chain"
    );
    assert_eq!(
        publication
            .trust_anchor_binding
            .as_ref()
            .expect("binding")
            .publication_identity
            .identity,
        "transparency.example/checkpoints/1"
    );
    assert_eq!(publication.log_id, checkpoint_log_id(&checkpoint));
}

#[test]
fn verify_checkpoint_transparency_records_rejects_duplicate_publication_coverage() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 2, &make_receipt_bytes(2), &kp).expect("first checkpoint");
    let second = build_checkpoint_with_previous(
        2,
        3,
        4,
        &make_receipt_bytes(2),
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("second checkpoint");
    let derived = validate_checkpoint_transparency(
        &[first.clone(), second.clone()],
        &trusting([&signer_key(&first)]),
    )
    .expect("transparency");
    let supplied = CheckpointTransparencySummary {
        publications: vec![
            derived.publications[0].clone(),
            derived.publications[0].clone(),
        ],
        witnesses: derived.witnesses.clone(),
        consistency_proofs: derived.consistency_proofs.clone(),
        equivocations: derived.equivocations.clone(),
    };

    let error = verify_checkpoint_transparency_records(
        &[first.clone(), second],
        &supplied,
        &trusting([&signer_key(&first)]),
    )
    .expect_err("duplicate publication coverage should fail");
    assert!(
        error
            .to_string()
            .contains("duplicate checkpoint publication record"),
        "unexpected error: {error}"
    );
}

#[test]
fn build_trust_anchored_checkpoint_publication_rejects_invalid_binding() {
    let kp = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build checkpoint");
    let error = build_trust_anchored_checkpoint_publication(
        &checkpoint,
        CheckpointPublicationTrustAnchorBinding {
            publication_identity: chio_core_types::receipt::checkpoint::CheckpointPublicationIdentity::new(
                chio_core_types::receipt::checkpoint::CheckpointPublicationIdentityKind::TransparencyService,
                "",
            ),
            trust_anchor_identity: chio_core_types::receipt::checkpoint::CheckpointTrustAnchorIdentity::new(
                chio_core_types::receipt::checkpoint::CheckpointTrustAnchorIdentityKind::Did,
                "did:chio:operator-root",
            ),
            trust_anchor_ref: "chio_checkpoint_witness_chain".to_string(),
            signer_cert_ref: "".to_string(),
            publication_profile_version: "phase4-preview.v1".to_string(),
        }, &trusting([&signer_key(&checkpoint)]),
    )
    .expect_err("blank signer certificate ref must be rejected");
    assert!(error.to_string().contains("publication_identity.identity"));
}

#[test]
fn trust_anchor_binding_validation_precedes_checkpoint_validation() {
    let keypair = Keypair::generate();
    let mut checkpoint =
        build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &keypair).expect("build checkpoint");
    checkpoint.body.issued_at = checkpoint.body.issued_at.saturating_add(1);

    let error = build_trust_anchored_checkpoint_publication(
        &checkpoint,
        CheckpointPublicationTrustAnchorBinding {
            publication_identity:
                chio_core_types::receipt::checkpoint::CheckpointPublicationIdentity::new(
                    chio_core_types::receipt::checkpoint::CheckpointPublicationIdentityKind::TransparencyService,
                    "",
                ),
            trust_anchor_identity:
                chio_core_types::receipt::checkpoint::CheckpointTrustAnchorIdentity::new(
                    chio_core_types::receipt::checkpoint::CheckpointTrustAnchorIdentityKind::Did,
                    "did:chio:operator-root",
                ),
            trust_anchor_ref: "chio_checkpoint_witness_chain".to_string(),
            signer_cert_ref: "".to_string(),
            publication_profile_version: "phase4-preview.v1".to_string(),
        }, &trusting([&signer_key(&checkpoint)]),
    )
    .expect_err("invalid binding must be rejected before the checkpoint");
    assert!(error.to_string().contains("publication_identity.identity"));
}

#[test]
fn build_trust_anchored_checkpoint_publication_rejects_mismatched_local_log_identity() {
    let kp = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build checkpoint");
    let error = build_trust_anchored_checkpoint_publication(
        &checkpoint,
        CheckpointPublicationTrustAnchorBinding {
            publication_identity:
                chio_core_types::receipt::checkpoint::CheckpointPublicationIdentity::new(
                    chio_core_types::receipt::checkpoint::CheckpointPublicationIdentityKind::LocalLog,
                    "local-log-not-the-real-one",
                ),
            trust_anchor_identity:
                chio_core_types::receipt::checkpoint::CheckpointTrustAnchorIdentity::new(
                    chio_core_types::receipt::checkpoint::CheckpointTrustAnchorIdentityKind::OperatorRoot,
                    "chio-operator-root",
                ),
            trust_anchor_ref: "chio_checkpoint_witness_chain".to_string(),
            signer_cert_ref: "did:web:chio.example#checkpoint-signer".to_string(),
            publication_profile_version: "phase4-preview.v1".to_string(),
        },
        &trusting([&signer_key(&checkpoint)]),
    )
    .expect_err("mismatched local log identity must be rejected");
    assert!(error.to_string().contains("does not match log_id"));
}

#[test]
fn detect_checkpoint_equivocation_reports_conflicting_sequence() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 2, &[b"one".to_vec(), b"two".to_vec()], &kp)
        .expect("first checkpoint");
    let conflicting = build_checkpoint(1, 1, 2, &[b"one".to_vec(), b"changed".to_vec()], &kp)
        .expect("conflicting checkpoint");

    let equivocation =
        detect_checkpoint_equivocation(&first, &conflicting, &trusting([&signer_key(&first)]))
            .expect("equivocation detection")
            .expect("expected conflict");
    assert_eq!(
        equivocation.kind,
        CheckpointEquivocationKind::ConflictingCheckpointSeq
    );
    assert_eq!(equivocation.first_checkpoint_seq, 1);
    assert_eq!(equivocation.second_checkpoint_seq, 1);
}

fn pairwise_checkpoint_equivocations(
    checkpoints: &[KernelCheckpoint],
) -> Vec<CheckpointEquivocation> {
    let mut equivocations = Vec::new();
    for (position, checkpoint) in checkpoints.iter().enumerate() {
        for conflicting in checkpoints.iter().skip(position + 1) {
            if let Some(equivocation) = detect_checkpoint_equivocation(
                checkpoint,
                conflicting,
                &trusting([&signer_key(&checkpoint)]),
            )
            .expect("pairwise equivocation detection")
            {
                equivocations.push(equivocation);
            }
        }
    }
    equivocations.sort();
    equivocations.dedup();
    equivocations
}

#[test]
fn indexed_equivocation_matches_pairwise_orientation_and_priority() {
    let keypair = Keypair::generate();
    let with_predecessor = |mut checkpoint: KernelCheckpoint, digest: &str| {
        checkpoint.body.previous_checkpoint_sha256 = Some(digest.repeat(32));
        checkpoint.signature = sign_checkpoint_body(&keypair, &checkpoint.body);
        checkpoint
    };

    let sequence_first = with_predecessor(
        build_checkpoint(2, 1, 1, &[b"sequence-first".to_vec()], &keypair)
            .expect("build first sequence checkpoint"),
        "11",
    );
    let sequence_second = with_predecessor(
        build_checkpoint(2, 1, 1, &[b"sequence-second".to_vec()], &keypair)
            .expect("build second sequence checkpoint"),
        "22",
    );
    let tree_size_first = build_checkpoint(
        2,
        1,
        2,
        &[b"tree-first-a".to_vec(), b"tree-first-b".to_vec()],
        &keypair,
    )
    .expect("build first tree-size checkpoint");
    let tree_size_second = build_checkpoint(
        3,
        1,
        2,
        &[b"tree-second-a".to_vec(), b"tree-second-b".to_vec()],
        &keypair,
    )
    .expect("build second tree-size checkpoint");
    let predecessor_first = with_predecessor(
        build_checkpoint(2, 1, 1, &[b"predecessor-first".to_vec()], &keypair)
            .expect("build first predecessor checkpoint"),
        "33",
    );
    let predecessor_second = with_predecessor(
        build_checkpoint(3, 2, 2, &[b"predecessor-second".to_vec()], &keypair)
            .expect("build second predecessor checkpoint"),
        "33",
    );
    let overlap_first = with_predecessor(
        build_checkpoint(4, 3, 3, &[b"overlap-first".to_vec()], &keypair)
            .expect("build first overlap checkpoint"),
        "44",
    );
    let overlap_second = with_predecessor(
        build_checkpoint(4, 3, 3, &[b"overlap-second".to_vec()], &keypair)
            .expect("build second overlap checkpoint"),
        "44",
    );

    for (checkpoints, expected_kind) in [
        (
            vec![sequence_first.clone(), sequence_second.clone()],
            CheckpointEquivocationKind::ConflictingCheckpointSeq,
        ),
        (
            vec![tree_size_first, tree_size_second],
            CheckpointEquivocationKind::ConflictingLogTreeSize,
        ),
        (
            vec![predecessor_first, predecessor_second],
            CheckpointEquivocationKind::ConflictingPredecessorWitness,
        ),
        (
            vec![overlap_first, overlap_second],
            CheckpointEquivocationKind::ConflictingCheckpointSeq,
        ),
        (
            vec![
                sequence_first.clone(),
                sequence_second.clone(),
                sequence_first.clone(),
            ],
            CheckpointEquivocationKind::ConflictingCheckpointSeq,
        ),
        (
            vec![sequence_second.clone(), sequence_first, sequence_second],
            CheckpointEquivocationKind::ConflictingCheckpointSeq,
        ),
    ] {
        let expected = pairwise_checkpoint_equivocations(&checkpoints);
        let actual = build_checkpoint_transparency(
            &checkpoints,
            &trusting(checkpoints.iter().map(|checkpoint| signer_key(checkpoint))),
        )
        .expect("indexed transparency")
        .equivocations;
        assert_eq!(actual, expected);
        assert!(actual
            .iter()
            .all(|equivocation| equivocation.kind == expected_kind));
    }
}

#[test]
fn checkpoint_rejects_same_log_same_tree_size_fork() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("first");
    let second = build_checkpoint_with_previous(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("second");
    let fork = build_checkpoint_with_previous(
        9,
        1,
        6,
        &[
            b"fork-one".to_vec(),
            b"fork-two".to_vec(),
            b"fork-three".to_vec(),
            b"fork-four".to_vec(),
            b"fork-five".to_vec(),
            b"fork-six".to_vec(),
        ],
        &kp,
        None,
        &[],
    )
    .expect("fork");

    let error = validate_checkpoint_transparency(
        &[first.clone(), second, fork],
        &trusting([&signer_key(&first)]),
    )
    .expect_err("same-log same-tree-size fork should fail");
    assert!(
        error.to_string().contains("cumulative tree size 6"),
        "unexpected error: {error}"
    );
}

#[path = "tests/consistency.rs"]
mod consistency;

#[test]
fn validate_checkpoint_predecessor_rejects_chain_commitment_downgrade() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("first");
    let mut second = build_checkpoint_with_previous(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("second");
    second.body.chain_root = None;
    second.signature = sign_checkpoint_body(&kp, &second.body);

    let error = validate_checkpoint_predecessor(&first, &second, &trusting([&signer_key(&first)]))
        .expect_err("downgrade should fail");
    assert!(
        error
            .to_string()
            .contains("does not extend a chain commitment from its predecessor"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_rejects_first_checkpoint_chain_root_mismatch() {
    let kp = Keypair::generate();
    let mut checkpoint =
        build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build failed");
    checkpoint.body.chain_root = Some(Hash::zero());
    checkpoint.signature = sign_checkpoint_body(&kp, &checkpoint.body);

    let error = validate_checkpoint(&checkpoint, &trusting([&signer_key(&checkpoint)]))
        .expect_err("checkpoint should be invalid");
    assert!(
        error
            .to_string()
            .contains("does not commit its own chain leaf"),
        "unexpected error: {error}"
    );
}

#[test]
fn checkpoint_body_rejects_unknown_fields() {
    let kp = Keypair::generate();
    let checkpoint = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build failed");
    let mut body_value = serde_json::to_value(&checkpoint.body).expect("serialize checkpoint body");
    body_value["smuggled_field"] = serde_json::json!("payload");

    let error = serde_json::from_value::<KernelCheckpointBody>(body_value)
        .expect_err("unknown body field should be rejected");
    assert!(
        error.to_string().contains("smuggled_field"),
        "unexpected error: {error}"
    );

    let mut checkpoint_value = serde_json::to_value(&checkpoint).expect("serialize checkpoint");
    checkpoint_value["extra"] = serde_json::json!(1);
    let error = serde_json::from_value::<KernelCheckpoint>(checkpoint_value)
        .expect_err("unknown top-level field should be rejected");
    assert!(
        error.to_string().contains("extra"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_rejects_a_first_checkpoint_without_chain_root() {
    let kp = Keypair::generate();
    let mut checkpoint =
        build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build failed");
    checkpoint.body.chain_root = None;
    checkpoint.signature = sign_checkpoint_body(&kp, &checkpoint.body);

    let error = validate_checkpoint(&checkpoint, &trusting([&signer_key(&checkpoint)]))
        .expect_err("checkpoint 1 needs its chain root");
    assert_eq!(
        error.to_string(),
        "invalid checkpoint: checkpoint 1 must carry chain_root"
    );
}

#[test]
fn validate_checkpoint_rejects_retired_statement_schema() {
    let kp = Keypair::generate();
    let mut checkpoint =
        build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build failed");
    checkpoint.body.schema = "chio.checkpoint_statement.v2".to_string();
    checkpoint.signature = sign_checkpoint_body(&kp, &checkpoint.body);

    let error = validate_checkpoint(&checkpoint, &trusting([&signer_key(&checkpoint)]))
        .expect_err("retired schema must be refused");
    assert_eq!(
        error.to_string(),
        "invalid checkpoint: unsupported checkpoint schema chio.checkpoint_statement.v2"
    );
}

#[test]
fn inclusion_proof_verifies_for_leaf_n() {
    let batch = make_receipt_bytes(10);
    let tree = MerkleTree::from_leaves(&batch).expect("tree build failed");
    let root = tree.root();
    let proof = build_inclusion_proof(&tree, 5, 1, 6).expect("proof failed");
    assert!(
        proof.verify(&batch[5], &root),
        "inclusion proof should verify"
    );
}

#[test]
fn inclusion_proof_tampered_bytes_fail() {
    let batch = make_receipt_bytes(10);
    let tree = MerkleTree::from_leaves(&batch).expect("tree build failed");
    let root = tree.root();
    let proof = build_inclusion_proof(&tree, 5, 1, 6).expect("proof failed");
    assert!(
        !proof.verify(b"tampered bytes that are not in the tree", &root),
        "tampered bytes should not verify"
    );
}

#[test]
fn inclusion_proof_all_100_leaves_verify() {
    let batch = make_receipt_bytes(100);
    let tree = MerkleTree::from_leaves(&batch).expect("tree build failed");
    let root = tree.root();
    for (i, leaf) in batch.iter().enumerate().take(100) {
        let proof = build_inclusion_proof(&tree, i, 1, i as u64 + 1).expect("proof failed");
        assert!(proof.verify(leaf, &root), "leaf {i} inclusion proof failed");
    }
}

#[test]
fn checkpoint_body_schema_field() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(5);
    let cp = build_checkpoint(7, 101, 105, &batch, &kp).expect("build failed");
    let json = serde_json::to_string(&cp.body).expect("serialize failed");
    assert!(
        json.contains(CHECKPOINT_SCHEMA),
        "JSON should contain schema string"
    );
}

#[test]
fn checkpoint_schema_support_is_exactly_the_current_schema() {
    assert!(is_supported_checkpoint_schema(CHECKPOINT_SCHEMA));
    assert!(!is_supported_checkpoint_schema(
        "chio.checkpoint_statement.v2"
    ));
}

#[test]
fn kernel_checkpoint_serde_roundtrip() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(5);
    let cp = build_checkpoint(1, 1, 5, &batch, &kp).expect("build failed");
    let json = serde_json::to_string(&cp).expect("serialize failed");
    let restored: KernelCheckpoint = serde_json::from_str(&json).expect("deserialize failed");
    assert_eq!(cp.body.checkpoint_seq, restored.body.checkpoint_seq);
    assert_eq!(cp.body.tree_size, restored.body.tree_size);
    assert_eq!(cp.signature.to_text(), restored.signature.to_text());
    // Verify signature still works after roundtrip.
    verify_checkpoint_signature(&restored, &trusting([&signer_key(&restored)]))
        .expect("roundtripped checkpoint signature should verify");
}

#[test]
fn validate_checkpoint_rejects_zero_checkpoint_seq() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(3);
    let mut checkpoint = build_checkpoint(1, 1, 3, &batch, &kp).expect("build failed");
    checkpoint.body.checkpoint_seq = 0;

    let error = validate_checkpoint(&checkpoint, &trusting([&signer_key(&checkpoint)]))
        .expect_err("checkpoint should be invalid");
    assert!(
        error
            .to_string()
            .contains("checkpoint_seq must be greater than zero"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_rejects_tampered_signature() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(3);
    let mut checkpoint = build_checkpoint(1, 1, 3, &batch, &kp).expect("build failed");
    checkpoint.body.issued_at = checkpoint.body.issued_at.saturating_add(1);

    let error = validate_checkpoint(&checkpoint, &trusting([&signer_key(&checkpoint)]))
        .expect_err("checkpoint should be invalid");
    assert!(
        matches!(error, CheckpointError::InvalidSignature),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_rejects_tree_size_that_does_not_match_entry_range() {
    let kp = Keypair::generate();
    let batch = make_receipt_bytes(3);
    let mut checkpoint = build_checkpoint(1, 1, 3, &batch, &kp).expect("build failed");
    checkpoint.body.tree_size = 2;
    checkpoint.signature = sign_checkpoint_body(&kp, &checkpoint.body);

    let error = validate_checkpoint(&checkpoint, &trusting([&signer_key(&checkpoint)]))
        .expect_err("checkpoint should be invalid");
    assert!(
        error
            .to_string()
            .contains("tree_size 2 does not match covered entry count 3"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_predecessor_accepts_contiguous_batches() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build failed");
    let second = build_checkpoint_with_previous(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("build failed");

    validate_checkpoint_predecessor(&first, &second, &trusting([&signer_key(&first)]))
        .expect("continuity should hold");
}

#[test]
fn validate_checkpoint_predecessor_rejects_batch_gap() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build failed");
    let mut second = build_checkpoint(2, 5, 6, &make_receipt_bytes(2), &kp).expect("build failed");
    second.body.previous_checkpoint_sha256 =
        Some(checkpoint_body_sha256(&first.body).expect("predecessor digest"));
    second.signature = sign_checkpoint_body(&kp, &second.body);

    let error = validate_checkpoint_predecessor(&first, &second, &trusting([&signer_key(&first)]))
        .expect_err("continuity should fail");
    assert!(
        error.to_string().contains("does not immediately follow"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_predecessor_rejects_wrong_predecessor_digest() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build failed");
    let mut second = build_checkpoint_with_previous(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("build failed");
    second.body.previous_checkpoint_sha256 = Some("00".repeat(32));
    second.signature = sign_checkpoint_body(&kp, &second.body);

    let error = validate_checkpoint_predecessor(&first, &second, &trusting([&signer_key(&first)]))
        .expect_err("continuity should fail");
    assert!(
        error
            .to_string()
            .contains("does not match predecessor digest"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_predecessor_rejects_missing_predecessor_digest() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &kp).expect("build failed");
    let second = build_checkpoint(2, 4, 6, &make_receipt_bytes(3), &kp).expect("build failed");

    let error = validate_checkpoint_predecessor(&first, &second, &trusting([&signer_key(&first)]))
        .expect_err("continuity should fail");
    assert!(
        error.to_string().contains("missing predecessor digest"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_transparency_rejects_predecessor_fork() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 2, &[b"one".to_vec(), b"two".to_vec()], &kp)
        .expect("first checkpoint");
    let second = build_checkpoint_with_previous(
        2,
        3,
        4,
        &[b"three".to_vec(), b"four".to_vec()],
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("second checkpoint");
    let mut fork = build_checkpoint_with_previous(
        3,
        5,
        6,
        &[b"five".to_vec(), b"six".to_vec()],
        &kp,
        Some(
            &validate_checkpoint(&second, &trusting([&signer_key(&second)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first, &second]),
    )
    .expect("fork checkpoint");
    fork.body.previous_checkpoint_sha256 =
        Some(checkpoint_body_sha256(&first.body).expect("first checkpoint digest"));
    fork.signature = sign_checkpoint_body(&kp, &fork.body);

    let error = validate_checkpoint_transparency(
        &[first.clone(), second, fork],
        &trusting([&signer_key(&first)]),
    )
    .expect_err("forked checkpoint set should fail");
    assert!(
        error
            .to_string()
            .contains("checkpoint equivocation detected"),
        "unexpected error: {error}"
    );
}

#[test]
fn validate_checkpoint_transparency_rejects_truncated_predecessor_chain() {
    let kp = Keypair::generate();
    let first = build_checkpoint(1, 1, 2, &[b"one".to_vec(), b"two".to_vec()], &kp)
        .expect("first checkpoint");
    let second = build_checkpoint_with_previous(
        2,
        3,
        4,
        &[b"three".to_vec(), b"four".to_vec()],
        &kp,
        Some(
            &validate_checkpoint(&first, &trusting([&signer_key(&first)]))
                .expect("verified predecessor"),
        ),
        &chain_leaves(&[&first]),
    )
    .expect("second checkpoint");

    let error = validate_checkpoint_transparency(
        core::slice::from_ref(&second),
        &trusting([&signer_key(&second)]),
    )
    .expect_err("a checkpoint set with an unresolved predecessor must fail closed");
    assert!(
        error.to_string().contains("unresolved predecessor"),
        "unexpected error: {error}"
    );
}

/// The frontier must agree with a full tree build at every size, otherwise a
/// writer that extends incrementally would sign a different chain commitment
/// than a verifier that rebuilds from leaves.
#[test]
fn chain_frontier_root_matches_a_full_tree_build_at_every_size() {
    let leaves: Vec<Hash> = (0..200u32)
        .map(|i| leaf_hash(format!("chain-leaf-{i}").as_bytes()))
        .collect();

    let mut frontier = CheckpointChainFrontier::empty();
    assert_eq!(frontier.root(), None);
    assert_eq!(frontier.leaf_count(), 0);

    for size in 1..=leaves.len() {
        frontier.append(leaves[size - 1]);
        assert_eq!(frontier.leaf_count(), size as u64, "size {size}");
        assert_eq!(
            frontier.root(),
            Some(checkpoint_chain_root(&leaves[..size]).expect("full build")),
            "frontier root diverges from the full build at size {size}"
        );
        assert_eq!(
            frontier,
            CheckpointChainFrontier::from_leaves(&leaves[..size]),
            "incremental and rebuilt frontiers diverge at size {size}"
        );
    }
}

/// The per-checkpoint path must not rehash the whole chain: the frontier keeps
/// at most one subtree per set bit of the leaf count.
#[test]
fn chain_frontier_stays_logarithmic() {
    let mut frontier = CheckpointChainFrontier::empty();
    for i in 0..4096u32 {
        frontier.append(leaf_hash(format!("chain-leaf-{i}").as_bytes()));
    }
    assert_eq!(frontier.leaf_count(), 4096);
    assert_eq!(
        frontier.subtree_count_for_test(),
        (4096u64).count_ones() as usize,
        "a power-of-two chain collapses to a single perfect subtree"
    );

    frontier.append(leaf_hash(b"one-more"));
    assert_eq!(
        frontier.subtree_count_for_test(),
        (4097u64).count_ones() as usize
    );
}

/// A signer that counts identity reads and signatures, so a refusal can be
/// shown to happen before either.
struct CountingSigner {
    inner: Keypair,
    key_reads: Arc<core::sync::atomic::AtomicUsize>,
    signatures: Arc<core::sync::atomic::AtomicUsize>,
}

impl chio_core_types::crypto::Signer for CountingSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        self.key_reads
            .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        Ok(self.inner.public_key())
    }

    fn sign(
        &self,
        message: chio_core_types::crypto::SigningMessage<'_>,
    ) -> chio_core_types::Result<chio_core_types::crypto::SigningOutcome> {
        self.signatures
            .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        chio_core_types::crypto::Signer::sign(&self.inner, message)
    }
}

#[test]
fn checkpoint_signer_with_a_non_checkpoint_role_is_refused() {
    for role in [
        AuthorityRole::Receipt,
        AuthorityRole::Capability,
        AuthorityRole::Dispatch,
        AuthorityRole::Revocation,
        AuthorityRole::KeyLogOperator,
    ] {
        let key_reads = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let signatures = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let role_signer = RoleSigner::new(
            role,
            Arc::new(CountingSigner {
                inner: Keypair::generate(),
                key_reads: Arc::clone(&key_reads),
                signatures: Arc::clone(&signatures),
            }),
        );
        assert!(
            matches!(
                CheckpointSigner::new(&role_signer),
                Err(CheckpointError::RoleMismatch { role: refused }) if refused == role
            ),
            "{role}"
        );
        assert_eq!(
            key_reads.load(core::sync::atomic::Ordering::SeqCst),
            0,
            "{role}: refused before any key read"
        );
        assert_eq!(
            signatures.load(core::sync::atomic::Ordering::SeqCst),
            0,
            "{role}: refused before any signature"
        );
    }

    let keypair = Keypair::generate();
    let role_signer = checkpoint_role(&keypair);
    let signer = CheckpointSigner::new(&role_signer).expect("checkpoint role is accepted");
    assert_eq!(
        signer.public_key().expect("signer key").id(),
        keypair.public_key().id()
    );
}

#[test]
fn checkpoint_signed_by_a_receipt_role_key_is_untrusted() {
    let keypair = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &keypair).expect("checkpoint");
    let receipt_only = PinnedRoleKeys::pinned(AuthorityRole::Receipt, [keypair.public_key()])
        .with(AuthorityRole::Capability, [keypair.public_key()]);

    assert!(matches!(
        verify_checkpoint_signature(&checkpoint, &receipt_only),
        Err(CheckpointError::UntrustedSigner)
    ));
    assert!(matches!(
        validate_checkpoint(&checkpoint, &receipt_only),
        Err(CheckpointError::UntrustedSigner)
    ));
    assert!(matches!(
        build_checkpoint_publication(&checkpoint, &receipt_only),
        Err(CheckpointError::UntrustedSigner)
    ));
}

#[test]
fn checkpoint_signer_absent_from_the_resolver_is_untrusted() {
    let keypair = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &keypair).expect("checkpoint");
    let stranger = Keypair::generate().public_key();

    for keys in [PinnedRoleKeys::empty(), trusting([&stranger])] {
        assert!(matches!(
            verify_checkpoint_signature(&checkpoint, &keys),
            Err(CheckpointError::UntrustedSigner)
        ));
        assert!(matches!(
            build_checkpoint_transparency(core::slice::from_ref(&checkpoint), &keys),
            Err(CheckpointError::UntrustedSigner)
        ));
    }
}

struct CheckpointLookup {
    expected_id: KeyId,
    answer: PublicKey,
    calls: core::cell::Cell<u32>,
}

impl KeyResolver for CheckpointLookup {
    fn resolve(&self, id: &KeyId) -> Option<PublicKey> {
        assert_eq!(*id, self.expected_id);
        self.calls.set(self.calls.get() + 1);
        Some(self.answer.clone())
    }
}

impl RoleKeyResolver for CheckpointLookup {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        assert_eq!(role, AuthorityRole::Checkpoint);
        KeyResolver::resolve(self, id)
    }
}

#[test]
fn checkpoint_rejects_a_resolver_returning_another_signer() {
    let issuer = Keypair::generate();
    let other = Keypair::generate();
    let mut checkpoint =
        build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &issuer).expect("checkpoint");
    let lookup = CheckpointLookup {
        expected_id: issuer.public_key().id(),
        answer: other.public_key(),
        calls: core::cell::Cell::new(0),
    };

    // The carried key verifies the first signature. The substituted
    // resolver key verifies the second. Neither may bypass the id check.
    for signer in [&issuer, &other] {
        checkpoint.signature = sign_checkpoint_body(signer, &checkpoint.body);
        assert!(matches!(
            validate_checkpoint(&checkpoint, &lookup),
            Err(CheckpointError::UntrustedSigner)
        ));
        assert_eq!(lookup.calls.replace(0), 1);
        assert!(matches!(
            verify_checkpoint_integrity(&checkpoint, &lookup),
            Err(CheckpointError::UntrustedSigner)
        ));
        assert_eq!(lookup.calls.replace(0), 1);
    }
}

#[test]
fn checkpoint_statement_refusal_precedes_role_and_integrity_lookups() {
    let issuer = Keypair::generate();
    let mut checkpoint =
        build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &issuer).expect("checkpoint");
    let lookup = CheckpointLookup {
        expected_id: issuer.public_key().id(),
        answer: issuer.public_key(),
        calls: core::cell::Cell::new(0),
    };
    validate_checkpoint(&checkpoint, &lookup).expect("trusted checkpoint");
    assert_eq!(lookup.calls.replace(0), 1);
    verify_checkpoint_integrity(&checkpoint, &lookup).expect("intact checkpoint");
    assert_eq!(lookup.calls.replace(0), 1);

    checkpoint.body.checkpoint_seq = 0;
    checkpoint.signature = sign_checkpoint_body(&issuer, &checkpoint.body);
    assert!(matches!(
        validate_checkpoint(&checkpoint, &lookup),
        Err(CheckpointError::Invalid(_))
    ));
    assert!(matches!(
        verify_checkpoint_integrity(&checkpoint, &lookup),
        Err(CheckpointError::Invalid(_))
    ));
    assert_eq!(lookup.calls.get(), 0);
}

#[test]
fn checkpoint_carrying_a_trusted_key_but_signed_by_another_key_fails_signature() {
    let trusted = Keypair::generate();
    let attacker = Keypair::generate();
    let mut checkpoint =
        build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &attacker).expect("checkpoint");
    checkpoint.body.signer = trusted.public_key().id();
    checkpoint.signature = sign_checkpoint_body(&attacker, &checkpoint.body);

    assert!(matches!(
        verify_checkpoint_signature(&checkpoint, &trusting([&trusted.public_key()])),
        Err(CheckpointError::InvalidSignature)
    ));
}

#[test]
fn checkpoint_log_id_is_the_signer_key_id() {
    let keypair = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &keypair).expect("checkpoint");
    let log_id = checkpoint_log_id(&checkpoint);

    assert_eq!(
        log_id,
        format!("local-log-{}", keypair.public_key().id().to_hex())
    );
    assert_eq!(log_id.len(), "local-log-".len() + 64);

    let other = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &Keypair::generate())
        .expect("other checkpoint");
    assert_ne!(checkpoint_log_id(&other), log_id);
}

#[test]
fn checkpoint_body_digest_is_domain_separated() {
    let keypair = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 2, &make_receipt_bytes(2), &keypair).expect("checkpoint");
    let canonical = canonical_json_bytes(&checkpoint.body).expect("canonical body");

    // Recomputed from the literal domain string, not the crate constant.
    let mut preimage = b"chio.checkpoint-body-digest.v1\0".to_vec();
    preimage.extend_from_slice(&canonical);
    let expected = chio_core_types::hashing::sha256_hex(&preimage);

    assert_eq!(
        CHECKPOINT_BODY_DIGEST_DOMAIN,
        b"chio.checkpoint-body-digest.v1\0"
    );
    assert_eq!(
        checkpoint_body_sha256(&checkpoint.body).expect("digest"),
        expected
    );
    assert_ne!(expected, chio_core_types::hashing::sha256_hex(&canonical));
}

#[test]
fn checkpoint_chain_leaf_is_domain_separated() {
    let keypair = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 2, &make_receipt_bytes(2), &keypair).expect("checkpoint");
    let leaf_json = canonical_json_bytes(&CheckpointChainLeaf {
        checkpoint_seq: checkpoint.body.checkpoint_seq,
        batch_start_seq: checkpoint.body.batch_start_seq,
        batch_end_seq: checkpoint.body.batch_end_seq,
        merkle_root: checkpoint.body.merkle_root,
    })
    .expect("canonical leaf");

    // RFC 6962 leaf: SHA-256(0x00 || domain || canonical leaf JSON), with the
    // domain written out literally.
    let mut preimage = vec![0x00];
    preimage.extend_from_slice(b"chio.checkpoint-chain-leaf.v1\0");
    preimage.extend_from_slice(&leaf_json);
    let expected = chio_core_types::hashing::sha256(&preimage);

    assert_eq!(
        CHECKPOINT_CHAIN_LEAF_DOMAIN,
        b"chio.checkpoint-chain-leaf.v1\0"
    );
    assert_eq!(
        checkpoint_chain_leaf_hash(&checkpoint.body).expect("chain leaf"),
        expected
    );
    assert_ne!(expected, leaf_hash(&leaf_json));
}

#[test]
fn resigned_checkpoint_over_the_same_body_is_not_an_equivocation() {
    let keypair = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 2, &make_receipt_bytes(2), &keypair).expect("checkpoint");
    let mut resigned = checkpoint.clone();
    resigned.signature = sign_checkpoint_body(&keypair, &resigned.body);
    let keys = trusting([&keypair.public_key()]);

    verify_checkpoint_signature(&resigned, &keys).expect("re-signed copy verifies");
    assert_eq!(
        checkpoint_body_sha256(&checkpoint.body).expect("digest"),
        checkpoint_body_sha256(&resigned.body).expect("digest")
    );
    assert_eq!(
        detect_checkpoint_equivocation(&checkpoint, &resigned, &keys)
            .expect("equivocation detection"),
        None
    );
    let summary = build_checkpoint_transparency(&[checkpoint, resigned], &keys)
        .expect("transparency over two signatures of one body");
    assert!(summary.equivocations.is_empty());
}

#[test]
fn integrity_check_refuses_a_key_table_entry_whose_id_does_not_match() {
    let keypair = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &keypair).expect("checkpoint");
    let stranger = Keypair::generate().public_key();

    // A table that labels the signer's key with another id never exists.
    assert!(KeySet::from_untrusted_entries([(stranger.id(), keypair.public_key())]).is_err());
    // A table that labels another key with the signer's id never exists.
    assert!(
        KeySet::from_untrusted_entries([(keypair.public_key().id(), stranger.clone())]).is_err()
    );

    let honest = KeySet::from_untrusted_keys([keypair.public_key()]).expect("honest table");
    let integrity = verify_checkpoint_integrity(&checkpoint, &honest).expect("integrity");
    assert_eq!(
        integrity.checkpoint().body.checkpoint_seq,
        checkpoint.body.checkpoint_seq
    );

    let foreign = KeySet::from_untrusted_keys([stranger]).expect("foreign table");
    assert!(matches!(
        verify_checkpoint_integrity(&checkpoint, &foreign),
        Err(CheckpointError::UntrustedSigner)
    ));

    let mut tampered = checkpoint;
    tampered.body.issued_at = tampered.body.issued_at.saturating_add(1);
    assert!(matches!(
        verify_checkpoint_integrity(&tampered, &honest),
        Err(CheckpointError::InvalidSignature)
    ));
}

#[test]
fn checkpoint_seal_is_refused_until_seal_delegation_exists() {
    let keypair = Keypair::generate();
    let checkpoint =
        build_checkpoint(1, 1, 1, &make_receipt_bytes(1), &keypair).expect("checkpoint");
    let verified = validate_checkpoint(&checkpoint, &trusting([&keypair.public_key()]))
        .expect("signature-verified checkpoint");
    let seal = SealSignature::from_bytes(&[0u8; chio_core_types::crypto::SEAL_SIGNATURE_LEN])
        .expect("well-sized seal");

    assert!(matches!(
        verify_checkpoint_seal(verified, &seal),
        Err(CheckpointError::SealDelegationUnavailable)
    ));
}

/// Trust mode A (pinned role keys, no key log): every public verifier returns
/// a signature-verified result at most, and the only route to archive
/// evidence refuses. The compile-fail doctest on [`SealedCheckpoint`] shows no
/// archive-verified value can be built from a `RoleKeyResolver` alone.
#[test]
fn pinned_role_key_verification_never_reports_archive_verified() {
    let keypair = Keypair::generate();
    let first = build_checkpoint(1, 1, 3, &make_receipt_bytes(3), &keypair).expect("first");
    let keys = trusting([&keypair.public_key()]);
    let second = build_checkpoint_with_previous(
        2,
        4,
        6,
        &make_receipt_bytes(3),
        &keypair,
        Some(&validate_checkpoint(&first, &keys).expect("verified predecessor")),
        &chain_leaves(&[&first]),
    )
    .expect("second");

    let signature_only: SignatureVerifiedCheckpoint<'_> =
        verify_checkpoint_signature(&first, &keys).expect("signature verified");
    let validated: SignatureVerifiedCheckpoint<'_> =
        validate_checkpoint(&second, &keys).expect("validated");
    validate_checkpoint_predecessor(&first, &second, &keys).expect("predecessor link");
    assert!(verify_checkpoint_continuity(&first, &second, &keys).expect("continuity"));

    let seal = SealSignature::from_bytes(&[0u8; chio_core_types::crypto::SEAL_SIGNATURE_LEN])
        .expect("well-sized seal");
    for verified in [signature_only, validated] {
        assert!(matches!(
            verify_checkpoint_seal(verified, &seal),
            Err(CheckpointError::SealDelegationUnavailable)
        ));
    }
}
