use super::*;
use chio_core::crypto::PUBLIC_KEY_LEN;

// Inferring the marker becomes ambiguous if any forbidden trait is added.
const _: fn() = || {
    trait Ambiguous<A> {
        fn marker() {}
    }
    impl<T: ?Sized> Ambiguous<()> for T {}
    impl<T: core::hash::Hash> Ambiguous<u8> for T {}
    impl<T: Ord> Ambiguous<u16> for T {}
    impl<T: PartialOrd> Ambiguous<u32> for T {}
    let _ = <SignedMcpCageLaunchPolicy as Ambiguous<_>>::marker;
};

#[test]
fn migration_digest_accepts_only_32_bytes_of_lowercase_hex() -> Result<(), CliError> {
    let canonical = "ab".repeat(32);
    assert_eq!(transition_digest(&canonical)?.as_bytes(), &[0xab; 32]);
    for invalid in [
        canonical.to_ascii_uppercase(),
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(64),
        format!("0x{canonical}"),
        format!("{canonical}\n"),
    ] {
        assert!(transition_digest(&invalid).is_err());
    }
    Ok(())
}

#[test]
fn migration_roots_require_one_to_sixteen_strictly_increasing_ids() -> Result<(), CliError> {
    let root = KeyId::from_bytes([0; 32]);
    assert!(check_transitions(&[]).is_err());
    check_transitions(&[root])?;
    assert!(check_transitions(&[root, root]).is_err());
    let mut ids: Vec<_> = (0..16).map(|byte| KeyId::from_bytes([byte; 32])).collect();
    check_transitions(&ids)?;
    ids.reverse();
    assert!(check_transitions(&ids).is_err());
    ids.reverse();
    ids.push(KeyId::from_bytes([16; 32]));
    assert!(check_transitions(&ids).is_err());
    Ok(())
}

#[test]
fn operator_cannot_also_be_a_manifest_receipt_or_ledger_key() -> Result<(), CliError> {
    let manifest = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
    let receipt = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
    let ledger = PublicKey::from_bytes(&[3; PUBLIC_KEY_LEN])?;
    let operator = PublicKey::from_bytes(&[4; PUBLIC_KEY_LEN])?;
    let (m, r, l) = (manifest.id(), receipt.id(), ledger.id());
    let keys = KeySet::from_untrusted_keys([manifest, receipt, ledger])?;
    check_table(&keys, operator.id(), m, r, &[l])?;
    for alias in [m, r, l] {
        assert!(check_table(&keys, alias, m, r, &[l]).is_err());
    }
    Ok(())
}

#[test]
fn alias_is_refused_even_when_the_table_covers_every_unique_id() -> Result<(), CliError> {
    let first = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
    let second = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
    let operator = PublicKey::from_bytes(&[3; PUBLIC_KEY_LEN])?.id();
    let (a, b) = (first.id(), second.id());
    let keys = KeySet::from_untrusted_keys([first, second])?;
    for (manifest, receipt, ledger) in [(a, a, b), (a, b, a), (a, b, b)] {
        assert!(check_table(&keys, operator, manifest, receipt, &[ledger]).is_err());
    }
    Ok(())
}

#[test]
fn receipt_component_commits_the_exact_wire_fields_and_signer_id() -> Result<(), CliError> {
    use super::super::tests::{policy, receipt_signer};
    use chio_manifest::NativeSyscallProfile::NativeMinimalV1;

    let mut policy = policy(NativeMinimalV1, NativeMinimalV1);
    policy.receipt.rollback_anchor_root = Some(PathBuf::from("/operator/receipt-anchors"));
    let pin = receipt_signer().public_key();
    let (body, projected) = PolicyBody::project(&policy)?;
    assert!(pin.as_bytes() == projected.as_bytes());
    assert_eq!(
        projected.to_text(),
        policy.receipt.trusted_signer_public_key
    );

    let receipt = &body.receipt;
    assert_eq!(receipt.receipt_signer, pin.id());
    assert_eq!(receipt.database_path, policy.receipt.database_path);
    assert_eq!(
        receipt.rollback_anchor_root,
        policy.receipt.rollback_anchor_root
    );
    assert_eq!(receipt.signer_seed_path, policy.receipt.signer_seed_path);
    assert_eq!(receipt.capability_id, policy.receipt.capability_id);
    assert_eq!(receipt.tenant_id, policy.receipt.tenant_id);
    let canonical = chio_core::canonical_json_bytes(receipt)?;
    assert!(!canonical.windows(4).any(|part| part == b"pk1."));
    let digest = receipt_component_digest(&policy)?;
    assert_eq!(digest.as_bytes(), chio_core::sha256(&canonical).as_bytes());

    let replacement = PublicKey::from_bytes(&[9; PUBLIC_KEY_LEN])?;
    policy.receipt.trusted_signer_public_key = replacement.to_text();
    assert_ne!(receipt_component_digest(&policy)?, digest);
    policy.receipt.trusted_signer_public_key.push(' ');
    assert!(receipt_component_digest(&policy).is_err());
    Ok(())
}
