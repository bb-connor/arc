use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt};

use super::{cage_receipt_persistence, CageReceiptRuntimePolicy, CliError};
use chio_core::AuthorityRole;
use chio_keyring::seed_file::{SeedBinding, SeedFileError};

fn receipt_policy(
    binding: AuthorityRole,
) -> Result<(tempfile::TempDir, CageReceiptRuntimePolicy), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
    let seed = root.path().join("signer.seed");
    let mut slot = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&seed)?;
    // Keep the test key fixed so a wrong binding fails independently of the pin.
    let mut digits = zeroize::Zeroizing::new([0_u8; 64]);
    hex::encode_to_slice([0x37_u8; 32], &mut digits[..])?;
    write!(slot, "chio-seed.v1 {} ", binding.as_str())?;
    slot.write_all(&digits[..])?;
    slot.write_all(b"\n")?;
    let key = chio_core::Keypair::from_seed(&[0x37; 32]);
    let policy = CageReceiptRuntimePolicy {
        database_path: root.path().join("receipts.db"),
        rollback_anchor_root: None,
        signer_seed_path: seed,
        trusted_signer_public_key: key.public_key().to_text(),
        capability_id: "test-cage-launch".into(),
        tenant_id: None,
    };
    Ok((root, policy))
}

fn independent_anchor() -> std::io::Result<tempfile::TempDir> {
    let independent = tempfile::Builder::new()
        .prefix("chio-cage-receipt-anchor-")
        .tempdir_in("/dev/shm")?;
    std::fs::set_permissions(independent.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(independent)
}

#[test]
fn cage_receipt_persistence_requires_the_independent_anchor(
) -> Result<(), Box<dyn std::error::Error>> {
    let (root, mut policy) = receipt_policy(AuthorityRole::Receipt)?;
    let profile = "1".repeat(64);
    let plan = "2".repeat(64);
    let missing =
        cage_receipt_persistence(&policy, "test-server", &profile, &plan, &"a".repeat(64))
            .err()
            .ok_or("missing receipt anchor was accepted")?;
    assert!(missing
        .to_string()
        .contains("signed receipt rollback anchor"));
    assert!(!policy.database_path.exists());
    policy.rollback_anchor_root = Some(root.path().to_path_buf());
    let colocated =
        cage_receipt_persistence(&policy, "test-server", &profile, &plan, &"a".repeat(64))
            .err()
            .ok_or("co-located receipt anchor was accepted")?;
    assert!(colocated.to_string().contains("snapshot domain"));
    let independent = independent_anchor()?;
    policy.rollback_anchor_root = Some(independent.path().to_path_buf());
    let qualified =
        cage_receipt_persistence(&policy, "test-server", &profile, &plan, &"a".repeat(64))?;
    drop(qualified);
    Ok(())
}

fn refused_before_store_open(
    policy: &CageReceiptRuntimePolicy,
) -> Result<CliError, Box<dyn std::error::Error>> {
    let error = cage_receipt_persistence(
        policy,
        "test-server",
        &"1".repeat(64),
        &"2".repeat(64),
        &"a".repeat(64),
    )
    .err()
    .ok_or("invalid Receipt custody was accepted")?;
    assert!(!policy.database_path.try_exists()?);
    let directory = policy
        .database_path
        .parent()
        .ok_or("missing database parent")?;
    let entries = directory
        .read_dir()?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(entries, [policy.signer_seed_path.clone()]);
    let anchor = policy
        .rollback_anchor_root
        .as_deref()
        .ok_or("missing anchor")?;
    assert!(anchor.read_dir()?.next().is_none());
    Ok(error)
}

#[test]
fn cage_receipt_persistence_refuses_a_matching_key_in_the_wrong_slot(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_root, mut policy) = receipt_policy(AuthorityRole::Capability)?;
    let independent = independent_anchor()?;
    policy.rollback_anchor_root = Some(independent.path().to_path_buf());
    assert!(matches!(
        refused_before_store_open(&policy)?,
        CliError::SeedFile(SeedFileError::BindingMismatch {
            expected: SeedBinding::Role(AuthorityRole::Receipt),
            found: SeedBinding::Role(AuthorityRole::Capability),
        })
    ));
    Ok(())
}

#[test]
fn cage_receipt_persistence_requires_the_exact_enrolled_pin_before_store_open(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_root, mut policy) = receipt_policy(AuthorityRole::Receipt)?;
    let independent = independent_anchor()?;
    policy.rollback_anchor_root = Some(independent.path().to_path_buf());
    let pin = policy.trusted_signer_public_key.clone();
    policy.trusted_signer_public_key = chio_core::Keypair::from_seed(&[0x38; 32])
        .public_key()
        .to_text();
    assert_eq!(
        refused_before_store_open(&policy)?.to_string(),
        CliError::cli_other_error("cage Receipt slot differs from its independent pin").to_string()
    );

    for malformed in [
        chio_core::PublicKey::from_text(&pin)?.id().to_hex(),
        format!(" {pin}"),
        format!("{pin}="),
        pin.replacen("pk1.", "pk0.", 1),
    ] {
        let parse_error = chio_core::PublicKey::from_text(&malformed)
            .err()
            .ok_or("malformed public pin parsed")?;
        policy.trusted_signer_public_key = malformed;
        assert_eq!(
            refused_before_store_open(&policy)?.to_string(),
            CliError::cli_other_error(format!(
                "invalid cage receipt trusted signer public key: {parse_error}"
            ))
            .to_string()
        );
    }
    Ok(())
}
