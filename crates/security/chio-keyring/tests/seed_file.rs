//! Exact role labels and custody boundaries. All inputs are deterministic test data.
use chio_core_types::crypto::{AuthorityRole, Keypair, Signer, SEED_LEN};
use chio_keyring::seed_file::{RoleSeed, SeedBinding, SeedFileError, SEED_FILE_MAX_BYTES};
use zeroize::Zeroizing;

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn line(name: &str) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(SEED_FILE_MAX_BYTES));
    bytes.extend_from_slice(b"chio-seed.v1 ");
    bytes.extend_from_slice(name.as_bytes());
    bytes.push(b' ');
    for _ in 0..4 {
        bytes.extend_from_slice(b"0123456789abcdef");
    }
    bytes.push(b'\n');
    bytes
}

#[test]
fn seed_file_round_trips_for_every_binding() -> Outcome {
    let sample = Zeroizing::new([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    let mut material = Zeroizing::new([0u8; SEED_LEN]);
    for (dst, src) in material.iter_mut().zip(sample.iter().cycle()) {
        *dst = *src;
    }
    let expected = Keypair::from_seed(&material).public_key();
    let mut labels = std::collections::BTreeSet::new();
    for role in AuthorityRole::ALL {
        let binding = SeedBinding::Role(role);
        assert!(labels.insert(binding.as_str()));
        assert_eq!(binding.as_str(), role.as_str());
        let bytes = line(role.as_str());
        let parsed = RoleSeed::parse(&bytes)?;
        assert_eq!(parsed.binding(), binding);
        assert_eq!(parsed.key_id(), expected.id());
        assert_eq!(parsed.public_key(), expected);
        parsed.require(binding)?;
        let signer = parsed.role_signer(role)?;
        assert_eq!(signer.role(), role);
        assert_eq!(signer.public_key()?, expected);
    }
    assert_eq!(labels.len(), 40);
    assert!(labels.insert(SeedBinding::KeyLogBootstrap.as_str()));
    let parsed = RoleSeed::parse(&line("key_log_bootstrap"))?;
    assert_eq!(parsed.binding(), SeedBinding::KeyLogBootstrap);
    assert_eq!(parsed.bootstrap_signer()?.public_key(), expected);
    Ok(())
}

fn malformed(bytes: &[u8]) {
    match RoleSeed::parse(bytes) {
        Err(SeedFileError::Malformed) => {}
        _ => panic!("expected a fixed malformed-seed error"),
    }
}

#[test]
fn seed_file_parser_is_exact() {
    let valid = line("receipt");
    for end in 0..valid.len() {
        malformed(&valid[..end]);
    }
    for label in [
        "",
        "Receipt",
        "key_log",
        " receipt",
        "receipt ",
        "receipt\t",
        "bootstrap",
        "unknown",
    ] {
        malformed(&line(label));
    }
    malformed(&[0u8; SEED_LEN]);
    malformed(&[b'3'; 64]);
    let mut long = line("receipt");
    long.resize(SEED_FILE_MAX_BYTES + 1, b' ');
    malformed(&long);
    for extra in [
        b"\r\n".as_slice(),
        b" \n",
        b"\n\n",
        b"\nextra\n",
        b"0\n",
        b"\0\n",
    ] {
        let mut bytes = line("receipt");
        bytes.pop();
        bytes.extend_from_slice(extra);
        malformed(&bytes);
    }
    let mut short = line("receipt");
    let final_digit = short.len() - 2;
    short.remove(final_digit);
    malformed(&short);
    for pos in 0..b"chio-seed.v1 ".len() {
        let mut bytes = line("receipt");
        bytes[pos] ^= 1;
        malformed(&bytes);
    }
}

#[test]
fn role_seed_debug_redacts() -> Outcome {
    let seed = RoleSeed::parse(&line("receipt"))?;
    let shown = format!("{seed:?}");
    assert!(shown.contains("Receipt"));
    assert!(shown.contains(&seed.key_id().to_hex()));
    assert!(!shown.contains("0123456789abcdef"));
    assert!(!shown.contains("0123456789ABCDEF"));
    let raw = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    for start in 0..raw.len() {
        let mut window = raw;
        window.rotate_left(start);
        assert!(!shown
            .as_bytes()
            .windows(window.len())
            .any(|bytes| bytes == window));
    }
    Ok(())
}

#[test]
fn seed_for_another_role_is_refused_by_require() -> Outcome {
    let parsed = RoleSeed::parse(&line("receipt"))?;
    for expected in [
        SeedBinding::Role(AuthorityRole::Capability),
        SeedBinding::KeyLogBootstrap,
    ] {
        assert_eq!(
            parsed.require(expected),
            Err(SeedFileError::BindingMismatch {
                expected,
                found: SeedBinding::Role(AuthorityRole::Receipt)
            })
        );
    }
    let receipt = SeedBinding::Role(AuthorityRole::Receipt);
    assert!(matches!(
        parsed.role_signer(AuthorityRole::Capability),
        Err(SeedFileError::BindingMismatch {
            expected: SeedBinding::Role(AuthorityRole::Capability),
            found,
        }) if found == receipt
    ));
    assert!(matches!(
        RoleSeed::parse(&line("receipt"))?.bootstrap_signer(),
        Err(SeedFileError::BindingMismatch {
            expected: SeedBinding::KeyLogBootstrap,
            found,
        }) if found == receipt
    ));
    assert!(matches!(
        RoleSeed::parse(&line("key_log_bootstrap"))?.role_signer(AuthorityRole::Receipt),
        Err(SeedFileError::BindingMismatch {
            expected,
            found: SeedBinding::KeyLogBootstrap,
        }) if expected == receipt
    ));
    Ok(())
}

#[test]
fn every_seed_digit_accepts_only_lowercase_hex() {
    let mut bytes = line("receipt");
    let end = bytes.len() - 1;
    for index in end - 2 * SEED_LEN..end {
        let original = bytes[index];
        for value in u8::MIN..=u8::MAX {
            bytes[index] = value;
            if value.is_ascii_digit() || (b'a'..=b'f').contains(&value) {
                assert!(RoleSeed::parse(&bytes).is_ok());
            } else {
                malformed(&bytes);
            }
        }
        bytes[index] = original;
    }
}

#[cfg(unix)]
mod write_new_seed_file {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use chio_core_types::crypto::AuthorityRole;
    use chio_keyring::seed_file::{RoleSeed, SeedBinding};
    use chio_keyring::write_new_seed_file;

    type Outcome = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn writes_an_owner_only_seed_that_parses_to_the_returned_key() -> Outcome {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("receipt.seed");
        let binding = SeedBinding::Role(AuthorityRole::Receipt);
        let written = write_new_seed_file(&path, binding)?;

        let metadata = std::fs::symlink_metadata(&path)?;
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
        let bytes = zeroize::Zeroizing::new(std::fs::read(&path)?);
        assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 1);
        let parsed = RoleSeed::parse(&bytes)?;
        assert_eq!(parsed.binding(), binding);
        assert_eq!(parsed.key_id(), written.key_id());
        assert_eq!(parsed.public_key(), written.public_key());
        Ok(())
    }

    #[test]
    fn writes_the_bootstrap_binding() -> Outcome {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bootstrap.seed");
        let written = write_new_seed_file(&path, SeedBinding::KeyLogBootstrap)?;
        let parsed = RoleSeed::parse(&std::fs::read(&path)?)?;
        assert_eq!(parsed.binding(), SeedBinding::KeyLogBootstrap);
        assert_eq!(parsed.key_id(), written.key_id());
        Ok(())
    }

    #[test]
    fn refuses_an_existing_file_and_leaves_it_unchanged() -> Outcome {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("receipt.seed");
        std::fs::write(&path, b"keep")?;
        let before = std::fs::metadata(&path)?;

        let error = write_new_seed_file(&path, SeedBinding::Role(AuthorityRole::Receipt))
            .err()
            .ok_or("an existing seed file was overwritten")?;

        assert!(
            matches!(&error, chio_keyring::KeyringError::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists),
            "{error}"
        );
        assert_eq!(std::fs::read(&path)?, b"keep");
        let after = std::fs::metadata(&path)?;
        assert_eq!(before.mtime(), after.mtime());
        assert_eq!(before.mtime_nsec(), after.mtime_nsec());
        Ok(())
    }

    #[test]
    fn refuses_a_dangling_or_live_symlink_and_leaves_the_target_untouched() -> Outcome {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("target");
        let link = dir.path().join("receipt.seed");
        std::os::unix::fs::symlink(&target, &link)?;
        let exists = |result: chio_keyring::Result<RoleSeed>| {
            matches!(result, Err(chio_keyring::KeyringError::Io(error))
                if error.kind() == std::io::ErrorKind::AlreadyExists)
        };
        assert!(exists(write_new_seed_file(
            &link,
            SeedBinding::Role(AuthorityRole::Receipt)
        )));
        assert!(!target.exists());

        std::fs::write(&target, b"keep")?;
        assert!(exists(write_new_seed_file(
            &link,
            SeedBinding::Role(AuthorityRole::Receipt)
        )));
        assert_eq!(std::fs::read(&target)?, b"keep");
        Ok(())
    }

    #[test]
    fn refuses_a_missing_parent_directory_and_creates_nothing() -> Outcome {
        let dir = tempfile::tempdir()?;
        let parent = dir.path().join("absent");
        let path = parent.join("receipt.seed");
        assert!(matches!(
            write_new_seed_file(&path, SeedBinding::Role(AuthorityRole::Receipt)),
            Err(chio_keyring::KeyringError::Io(error))
                if error.kind() == std::io::ErrorKind::NotFound
        ));
        assert!(!parent.exists());
        Ok(())
    }

    #[test]
    fn two_writes_give_distinct_keys() -> Outcome {
        let dir = tempfile::tempdir()?;
        let binding = SeedBinding::Role(AuthorityRole::Receipt);
        let first = write_new_seed_file(&dir.path().join("a.seed"), binding)?;
        let second = write_new_seed_file(&dir.path().join("b.seed"), binding)?;
        assert_ne!(first.key_id(), second.key_id());
        Ok(())
    }
}
