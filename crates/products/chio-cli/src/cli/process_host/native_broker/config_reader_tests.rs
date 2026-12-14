use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use chio_core_types::crypto::{AuthorityRole, Keypair, PublicKey, Signer};
use chio_keyring::seed_file::{SeedBinding, SeedFileError, SEED_FILE_MAX_BYTES};
use zeroize::Zeroizing;

use super::{read_signer, validate_role_pins};
use crate::CliError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn pin(byte: u8) -> PublicKey {
    Keypair::from_seed(&[byte; 32]).public_key()
}

fn write_seed(path: &Path, role: AuthorityRole) -> std::io::Result<()> {
    let digit = match role {
        AuthorityRole::Dispatch => b'a',
        AuthorityRole::Capability => b'b',
        _ => return Err(std::io::Error::other("unsupported test seed role")),
    };
    let mut line = Zeroizing::new(Vec::with_capacity(SEED_FILE_MAX_BYTES));
    line.extend_from_slice(b"chio-seed.v1 ");
    line.extend_from_slice(role.as_str().as_bytes());
    line.push(b' ');
    line.extend_from_slice(&[digit; 64]);
    line.push(b'\n');
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(&line)
}

#[test]
fn broker_role_pins_allow_shared_routes_but_not_cross_role_reuse() -> TestResult {
    let dispatch = pin(0xaa);
    let issuer = pin(0xbb);
    let broker = pin(0xcc);
    let other = pin(0xdd);
    let route = (&issuer, &broker);
    validate_role_pins(&dispatch, [route, route])?;
    validate_role_pins(&dispatch, [route, (&other, &broker)])?;
    validate_role_pins(&dispatch, [route, (&issuer, &other)])?;
    for conflict in [
        (&dispatch, &other),
        (&other, &dispatch),
        (&other, &other),
        (&broker, &other),
        (&other, &issuer),
    ] {
        let Err(CliError::Chio(failure)) = validate_role_pins(&dispatch, [route, conflict]) else {
            return Err("conflicting broker authority roles were accepted".into());
        };
        assert_eq!(
            failure.message(),
            "process host: broker authority keys must be distinct across roles"
        );
    }
    Ok(())
}

#[test]
fn host_reader_signer_fifo_is_refused_without_blocking() -> TestResult {
    let expected = pin(0xaa);
    super::super::super::artifact_reader_tests::fifo_refusal(move |path, _| {
        read_signer(path, &expected, AuthorityRole::Dispatch).map(|_| ())
    })
}

#[test]
fn host_reader_signer_regular_seed_and_pin_controls() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("seed");
    let expected = pin(0xaa);
    write_seed(&path, AuthorityRole::Dispatch)?;
    let signer = read_signer(&path, &expected, AuthorityRole::Dispatch)?;
    assert_eq!(signer.role(), AuthorityRole::Dispatch);
    assert_eq!(signer.public_key()?.as_bytes(), expected.as_bytes());
    let Err(CliError::Chio(failure)) = read_signer(&path, &pin(0xcc), AuthorityRole::Dispatch)
    else {
        return Err("wrong signing pin accepted or wrong refusal type".into());
    };
    assert_eq!(
        failure.message(),
        "process host: broker authority seed differs from the operator's signing-key pin"
    );
    std::fs::write(&path, [b'a'; SEED_FILE_MAX_BYTES + 1])?;
    let Err(CliError::Chio(failure)) = read_signer(&path, &expected, AuthorityRole::Dispatch)
    else {
        return Err("oversized seed accepted or wrong refusal type".into());
    };
    assert_eq!(
        failure.message(),
        "process host: broker authority seed is oversized"
    );
    Ok(())
}

#[test]
fn host_reader_signer_enforces_role_before_pin_or_file_access() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("seed");
    let expected = pin(0xbb);
    for role in [AuthorityRole::Receipt, AuthorityRole::SecretBroker] {
        let Err(CliError::Chio(failure)) = read_signer(&path, &expected, role) else {
            return Err("unexpected role was not refused before opening the seed".into());
        };
        assert_eq!(
            failure.message(),
            "process host: broker signer requires Dispatch or Capability"
        );
    }
    write_seed(&path, AuthorityRole::Capability)?;
    let signer = read_signer(&path, &expected, AuthorityRole::Capability)?;
    assert_eq!(signer.role(), AuthorityRole::Capability);
    assert_eq!(signer.public_key()?.as_bytes(), expected.as_bytes());
    assert!(matches!(
        read_signer(&path, &expected, AuthorityRole::Dispatch),
        Err(CliError::SeedFile(SeedFileError::BindingMismatch {
            expected: SeedBinding::Role(AuthorityRole::Dispatch),
            found: SeedBinding::Role(AuthorityRole::Capability),
        }))
    ));
    Ok(())
}

#[test]
fn host_reader_signer_refuses_legacy_and_noncanonical_seeds() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("seed");
    let expected = pin(0xaa);
    write_seed(&path, AuthorityRole::Dispatch)?;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(b"\n")?;
    assert!(matches!(
        read_signer(&path, &expected, AuthorityRole::Dispatch),
        Err(CliError::SeedFile(SeedFileError::Malformed))
    ));
    let mut legacy = Zeroizing::new([b'a'; 65]);
    legacy[64] = b'\n';
    std::fs::write(&path, legacy.as_slice())?;
    assert!(matches!(
        read_signer(&path, &expected, AuthorityRole::Dispatch),
        Err(CliError::SeedFile(SeedFileError::Malformed))
    ));
    Ok(())
}

type MetadataHook = Box<dyn FnOnce(&Path) -> Result<(), CliError>>;

thread_local! {
    static AFTER_METADATA: std::cell::RefCell<Option<MetadataHook>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn after_open_metadata(path: &Path) -> Result<(), CliError> {
    let hook = AFTER_METADATA.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook(path)?;
    }
    Ok(())
}

struct MetadataGuard;

impl Drop for MetadataGuard {
    fn drop(&mut self) {
        AFTER_METADATA.with(|slot| slot.borrow_mut().take());
    }
}

#[test]
fn host_reader_signer_refuses_growth_after_metadata() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("seed");
    let expected = pin(0xaa);
    write_seed(&path, AuthorityRole::Dispatch)?;
    let _guard = MetadataGuard;
    AFTER_METADATA.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|path| {
            std::fs::OpenOptions::new()
                .append(true)
                .open(path)?
                .write_all(b"\n")?;
            Ok(())
        }));
    });
    let result = read_signer(&path, &expected, AuthorityRole::Dispatch);
    assert!(AFTER_METADATA.with(|slot| slot.borrow().is_none()));
    let Err(CliError::Chio(failure)) = result else {
        return Err("seed growth beyond the read bound was accepted".into());
    };
    assert_eq!(
        failure.message(),
        "process host: broker authority seed is oversized"
    );
    Ok(())
}

#[test]
fn host_reader_signer_refuses_same_length_replacement_after_metadata() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("seed");
    let expected = pin(0xaa);
    write_seed(&path, AuthorityRole::Dispatch)?;
    let _guard = MetadataGuard;
    AFTER_METADATA.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|path| {
            let replacement = path.with_file_name("replacement");
            write_seed(&replacement, AuthorityRole::Dispatch)?;
            std::fs::rename(replacement, path)?;
            Ok(())
        }));
    });
    let result = read_signer(&path, &expected, AuthorityRole::Dispatch);
    assert!(AFTER_METADATA.with(|slot| slot.borrow().is_none()));
    let Err(CliError::Chio(failure)) = result else {
        return Err("seed replacement was accepted or returned the wrong error".into());
    };
    assert_eq!(
        failure.message(),
        "process host: broker authority seed changed while loading"
    );
    Ok(())
}

#[test]
fn host_reader_signer_preserves_private_file_checks() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("seed");
    let alias = directory.path().join("alias");
    let expected = pin(0xaa);
    write_seed(&path, AuthorityRole::Dispatch)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    let Err(CliError::Chio(failure)) = read_signer(&path, &expected, AuthorityRole::Dispatch)
    else {
        return Err("nonprivate seed accepted".into());
    };
    assert_eq!(
        failure.message(),
        "process host: broker authority seed must be a private regular file owned by the host"
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    std::fs::hard_link(&path, &alias)?;
    let Err(CliError::Chio(failure)) = read_signer(&path, &expected, AuthorityRole::Dispatch)
    else {
        return Err("hardlinked seed accepted".into());
    };
    assert_eq!(
        failure.message(),
        "process host: broker authority seed must be a private regular file owned by the host"
    );
    std::fs::remove_file(&alias)?;
    std::os::unix::fs::symlink(&path, &alias)?;
    let Err(CliError::Io(failure)) = read_signer(&alias, &expected, AuthorityRole::Dispatch) else {
        return Err("symlink seed accepted".into());
    };
    assert_eq!(failure.raw_os_error(), Some(libc::ELOOP));
    read_signer(&path, &expected, AuthorityRole::Dispatch)?;
    Ok(())
}
