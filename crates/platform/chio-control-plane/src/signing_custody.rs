//! Existing private signing custody with bounded reads and zeroizing ownership.
use crate::{CliError, Keypair};
use chio_keyring::seed_file::{RoleSeed, SeedBinding, SEED_FILE_MAX_BYTES};
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
};

/// Load an existing private seed for one explicitly requested binding.
///
/// # Errors
/// Missing custody, unsafe metadata, invalid encoding and a different binding
/// all refuse the load. The caller must provision the seed separately.
pub fn load_role_seed(path: &Path, expected: SeedBinding) -> Result<RoleSeed, CliError> {
    if !cfg!(unix) {
        return Err(CliError::cli_io_error(
            "private role seed files require a Unix host to enforce file modes",
        ));
    }
    checked_role_seed(
        path,
        expected,
        read_private_signing_custody(path, SEED_FILE_MAX_BYTES),
    )
}

fn checked_role_seed(
    path: &Path,
    expected: SeedBinding,
    custody: Result<zeroize::Zeroizing<Vec<u8>>, CliError>,
) -> Result<RoleSeed, CliError> {
    let bytes = match custody {
        Err(CliError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::MissingSeed {
                binding: expected,
                path: path.to_path_buf(),
            });
        }
        result => result?,
    };
    let seed = RoleSeed::parse(bytes.as_slice())?;
    drop(bytes);
    seed.require(expected)?;
    Ok(seed)
}

/// Load existing seed-file signing custody without creating or repairing it.
pub fn load_existing_authority_keypair(path: &Path) -> Result<Keypair, CliError> {
    let seed_bytes = read_private_signing_custody(path, 256)?;
    let seed_hex = std::str::from_utf8(&seed_bytes)
        .map_err(|_| CliError::cli_other_error("authority seed is not valid UTF-8"))?;
    Keypair::from_seed_hex(seed_hex.trim()).map_err(CliError::from)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AuthoritySeedFileIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    length: u64,
}

/// Read existing private signing custody, bounded and wiped on every exit path.
pub fn read_private_signing_custody(
    path: &Path,
    maximum_bytes: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CliError> {
    let path_metadata = fs::symlink_metadata(path)?;
    validate_authority_seed_metadata(&path_metadata)?;
    let expected_identity = authority_seed_file_identity(&path_metadata);

    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{open, Mode, OFlags};

        let descriptor = open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| std::io::Error::from_raw_os_error(error.raw_os_error()))?;
        File::from(descriptor)
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new().read(true).open(path)?;

    let opened_metadata = file.metadata()?;
    validate_authority_seed_metadata(&opened_metadata)?;
    if authority_seed_file_identity(&opened_metadata) != expected_identity {
        return Err(CliError::cli_io_error(
            "authority seed changed while it was opened",
        ));
    }

    let capacity = maximum_bytes
        .checked_add(1)
        .ok_or_else(|| CliError::cli_io_error("invalid signing custody byte limit"))?;
    // Fixed storage never releases secret-bearing allocations during growth.
    let mut bytes = zeroize::Zeroizing::new(vec![0; capacity]);
    let mut filled = 0;
    while filled < bytes.len() {
        let remaining = bytes
            .get_mut(filled..)
            .ok_or_else(|| CliError::cli_io_error("signing custody read exceeds its byte limit"))?;
        match file.read(remaining) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    bytes.truncate(filled);
    if bytes.len() > maximum_bytes {
        bytes.fill(0);
        return Err(CliError::cli_io_error(
            "authority seed exceeds its byte limit",
        ));
    }

    let final_path_metadata = fs::symlink_metadata(path)?;
    validate_authority_seed_metadata(&final_path_metadata)?;
    if authority_seed_file_identity(&final_path_metadata) != expected_identity
        || authority_seed_file_identity(&file.metadata()?) != expected_identity
    {
        bytes.fill(0);
        return Err(CliError::cli_io_error(
            "authority seed identity changed while it was read",
        ));
    }
    Ok(bytes)
}

fn validate_authority_seed_metadata(metadata: &fs::Metadata) -> Result<(), CliError> {
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(CliError::cli_io_error(
            "authority seed must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if metadata.nlink() != 1
            || metadata.mode() & 0o177 != 0
            || metadata.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(CliError::cli_io_error(
                "authority seed must be singly linked with mode 0600 or stricter",
            ));
        }
    }
    Ok(())
}

fn authority_seed_file_identity(metadata: &fs::Metadata) -> AuthoritySeedFileIdentity {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;

    AuthoritySeedFileIdentity {
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        length: metadata.len(),
    }
}

#[cfg(test)]
mod role_seed_tests {
    use super::*;
    use chio_core::crypto::AuthorityRole;
    use chio_keyring::seed_file::SeedFileError;
    use std::io::ErrorKind;
    use zeroize::Zeroizing;

    const RECEIPT: SeedBinding = SeedBinding::Role(AuthorityRole::Receipt);

    fn receipt_line() -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(SEED_FILE_MAX_BYTES));
        bytes.extend_from_slice(b"chio-seed.v1 receipt ");
        bytes.extend_from_slice(&[b'a'; 64]);
        bytes.push(b'\n');
        bytes
    }

    #[test]
    fn missing_custody_reports_the_requested_binding_and_path(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let path = Path::new("operator/receipt.seed");
        let missing = CliError::Io(ErrorKind::NotFound.into());
        let error = checked_role_seed(path, RECEIPT, Err(missing))
            .err()
            .ok_or("missing custody must fail")?;
        assert!(
            matches!(&error, CliError::MissingSeed { binding, path: found }
            if *binding == RECEIPT && found.as_path() == path)
        );
        assert_eq!(error.to_string(),
            "no seed file at operator/receipt.seed; create it with: chio key generate --role receipt --out operator/receipt.seed");
        let report = error.report();
        assert_eq!(report.message, error.to_string());
        assert_eq!(report.context, serde_json::json!({ "binding": "receipt" }));
        assert_eq!(error.exit_code(), 1);
        Ok(())
    }

    #[test]
    fn other_custody_refusals_are_never_missing_or_reparsed() {
        let path = Path::new("operator/receipt.seed");
        let denied = CliError::Io(ErrorKind::PermissionDenied.into());
        assert!(matches!(
            checked_role_seed(path, RECEIPT, Err(denied)),
            Err(CliError::Io(error)) if error.kind() == ErrorKind::PermissionDenied
        ));
        let unsafe_file = CliError::cli_io_error("unsafe file metadata");
        assert!(matches!(
            checked_role_seed(path, RECEIPT, Err(unsafe_file)),
            Err(CliError::Chio(_))
        ));
    }

    #[test]
    fn loaded_seed_must_match_the_requested_role_or_bootstrap_slot(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let path = Path::new("operator/receipt.seed");
        let loaded = checked_role_seed(path, RECEIPT, Ok(receipt_line()))?;
        assert_eq!(loaded.binding(), RECEIPT);
        for requested in [
            SeedBinding::Role(AuthorityRole::Capability),
            SeedBinding::KeyLogBootstrap,
        ] {
            assert!(matches!(
                checked_role_seed(path, requested, Ok(receipt_line())),
                Err(CliError::SeedFile(SeedFileError::BindingMismatch { expected, found }))
                    if expected == requested && found == RECEIPT
            ));
        }
        Ok(())
    }

    #[test]
    fn malformed_and_unbound_input_is_refused_without_echoing_bytes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let path = Path::new("operator/receipt.seed");
        let mut extra = receipt_line();
        extra.extend_from_slice(b"UNRECOGNIZED_INPUT");
        let mut unbound = Zeroizing::new(Vec::with_capacity(65));
        unbound.extend_from_slice(&[b'a'; 64]);
        unbound.push(b'\n');
        for input in [extra, unbound, Zeroizing::new(vec![0x61; 32])] {
            let error = checked_role_seed(path, RECEIPT, Ok(input))
                .err()
                .ok_or("invalid seed must fail")?;
            assert!(matches!(
                error,
                CliError::SeedFile(SeedFileError::Malformed)
            ));
            let diagnostic = format!("{error:?} {error} {:?}", error.report());
            assert!(!diagnostic.contains("UNRECOGNIZED_INPUT"));
            assert!(!diagnostic.contains("aaaaaaaa"));
        }
        Ok(())
    }
}
