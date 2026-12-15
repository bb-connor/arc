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
    load_role_seed_with_identity(path, expected).map(|(seed, _)| seed)
}

/// Load the existing role-bound seed file that signs `schema_id`. The role
/// comes from the signed-artifact registry, never from the caller. A missing
/// file refuses with [`CliError::MissingSeed`], which names the
/// `chio key generate` command; signing paths never create keys.
pub fn load_schema_role_signer(
    path: &Path,
    schema_id: &str,
) -> Result<chio_core::crypto::RoleSigner, CliError> {
    let role = chio_core::crypto::registered_wrapper_schema_role(schema_id).ok_or_else(|| {
        CliError::cli_other_error(format!("{schema_id} is not a registered signed schema"))
    })?;
    load_role_seed(path, SeedBinding::Role(role))?
        .role_signer(role)
        .map_err(CliError::from)
}

/// Check the requested binding and retain the identity of the descriptor that
/// supplied the seed. A separate lookup of the path could see a replacement.
pub(crate) fn load_role_seed_with_identity(
    path: &Path,
    expected: SeedBinding,
) -> Result<(RoleSeed, AuthoritySeedFileIdentity), CliError> {
    if !cfg!(unix) {
        return Err(CliError::cli_io_error(
            "private role seed files require a Unix host to enforce file modes",
        ));
    }
    checked_role_seed(
        path,
        expected,
        read_private_signing_custody_with_identity(path, SEED_FILE_MAX_BYTES),
    )
}

fn checked_role_seed(
    path: &Path,
    expected: SeedBinding,
    custody: Result<PrivateSigningCustody, CliError>,
) -> Result<(RoleSeed, AuthoritySeedFileIdentity), CliError> {
    let PrivateSigningCustody { bytes, identity } = match custody {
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
    Ok((seed, identity))
}

/// Load existing seed-file signing custody without creating or repairing it.
pub fn load_existing_authority_keypair(path: &Path) -> Result<Keypair, CliError> {
    let seed_bytes = read_private_signing_custody(path, 256)?;
    let seed_hex = std::str::from_utf8(&seed_bytes)
        .map_err(|_| CliError::cli_other_error("authority seed is not valid UTF-8"))?;
    Keypair::from_seed_hex(seed_hex.trim()).map_err(CliError::from)
}

/// Opaque file identity for replacement checks. The same file can change
/// contents in place, so this cannot establish signer identity or enrollment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AuthoritySeedFileIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    length: u64,
}

struct PrivateSigningCustody {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    identity: AuthoritySeedFileIdentity,
}

/// Read existing private signing custody, bounded and wiped on every exit path.
pub fn read_private_signing_custody(
    path: &Path,
    maximum_bytes: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CliError> {
    read_private_signing_custody_with_identity(path, maximum_bytes).map(|custody| custody.bytes)
}

fn read_private_signing_custody_with_identity(
    path: &Path,
    maximum_bytes: usize,
) -> Result<PrivateSigningCustody, CliError> {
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
    let descriptor_identity = authority_seed_file_identity(&opened_metadata);
    if descriptor_identity != expected_identity {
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
    Ok(PrivateSigningCustody {
        bytes,
        identity: descriptor_identity,
    })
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

    fn synthetic_read(bytes: Zeroizing<Vec<u8>>) -> Result<PrivateSigningCustody, CliError> {
        let identity = AuthoritySeedFileIdentity {
            #[cfg(unix)]
            device: 7,
            #[cfg(unix)]
            inode: 41,
            length: u64::try_from(bytes.len())
                .map_err(|_| CliError::cli_io_error("test input length overflow"))?,
        };
        Ok(PrivateSigningCustody { bytes, identity })
    }

    fn seed_line(binding: SeedBinding) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(SEED_FILE_MAX_BYTES));
        bytes.extend_from_slice(b"chio-seed.v1 ");
        bytes.extend_from_slice(binding.as_str().as_bytes());
        bytes.push(b' ');
        bytes.extend_from_slice(&[b'a'; 64]);
        bytes.push(b'\n');
        bytes
    }

    #[cfg(unix)]
    #[test]
    fn capability_seed_keeps_the_checked_descriptor_identity(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let capability = SeedBinding::Role(AuthorityRole::Capability);
        let original = synthetic_read(seed_line(capability))?;
        let expected = original.identity.clone();
        let path = Path::new("operator/capability.seed");
        let (seed, observed) = checked_role_seed(path, capability, Ok(original))?;
        assert_eq!(seed.binding(), capability);
        assert_eq!(observed, expected);

        // The same seed can occupy two files. Check all three identity fields.
        let mut replacement = synthetic_read(seed_line(capability))?;
        replacement.identity.inode += 1;
        let (other, replaced) = checked_role_seed(path, capability, Ok(replacement))?;
        assert_eq!(seed.key_id(), other.key_id());
        assert_ne!(observed, replaced);
        assert_ne!(
            observed,
            AuthoritySeedFileIdentity {
                device: 8,
                ..expected
            }
        );
        assert_ne!(
            observed,
            AuthoritySeedFileIdentity {
                length: expected.length + 1,
                ..expected
            }
        );
        Ok(())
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
        let (loaded, _) = checked_role_seed(path, RECEIPT, synthetic_read(seed_line(RECEIPT)))?;
        assert_eq!(loaded.binding(), RECEIPT);
        for requested in [
            SeedBinding::Role(AuthorityRole::Capability),
            SeedBinding::KeyLogBootstrap,
        ] {
            assert!(matches!(
                checked_role_seed(path, requested, synthetic_read(seed_line(RECEIPT))),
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
        let mut extra = seed_line(RECEIPT);
        extra.extend_from_slice(b"UNRECOGNIZED_INPUT");
        let mut unbound = Zeroizing::new(Vec::with_capacity(65));
        unbound.extend_from_slice(&[b'a'; 64]);
        unbound.push(b'\n');
        for input in [extra, unbound, Zeroizing::new(vec![0x61; 32])] {
            let error = checked_role_seed(path, RECEIPT, synthetic_read(input))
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
