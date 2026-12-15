#![cfg(unix)]

use std::io::{ErrorKind, Write};
use std::path::Path;

use chio_control_plane::federation_policy::FederationAdmissionPolicyRegistry;
use chio_control_plane::scim_lifecycle::ScimLifecycleRegistry;
use chio_control_plane::test_keys;
use chio_control_plane::CliError;
use chio_core::canonical::UntrustedJsonError;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const REGISTRY_LIMIT: usize = 64 * 1024 * 1024;

/// The federation registry verifies each signed policy against pinned
/// FederationIdentity keys; the reader bounds hold with any pin set.
fn load_federation(path: &Path) -> Result<FederationAdmissionPolicyRegistry, CliError> {
    let keys = DisjointRoleKeys::from_pins([(
        AuthorityRole::FederationIdentity,
        test_keys::public_key(41),
    )])
    .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    FederationAdmissionPolicyRegistry::load(path, &keys)
}

fn load_scim(path: &Path) -> Result<ScimLifecycleRegistry, CliError> {
    ScimLifecycleRegistry::load(path)
}

macro_rules! registry_reader_tests {
    ($module:ident, $registry:ty, $load:path) => {
        mod $module {
            use super::*;

            type Registry = $registry;

            fn load(path: &Path) -> Result<Registry, CliError> {
                $load(path)
            }

            #[test]
            fn missing_file_is_an_empty_registry() -> TestResult {
                let dir = tempfile::tempdir()?;
                let loaded = load(&dir.path().join("absent.json"))?;
                assert_eq!(
                    serde_json::to_value(loaded)?,
                    serde_json::to_value(Registry::default())?
                );
                Ok(())
            }

            #[test]
            fn regular_file_at_the_existing_limit_loads() -> TestResult {
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("registry.json");
                let bytes = serde_json::to_vec(&Registry::default())?;
                let mut file = std::fs::File::create(&path)?;
                file.write_all(&bytes)?;
                let spaces = [b' '; 8192];
                let mut remaining = REGISTRY_LIMIT - bytes.len();
                while remaining > 0 {
                    let count = remaining.min(spaces.len());
                    file.write_all(&spaces[..count])?;
                    remaining -= count;
                }
                drop(file);
                assert_eq!(std::fs::metadata(&path)?.len(), REGISTRY_LIMIT as u64);
                let loaded = load(&path)?;
                assert_eq!(
                    serde_json::to_value(loaded)?,
                    serde_json::to_value(Registry::default())?
                );
                Ok(())
            }

            #[test]
            fn oversized_read_stops_at_the_decoder_sentinel() -> TestResult {
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("registry.json");
                std::fs::File::create(&path)?.set_len((REGISTRY_LIMIT + 4096) as u64)?;
                let error = load(&path).err().ok_or("oversized file accepted")?;
                let CliError::SignedJson(UntrustedJsonError::TooLarge { bytes, bound }) = error else {
                    return Err(format!("unexpected refusal: {error:?}").into());
                };
                assert_eq!(bytes, REGISTRY_LIMIT + 1);
                assert_eq!(bound, REGISTRY_LIMIT);
                Ok(())
            }

            #[test]
            fn repeated_version_key_is_refused() -> TestResult {
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("registry.json");
                let value = serde_json::to_string(&Registry::default())?;
                std::fs::write(&path, &value)?;
                load(&path)?;
                let tail = value.strip_prefix('{').ok_or("registry must be an object")?;
                let repeated = format!("{{\"version\":\"discarded\",{tail}");
                std::fs::write(&path, repeated.as_bytes())?;
                let error = load(&path).err().ok_or("repeated key accepted")?;
                assert!(matches!(
                    error,
                    CliError::SignedJson(UntrustedJsonError::SignedInput(_))
                ), "{error:?}");
                Ok(())
            }

            #[test]
            fn symlink_to_a_valid_registry_is_refused() -> TestResult {
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("registry.json");
                let link = dir.path().join("link.json");
                let bytes = serde_json::to_vec(&Registry::default())?;
                std::fs::write(&path, &bytes)?;
                load(&path)?;
                std::os::unix::fs::symlink(&path, &link)?;
                let error = load(&link).err().ok_or("symlink followed")?;
                assert!(matches!(
                    error,
                    CliError::Io(ref io)
                        if io.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
                ), "{error:?}");
                assert_eq!(std::fs::read(path)?, bytes);
                Ok(())
            }

            #[test]
            fn directory_is_refused_before_reading() -> TestResult {
                let dir = tempfile::tempdir()?;
                let error = load(dir.path()).err().ok_or("directory accepted")?;
                assert!(matches!(
                    error,
                    CliError::Io(ref io) if io.kind() == ErrorKind::InvalidInput
                        && io.to_string() == "signed input must be a regular file"
                ), "{error:?}");
                Ok(())
            }

            #[test]
            fn fifo_without_a_writer_is_refused_without_blocking() -> TestResult {
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("registry.fifo");
                rustix::fs::mkfifoat(
                    rustix::fs::CWD,
                    &path,
                    rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                )?;
                let (sender, receiver) = std::sync::mpsc::channel();
                let reader = std::thread::spawn(move || {
                    let _ = sender.send(load(&path));
                });
                let result = receiver.recv_timeout(std::time::Duration::from_secs(5))?;
                reader.join().map_err(|_| "registry reader panicked")?;
                let error = result.err().ok_or("FIFO accepted")?;
                assert!(matches!(
                    error,
                    CliError::Io(ref io) if io.kind() == ErrorKind::InvalidInput
                        && io.to_string() == "signed input must be a regular file"
                ), "{error:?}");
                Ok(())
            }
        }
    };
}

registry_reader_tests!(
    federation,
    FederationAdmissionPolicyRegistry,
    load_federation
);
registry_reader_tests!(scim, ScimLifecycleRegistry, load_scim);
