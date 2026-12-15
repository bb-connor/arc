//! Implementation of `chio guard sign` and `chio guard verify`.
//!
//! `sign` reads a `.wasm` file, loads a `guard_module` role seed file and
//! writes a JSON `.wasm.sig` sidecar next to the WASM binary.
//!
//! `verify` reads a `.wasm` file, its `.wasm.sig` sidecar and the adjacent
//! `guard-manifest.yaml`, and admits the module only under the manifest's
//! name, version and signer pin and the trusted keys the operator names.

use std::fs;
use std::path::Path;

use chio_core::crypto::{AuthorityRole, PublicKey};
use chio_keyring::seed_file::SeedBinding;
use chio_wasm_guards::manifest::{
    load_manifest, load_signature_sidecar, sign_module, verify_guard_signature,
    write_signature_sidecar, TrustedGuardModuleKeys,
};
use chio_wasm_guards::WasmGuardError;

use crate::CliError;

/// Load the `guard_module` signer from its owner-only seed file.
pub(crate) fn load_guard_module_signer(
    seed_file: &Path,
) -> Result<chio_core::crypto::RoleSigner, CliError> {
    let seed = chio_control_plane::load_role_seed(
        seed_file,
        SeedBinding::Role(AuthorityRole::GuardModule),
    )?;
    Ok(seed.role_signer(AuthorityRole::GuardModule)?)
}

/// `chio guard sign`: sign a `.wasm` module and write a `.sig` sidecar.
///
/// - `wasm_path`: path to the `.wasm` binary.
/// - `seed_file`: a `guard_module` seed file (`chio key generate --role
///   guard_module`).
/// - `name`, `version`: the module identity the statement signs (matches
///   `guard-manifest.yaml`).
pub fn cmd_guard_sign(
    wasm_path: &Path,
    seed_file: &Path,
    name: &str,
    version: &str,
) -> Result<(), CliError> {
    let wasm_bytes = fs::read(wasm_path).map_err(|e| {
        CliError::cli_io_error(format!(
            "failed to read wasm module {}: {e}",
            wasm_path.display()
        ))
    })?;
    let signer = load_guard_module_signer(seed_file)?;
    let signed = sign_module(&signer, &wasm_bytes, name, version).map_err(|e| {
        CliError::manifest_signature_error(format!("failed to sign guard module: {e}"))
    })?;

    let wasm_path_str = wasm_path_to_str(wasm_path)?;
    let sidecar_path = write_signature_sidecar(wasm_path_str, &signed)
        .map_err(map_signature_sidecar_write_error)?;

    println!("signed {}", wasm_path.display());
    println!("  sidecar:   {}", sidecar_path.display());
    println!("  signer:    {}", signed.signer.to_hex());
    println!("  module:    {name}@{version}");
    println!("  digest:    {}", signed.module_hash);

    Ok(())
}

/// `chio guard verify`: admit a `.wasm` module under its sidecar.
///
/// The adjacent `guard-manifest.yaml` supplies the expected name, version
/// and signer pin; `trusted_keys` (at least one `pk1.` key) is the host's
/// trusted guard module key set. A missing manifest, sidecar or trusted key
/// refuses. Exits 0 only when the module is admitted.
pub fn cmd_guard_verify(wasm_path: &Path, trusted_keys: &[String]) -> Result<(), CliError> {
    let trusted = trusted_guard_module_keys(trusted_keys)?;
    let wasm_bytes = fs::read(wasm_path).map_err(|e| {
        CliError::cli_io_error(format!(
            "failed to read wasm module {}: {e}",
            wasm_path.display()
        ))
    })?;
    let wasm_path_str = wasm_path_to_str(wasm_path)?;
    if load_signature_sidecar(wasm_path_str)
        .map_err(map_signature_sidecar_load_error)?
        .is_none()
    {
        return Err(CliError::manifest_signature_error(format!(
            "guard module {} is not signed (missing {}.sig sidecar)",
            wasm_path.display(),
            wasm_path.display()
        )));
    }
    let manifest = load_manifest(wasm_path_str).map_err(|e| {
        CliError::manifest_schema_error(format!(
            "failed to load adjacent guard-manifest.yaml for {}: {e}",
            wasm_path.display()
        ))
    })?;
    let verified =
        verify_guard_signature(wasm_path_str, wasm_bytes, &manifest, &trusted).map_err(|e| {
            CliError::manifest_signature_error(format!(
                "signature verification failed for {}: {e}",
                wasm_path.display()
            ))
        })?;

    println!("verified {}", wasm_path.display());
    println!("  signer:    {}", manifest.signer.to_hex());
    println!("  module:    {}@{}", manifest.name, manifest.version);
    println!("  digest:    {}", verified.module_hash());

    Ok(())
}

/// Parse the operator's trusted guard module keys (`pk1.` text). An empty
/// set is refused.
pub(crate) fn trusted_guard_module_keys(
    keys: &[String],
) -> Result<TrustedGuardModuleKeys, CliError> {
    let keys = keys
        .iter()
        .map(|key| PublicKey::from_text(key).map_err(CliError::from))
        .collect::<Result<Vec<_>, _>>()?;
    TrustedGuardModuleKeys::new(keys).map_err(|e| {
        CliError::manifest_signature_error(format!("trusted guard module keys refused: {e}"))
    })
}

fn wasm_path_to_str(path: &Path) -> Result<&str, CliError> {
    path.to_str().ok_or_else(|| {
        CliError::manifest_schema_error(format!("wasm path is not valid UTF-8: {}", path.display()))
    })
}

fn map_signature_sidecar_write_error(error: WasmGuardError) -> CliError {
    match error {
        WasmGuardError::ManifestLoad { .. } => {
            CliError::cli_io_error(format!("failed to write signature sidecar: {error}"))
        }
        other => CliError::manifest_signature_error(format!(
            "failed to write signature sidecar: {other}"
        )),
    }
}

fn map_signature_sidecar_load_error(error: WasmGuardError) -> CliError {
    match error {
        WasmGuardError::InputFile { .. } => {
            CliError::cli_io_error(format!("failed to load signature sidecar: {error}"))
        }
        other => {
            CliError::manifest_signature_error(format!("failed to load signature sidecar: {other}"))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fmt::Display;
    use std::path::PathBuf;

    use chio_keyring::seed_file::RoleSeed;

    use super::*;

    const MINIMAL_WASM: &[u8] = b"\x00asm\x01\x00\x00\x00";
    const CLI_IO_CODE: &str = "urn:chio:error:cli:io";
    const MANIFEST_SCHEMA_INVALID_CODE: &str = "urn:chio:error:manifest:schema-invalid";
    const MANIFEST_SIGNATURE_INVALID_CODE: &str = "urn:chio:error:manifest:signature-invalid";

    fn write_minimal_wasm(dir: &Path, filename: &str) -> PathBuf {
        let p = dir.join(filename);
        fs::write(&p, MINIMAL_WASM).unwrap();
        p
    }

    fn write_seed(dir: &Path, name: &str, role: AuthorityRole) -> (PathBuf, RoleSeed) {
        let path = dir.join(name);
        let seed = chio_keyring::write_new_seed_file(&path, SeedBinding::Role(role)).unwrap();
        (path, seed)
    }

    fn write_manifest(dir: &Path, wasm: &[u8], signer: &str) {
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(wasm));
        fs::write(
            dir.join("guard-manifest.yaml"),
            format!(
                "name: g\nversion: \"0.1.0\"\nabi_version: \"1\"\nwasm_path: g.wasm\nwasm_sha256: \"{digest}\"\nsigner: \"{signer}\"\n"
            ),
        )
        .unwrap();
    }

    fn assert_registry_error(err: &CliError, expected_code: &str, expected_domain: &str) {
        match err {
            CliError::Chio(chio) => {
                assert_eq!(chio.code().as_str(), expected_code);
                assert_eq!(chio.domain().as_str(), expected_domain);
            }
            other => panic!("expected registry-backed CliError::Chio, got: {other:?}"),
        }
    }

    fn must<T, E: Display>(result: Result<T, E>, context: &str) -> T {
        match result {
            Ok(value) => value,
            Err(err) => panic!("{context}: {err}"),
        }
    }

    fn must_cli_err<T>(result: Result<T, CliError>, context: &str) -> CliError {
        match result {
            Ok(_) => panic!("{context}: expected error"),
            Err(err) => err,
        }
    }

    #[test]
    fn sign_writes_sidecar_naming_the_guard_module_key() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (seed_path, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);

        cmd_guard_sign(&wasm, &seed_path, "g", "0.1.0").unwrap();

        let signed = load_signature_sidecar(wasm.to_str().unwrap())
            .unwrap()
            .expect("sidecar written");
        assert_eq!(signed.signer, seed.key_id());
        assert_eq!(signed.module_name, "g");
        assert_eq!(signed.version, "0.1.0");
        assert_eq!(
            signed.module_hash,
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(MINIMAL_WASM))
        );
    }

    #[test]
    fn sign_refuses_a_seed_bound_to_another_role() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (seed_path, _) = write_seed(dir.path(), "receipt.seed", AuthorityRole::Receipt);
        assert!(cmd_guard_sign(&wasm, &seed_path, "g", "0.1.0").is_err());
        assert!(!dir.path().join("g.wasm.sig").exists());
    }

    #[test]
    fn sign_refuses_a_missing_seed_and_creates_none() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let seed_path = dir.path().join("absent.seed");
        let err = must_cli_err(
            cmd_guard_sign(&wasm, &seed_path, "g", "0.1.0"),
            "sign with a missing seed",
        );
        assert!(err.to_string().contains("chio key generate"), "{err}");
        assert!(!seed_path.exists());
    }

    #[test]
    fn verify_admits_a_signed_module_under_the_pinned_trusted_key() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (seed_path, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);
        cmd_guard_sign(&wasm, &seed_path, "g", "0.1.0").unwrap();
        write_manifest(dir.path(), MINIMAL_WASM, &seed.key_id().to_hex());

        cmd_guard_verify(&wasm, &[seed.public_key().to_text()]).unwrap();
    }

    #[test]
    fn verify_refuses_an_untrusted_signer() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (seed_path, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);
        let (_, other) = write_seed(dir.path(), "other.seed", AuthorityRole::GuardModule);
        cmd_guard_sign(&wasm, &seed_path, "g", "0.1.0").unwrap();
        write_manifest(dir.path(), MINIMAL_WASM, &seed.key_id().to_hex());

        let err = must_cli_err(
            cmd_guard_verify(&wasm, &[other.public_key().to_text()]),
            "verify under another trusted key",
        );
        assert_registry_error(&err, MANIFEST_SIGNATURE_INVALID_CODE, "manifest");
    }

    #[test]
    fn verify_refuses_a_manifest_pinning_another_signer() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (seed_path, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);
        let (_, other) = write_seed(dir.path(), "other.seed", AuthorityRole::GuardModule);
        cmd_guard_sign(&wasm, &seed_path, "g", "0.1.0").unwrap();
        write_manifest(dir.path(), MINIMAL_WASM, &other.key_id().to_hex());

        let err = must_cli_err(
            cmd_guard_verify(
                &wasm,
                &[seed.public_key().to_text(), other.public_key().to_text()],
            ),
            "verify with a manifest pinning another signer",
        );
        assert_registry_error(&err, MANIFEST_SIGNATURE_INVALID_CODE, "manifest");
    }

    #[test]
    fn verify_refuses_without_trusted_keys() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let err = must_cli_err(cmd_guard_verify(&wasm, &[]), "verify with no trust");
        assert_registry_error(&err, MANIFEST_SIGNATURE_INVALID_CODE, "manifest");
    }

    #[test]
    fn verify_fails_when_sidecar_missing() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (_, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);
        let err = must_cli_err(
            cmd_guard_verify(&wasm, &[seed.public_key().to_text()]),
            "verify unsigned wasm",
        );
        assert_registry_error(&err, MANIFEST_SIGNATURE_INVALID_CODE, "manifest");
        assert!(err.to_string().contains("not signed"), "{err}");
    }

    #[test]
    fn verify_reports_sidecar_read_failures_as_cli_io() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (_, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);
        fs::create_dir(dir.path().join("g.wasm.sig")).unwrap();

        let err = must_cli_err(
            cmd_guard_verify(&wasm, &[seed.public_key().to_text()]),
            "verify unreadable sidecar",
        );
        assert_registry_error(&err, CLI_IO_CODE, "cli");
        assert!(
            err.to_string().contains("failed to load signature sidecar"),
            "{err}"
        );
    }

    #[test]
    fn verify_fails_with_cli_io_when_wasm_missing() {
        let dir = must(chio_test_support::private_tempdir(), "create tempdir");
        let (_, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);
        let wasm = dir.path().join("missing.wasm");
        let err = must_cli_err(
            cmd_guard_verify(&wasm, &[seed.public_key().to_text()]),
            "verify missing wasm",
        );
        assert_registry_error(&err, CLI_IO_CODE, "cli");
        assert!(
            err.to_string().contains("failed to read wasm module"),
            "{err}"
        );
    }

    #[test]
    fn verify_fails_with_manifest_schema_when_adjacent_manifest_is_invalid_or_missing() {
        let dir = must(chio_test_support::private_tempdir(), "create tempdir");
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (seed_path, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);
        must(cmd_guard_sign(&wasm, &seed_path, "g", "0.1.0"), "sign wasm");
        let trusted = [seed.public_key().to_text()];

        let err = must_cli_err(cmd_guard_verify(&wasm, &trusted), "verify without manifest");
        assert_registry_error(&err, MANIFEST_SCHEMA_INVALID_CODE, "manifest");

        must(
            fs::write(dir.path().join("guard-manifest.yaml"), "name: ["),
            "write invalid manifest",
        );
        let err = must_cli_err(cmd_guard_verify(&wasm, &trusted), "verify invalid manifest");
        assert_registry_error(&err, MANIFEST_SCHEMA_INVALID_CODE, "manifest");
        assert!(
            err.to_string()
                .contains("failed to load adjacent guard-manifest.yaml"),
            "{err}"
        );
    }

    #[test]
    fn verify_fails_when_wasm_bytes_tampered_after_signing() {
        let dir = chio_test_support::private_tempdir().unwrap();
        let wasm = write_minimal_wasm(dir.path(), "g.wasm");
        let (seed_path, seed) = write_seed(dir.path(), "guard.seed", AuthorityRole::GuardModule);
        cmd_guard_sign(&wasm, &seed_path, "g", "0.1.0").unwrap();
        write_manifest(dir.path(), MINIMAL_WASM, &seed.key_id().to_hex());

        let mut tampered = MINIMAL_WASM.to_vec();
        tampered.push(0xAA);
        fs::write(&wasm, &tampered).unwrap();

        let err = must_cli_err(
            cmd_guard_verify(&wasm, &[seed.public_key().to_text()]),
            "verify tampered wasm",
        );
        assert_registry_error(&err, MANIFEST_SIGNATURE_INVALID_CODE, "manifest");
    }
}
