//! Guard manifest parsing, module admission and ABI version gating.
//!
//! Each WASM guard is shipped alongside a `guard-manifest.yaml` that declares
//! its name, version, ABI version, WASM binary path, expected SHA-256 hash,
//! the [`KeyId`] of its publisher and optional configuration. The functions
//! in this module load and validate the manifest before the guard is
//! instantiated.
//!
//! # Signing
//!
//! Every module is signed. The publisher signs the four-member module
//! statement (`module_hash`, `module_name`, `signer`, `version`) with
//! ML-DSA-87 under the `chio.wasm-module.v1` wrapper, which only the
//! [`AuthorityRole::GuardModule`] role may sign. The signature travels in a
//! `.wasm.sig` sidecar next to the binary ([`SignedWasmModule`]).
//!
//! The host supplies its trusted guard module keys
//! ([`TrustedGuardModuleKeys`]) from its own configuration. The manifest pin,
//! the sidecar signer and the host set must agree, the module bytes must hash
//! to the signed digest, and the signature must verify before a
//! [`VerifiedModule`] exists. Backends are built only from a verified module.
//! There is no unsigned mode.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_core::crypto::{
    ensure_schema_role, sign_wrapped_for_identity, verify_wrapped, AuthorityRole, KeyId, KeySet,
    PublicKey, RoleSigner, Signature, Signer,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::WasmGuardError;

// Constants

/// ABI versions supported by this version of the WASM guard runtime.
pub const SUPPORTED_ABI_VERSIONS: &[&str] = &["1"];

/// WIT world supported by this version of the Component Model guard runtime.
pub const REQUIRED_WIT_WORLD: &str = "chio:guard/guard@0.2.0";

/// Operator-facing migration guide for 0.1.x WIT guard components.
pub const WIT_WORLD_MIGRATION_GUIDE: &str = "docs/guards/MIGRATION-0.1-to-0.2.md";

/// Well-known filename for the guard manifest.
pub const MANIFEST_FILENAME: &str = "guard-manifest.yaml";

/// Suffix appended to the `.wasm` filename to produce the signature sidecar
/// path (i.e., `my-guard.wasm` -> `my-guard.wasm.sig`).
pub const SIGNATURE_SUFFIX: &str = ".sig";

/// Signing-wrapper schema id of a signed WASM guard module.
pub const WASM_MODULE_SCHEMA: &str = "chio.wasm-module.v1";

/// Longest `module_name` a module statement may carry, in characters.
pub const MAX_MODULE_NAME_CHARS: usize = 256;

/// Longest `version` a module statement may carry, in characters.
pub const MAX_MODULE_VERSION_CHARS: usize = 64;

// GuardManifest

/// Parsed representation of a `guard-manifest.yaml` file.
///
/// The manifest lives in the same directory as the `.wasm` binary and carries
/// integrity and versioning metadata that the loader verifies before
/// instantiation. Unknown members, including the retired
/// `signer_public_key` and `allow_unsigned`, are refused.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardManifest {
    /// Human-readable guard name (e.g. "pii-scanner").
    pub name: String,
    /// Semantic version of the guard (e.g. "1.0.0").
    pub version: String,
    /// ABI version the guard was compiled against (must be in
    /// [`SUPPORTED_ABI_VERSIONS`]).
    pub abi_version: String,
    /// WIT world the guard component was compiled against.
    ///
    /// Loading enforces [`REQUIRED_WIT_WORLD`] fail-closed so 0.1.x components
    /// cannot be admitted silently after the WIT bump.
    #[serde(default)]
    pub wit_world: Option<String>,
    /// Relative or absolute path to the `.wasm` binary.
    pub wasm_path: String,
    /// Hex-encoded SHA-256 digest of the `.wasm` binary.
    pub wasm_sha256: String,
    /// Optional guard-specific configuration key-value pairs.
    #[serde(default)]
    pub config: HashMap<String, String>,
    /// Key id of the publisher the operator expects to have signed the
    /// module. It must also be in the host's [`TrustedGuardModuleKeys`].
    pub signer: KeyId,
}

// SignedWasmModule

/// The `.wasm.sig` sidecar: the four-member module statement and its
/// signature.
///
/// Only the statement members enter the signature preimage. The sidecar
/// carries no key, suite or side table; the verifier resolves `signer`
/// against the host's trusted guard module keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWasmModule {
    /// SHA-256 of the signed `.wasm` bytes: 64 lowercase hex characters.
    pub module_hash: String,
    /// Module name, 1 to 256 characters.
    pub module_name: String,
    /// Module version, 1 to 64 characters.
    pub version: String,
    /// Key id of the publisher that signed the statement.
    pub signer: KeyId,
    /// ML-DSA-87 signature over the `chio.wasm-module.v1` wrapper of the
    /// canonical statement.
    pub signature: Signature,
}

/// The canonical signed statement of a module.
#[derive(Serialize)]
struct ModuleStatement<'a> {
    module_hash: &'a str,
    module_name: &'a str,
    signer: &'a KeyId,
    version: &'a str,
}

impl SignedWasmModule {
    fn statement(&self) -> ModuleStatement<'_> {
        ModuleStatement {
            module_hash: &self.module_hash,
            module_name: &self.module_name,
            signer: &self.signer,
            version: &self.version,
        }
    }
}

// Trusted keys

/// Guard module publisher keys supplied by host configuration
/// (`trusted_guard_module_keys`).
///
/// Never populate this set from a manifest, sidecar or downloaded config.
/// An empty set is refused at construction, so no loader runs without one.
#[derive(Debug, Clone)]
pub struct TrustedGuardModuleKeys(KeySet);

impl TrustedGuardModuleKeys {
    /// Index the configured keys by id. Refuses an empty set and a key
    /// given twice.
    pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Result<Self, WasmGuardError> {
        let keys = KeySet::from_untrusted_keys(keys).map_err(|error| {
            WasmGuardError::SignatureVerification(format!(
                "trusted guard module keys rejected: {error}"
            ))
        })?;
        if keys.is_empty() {
            return Err(WasmGuardError::GuardModuleTrustedSignersUnconfigured);
        }
        Ok(Self(keys))
    }

    fn resolve(&self, signer: &KeyId) -> Result<&PublicKey, WasmGuardError> {
        self.0
            .get(signer)
            .ok_or_else(|| WasmGuardError::GuardModuleSignerUntrusted(signer.to_hex()))
    }
}

// VerifiedModule

/// Module bytes whose publisher signature verified under a trusted guard
/// module key, with the identity the signature covers.
///
/// Only [`verify_signed_module`] constructs this value. Backends take their
/// bytes from it, so the bytes that were hashed and verified are the bytes
/// that are compiled.
#[derive(Debug, Clone)]
pub struct VerifiedModule {
    bytes: Arc<[u8]>,
    signer: KeyId,
    module_hash: String,
    name: String,
    version: String,
}

impl VerifiedModule {
    /// The verified module bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Key id of the trusted publisher that signed the module.
    #[must_use]
    pub fn signer(&self) -> &KeyId {
        &self.signer
    }

    /// Lowercase hex SHA-256 of [`Self::bytes`].
    #[must_use]
    pub fn module_hash(&self) -> &str {
        &self.module_hash
    }

    /// Signed module name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Signed module version.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }
}

// Public functions

/// Load and parse a `guard-manifest.yaml` from the parent directory of the
/// given WASM file path.
///
/// For example, if `wasm_path` is `/opt/guards/pii/pii.wasm`, this function
/// reads `/opt/guards/pii/guard-manifest.yaml`.
pub fn load_manifest(wasm_path: &str) -> Result<GuardManifest, WasmGuardError> {
    let wasm = Path::new(wasm_path);
    let parent = wasm.parent().ok_or_else(|| WasmGuardError::ManifestLoad {
        path: wasm_path.to_string(),
        reason: "wasm path has no parent directory".to_string(),
    })?;

    let manifest_path = parent.join(MANIFEST_FILENAME);
    let contents = crate::input::read_file(&manifest_path, crate::input::MAX_DOCUMENT_BYTES)
        .map_err(|source| WasmGuardError::InputFile {
            path: manifest_path,
            source,
        })?;
    parse_manifest(&contents)
}

/// Parse `guard-manifest.yaml` bytes already held in memory, for example the
/// guard manifest layer of a registry artifact.
///
/// Applies the same strict decode as [`load_manifest`]: duplicate keys,
/// unknown members and a missing `signer` are refused, and the WIT world
/// gate runs. Oversized input is refused before decoding.
pub fn parse_manifest(contents: &[u8]) -> Result<GuardManifest, WasmGuardError> {
    if contents.len() > crate::input::MAX_DOCUMENT_BYTES {
        return Err(WasmGuardError::ManifestLoad {
            path: MANIFEST_FILENAME.to_string(),
            reason: "guard manifest exceeds byte limit".to_string(),
        });
    }
    // Value's Mapping decoder rejects duplicate keys, including config and
    // ignored fields, before the typed manifest can project the document.
    let value: yaml_serde::Value =
        yaml_serde::from_slice(contents).map_err(crate::ManifestYamlError::from)?;
    let manifest: GuardManifest =
        yaml_serde::from_value(value).map_err(crate::ManifestYamlError::from)?;
    verify_wit_world(manifest.wit_world.as_deref())?;
    Ok(manifest)
}

/// Verify that the SHA-256 digest of `wasm_bytes` matches the
/// hex-encoded `expected_hex` string from the manifest.
pub fn verify_wasm_hash(wasm_bytes: &[u8], expected_hex: &str) -> Result<(), WasmGuardError> {
    let actual_hex = module_hash_hex(wasm_bytes);
    if actual_hex != expected_hex {
        return Err(WasmGuardError::HashMismatch {
            expected: expected_hex.to_string(),
            actual: actual_hex,
        });
    }
    Ok(())
}

pub fn verify_abi_version(version: &str) -> Result<(), WasmGuardError> {
    if SUPPORTED_ABI_VERSIONS.contains(&version) {
        Ok(())
    } else {
        Err(WasmGuardError::UnsupportedAbiVersion {
            version: version.to_string(),
            supported: SUPPORTED_ABI_VERSIONS.join(", "),
        })
    }
}

pub fn verify_wit_world(wit_world: Option<&str>) -> Result<(), WasmGuardError> {
    match wit_world.map(str::trim).filter(|world| !world.is_empty()) {
        Some(REQUIRED_WIT_WORLD) => Ok(()),
        Some(world) => Err(WasmGuardError::UnsupportedWitWorld {
            declared: format!("\"{world}\""),
            required: REQUIRED_WIT_WORLD.to_string(),
            migration: WIT_WORLD_MIGRATION_GUIDE,
        }),
        None => Err(WasmGuardError::UnsupportedWitWorld {
            declared: "<missing>".to_string(),
            required: REQUIRED_WIT_WORLD.to_string(),
            migration: WIT_WORLD_MIGRATION_GUIDE,
        }),
    }
}

// Signing and verification

fn module_hash_hex(wasm_bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(wasm_bytes))
}

fn check_statement_shape(
    module_hash: &str,
    module_name: &str,
    version: &str,
) -> Result<(), WasmGuardError> {
    let hash_ok = module_hash.len() == 64
        && module_hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !hash_ok {
        return Err(WasmGuardError::SignatureVerification(
            "module_hash must be 64 lowercase hex characters".to_string(),
        ));
    }
    let name_chars = module_name.chars().count();
    if name_chars == 0 || name_chars > MAX_MODULE_NAME_CHARS {
        return Err(WasmGuardError::SignatureVerification(format!(
            "module_name must be 1 to {MAX_MODULE_NAME_CHARS} characters"
        )));
    }
    let version_chars = version.chars().count();
    if version_chars == 0 || version_chars > MAX_MODULE_VERSION_CHARS {
        return Err(WasmGuardError::SignatureVerification(format!(
            "version must be 1 to {MAX_MODULE_VERSION_CHARS} characters"
        )));
    }
    Ok(())
}

/// Sign `wasm_bytes` as module `module_name` at `version`.
///
/// `signer` must be bound to [`AuthorityRole::GuardModule`]; any other role
/// is refused before signing. The statement names the signer's current key
/// id, and the signature is checked against that key.
pub fn sign_module(
    signer: &RoleSigner,
    wasm_bytes: &[u8],
    module_name: &str,
    version: &str,
) -> Result<SignedWasmModule, WasmGuardError> {
    if signer.role() != AuthorityRole::GuardModule {
        return Err(WasmGuardError::ModuleSigning(format!(
            "module signer holds role {} instead of {}",
            signer.role(),
            AuthorityRole::GuardModule
        )));
    }
    let module_hash = module_hash_hex(wasm_bytes);
    check_statement_shape(&module_hash, module_name, version)?;
    let key = signer
        .public_key()
        .map_err(|error| WasmGuardError::ModuleSigning(error.to_string()))?;
    let signer_id = key.id();
    let statement = ModuleStatement {
        module_hash: &module_hash,
        module_name,
        signer: &signer_id,
        version,
    };
    let (outcome, _) = sign_wrapped_for_identity(signer, &key, WASM_MODULE_SCHEMA, &statement)
        .map_err(|error| WasmGuardError::ModuleSigning(error.to_string()))?;
    Ok(SignedWasmModule {
        module_hash,
        module_name: module_name.to_string(),
        version: version.to_string(),
        signer: signer_id,
        signature: outcome.signature,
    })
}

/// Admit `wasm_bytes` under the sidecar `signed`.
///
/// Checks, in order: the schema is a guard module schema; the statement
/// shape; the sidecar signer is `expected_signer`; `expected_signer`
/// resolves in `trusted` (`guard_module_signer_untrusted` otherwise); the
/// signed name and version equal the expected ones; the bytes hash to the
/// signed `module_hash`; the signature verifies under the resolved key.
/// Nothing is instantiated here.
pub fn verify_signed_module(
    wasm_bytes: Vec<u8>,
    signed: &SignedWasmModule,
    expected_name: &str,
    expected_version: &str,
    expected_signer: &KeyId,
    trusted: &TrustedGuardModuleKeys,
) -> Result<VerifiedModule, WasmGuardError> {
    ensure_schema_role(WASM_MODULE_SCHEMA, AuthorityRole::GuardModule)
        .map_err(|error| WasmGuardError::SignatureVerification(error.to_string()))?;
    check_statement_shape(&signed.module_hash, &signed.module_name, &signed.version)?;
    if signed.signer != *expected_signer {
        return Err(WasmGuardError::SignatureVerification(format!(
            "sidecar signer {} does not match the pinned signer {expected_signer}",
            signed.signer
        )));
    }
    let pinned = trusted.resolve(expected_signer)?;
    if signed.module_name != expected_name {
        return Err(WasmGuardError::SignatureVerification(format!(
            "signature sidecar module_name {:?} does not match expected name {expected_name:?}",
            signed.module_name
        )));
    }
    if signed.version != expected_version {
        return Err(WasmGuardError::SignatureVerification(format!(
            "signature sidecar version {:?} does not match expected version {expected_version:?}",
            signed.version
        )));
    }
    let actual_hash = module_hash_hex(&wasm_bytes);
    if actual_hash != signed.module_hash {
        return Err(WasmGuardError::HashMismatch {
            expected: signed.module_hash.clone(),
            actual: actual_hash,
        });
    }
    verify_wrapped(
        pinned,
        WASM_MODULE_SCHEMA,
        &signed.statement(),
        &signed.signature,
    )
    .map_err(|error| {
        WasmGuardError::SignatureVerification(format!("module signature rejected: {error}"))
    })?;
    Ok(VerifiedModule {
        bytes: Arc::from(wasm_bytes),
        signer: signed.signer,
        module_hash: actual_hash,
        name: signed.module_name.clone(),
        version: signed.version.clone(),
    })
}

/// Compute the path at which the signature sidecar for `wasm_path` lives.
///
/// For example, given `/opt/guards/pii/pii.wasm` this returns
/// `/opt/guards/pii/pii.wasm.sig`.
pub fn signature_sidecar_path(wasm_path: &str) -> PathBuf {
    // Append the suffix to the whole path (not just the extension) so that
    // "foo.wasm" becomes "foo.wasm.sig" rather than "foo.sig".
    let mut combined = PathBuf::from(wasm_path).into_os_string();
    combined.push(SIGNATURE_SUFFIX);
    PathBuf::from(combined)
}

/// Load a signature sidecar from the path returned by
/// [`signature_sidecar_path`]. Returns `Ok(None)` if the sidecar does not
/// exist (so callers can distinguish "missing" from "corrupt").
pub fn load_signature_sidecar(wasm_path: &str) -> Result<Option<SignedWasmModule>, WasmGuardError> {
    let sidecar = signature_sidecar_path(wasm_path);
    let contents = match crate::input::read_file(&sidecar, crate::input::MAX_DOCUMENT_BYTES) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(WasmGuardError::InputFile {
                path: sidecar,
                source,
            })
        }
    };
    let signed: SignedWasmModule = crate::input::decode(&contents)?;
    Ok(Some(signed))
}

/// Serialize the sidecar to JSON and write it to [`signature_sidecar_path`].
pub fn write_signature_sidecar(
    wasm_path: &str,
    signed: &SignedWasmModule,
) -> Result<PathBuf, WasmGuardError> {
    let sidecar = signature_sidecar_path(wasm_path);
    let contents = serde_json::to_string_pretty(signed)
        .map_err(|e| WasmGuardError::ManifestParse(e.to_string()))?;
    std::fs::write(&sidecar, contents).map_err(|e| WasmGuardError::ManifestLoad {
        path: sidecar.display().to_string(),
        reason: e.to_string(),
    })?;
    Ok(sidecar)
}

/// Admit the module at `wasm_path` under its manifest.
///
/// The `.wasm.sig` sidecar must exist; a module without one is refused.
/// The expected name, version and signer come from the operator's
/// manifest, the trusted keys from host configuration.
pub fn verify_guard_signature(
    wasm_path: &str,
    wasm_bytes: Vec<u8>,
    manifest: &GuardManifest,
    trusted: &TrustedGuardModuleKeys,
) -> Result<VerifiedModule, WasmGuardError> {
    let Some(signed) = load_signature_sidecar(wasm_path)? else {
        return Err(WasmGuardError::SignatureVerification(format!(
            "guard module {wasm_path} is not signed: no {SIGNATURE_SUFFIX} sidecar found"
        )));
    };
    verify_signed_module(
        wasm_bytes,
        &signed,
        &manifest.name,
        &manifest.version,
        &manifest.signer,
        trusted,
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::Keypair;
    use std::io::Write;

    // -- Deserialization tests ------------------------------------------------

    const TEST_SIGNER_HEX: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn manifest_deserializes_from_valid_yaml() {
        let yaml = format!(
            r#"
name: pii-scanner
version: "1.0.0"
abi_version: "1"
wit_world: "chio:guard/guard@0.2.0"
wasm_path: pii.wasm
wasm_sha256: abc123
signer: "{TEST_SIGNER_HEX}"
config:
  threshold: "0.8"
  mode: strict
"#
        );
        let manifest: GuardManifest = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(manifest.name, "pii-scanner");
        assert_eq!(manifest.version, "1.0.0");
        assert_eq!(manifest.abi_version, "1");
        assert_eq!(manifest.wit_world.as_deref(), Some(REQUIRED_WIT_WORLD));
        assert_eq!(manifest.wasm_path, "pii.wasm");
        assert_eq!(manifest.wasm_sha256, "abc123");
        assert_eq!(manifest.signer.to_hex(), TEST_SIGNER_HEX);
        assert_eq!(manifest.config.len(), 2);
        assert_eq!(manifest.config.get("threshold").unwrap(), "0.8");
        assert_eq!(manifest.config.get("mode").unwrap(), "strict");
    }

    #[test]
    fn manifest_deserializes_with_empty_config() {
        let yaml = format!(
            r#"
name: simple-guard
version: "0.1.0"
abi_version: "1"
wit_world: "chio:guard/guard@0.2.0"
wasm_path: simple.wasm
wasm_sha256: deadbeef
signer: "{TEST_SIGNER_HEX}"
"#
        );
        let manifest: GuardManifest = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(manifest.name, "simple-guard");
        assert!(
            manifest.config.is_empty(),
            "config should default to empty HashMap"
        );
    }

    #[test]
    fn manifest_rejects_missing_required_fields() {
        // Missing name
        let yaml = format!(
            r#"
version: "1.0.0"
abi_version: "1"
wasm_sha256: abc123
wasm_path: foo.wasm
signer: "{TEST_SIGNER_HEX}"
"#
        );
        let result = yaml_serde::from_str::<GuardManifest>(&yaml);
        assert!(result.is_err(), "should reject YAML missing 'name'");

        // Missing abi_version
        let yaml = format!(
            r#"
name: test
version: "1.0.0"
wasm_sha256: abc123
wasm_path: foo.wasm
signer: "{TEST_SIGNER_HEX}"
"#
        );
        let result = yaml_serde::from_str::<GuardManifest>(&yaml);
        assert!(result.is_err(), "should reject YAML missing 'abi_version'");

        // Missing wasm_sha256
        let yaml = format!(
            r#"
name: test
version: "1.0.0"
abi_version: "1"
wasm_path: foo.wasm
signer: "{TEST_SIGNER_HEX}"
"#
        );
        let result = yaml_serde::from_str::<GuardManifest>(&yaml);
        assert!(result.is_err(), "should reject YAML missing 'wasm_sha256'");

        // Missing signer
        let yaml = r#"
name: test
version: "1.0.0"
abi_version: "1"
wasm_sha256: abc123
wasm_path: foo.wasm
"#;
        let result = yaml_serde::from_str::<GuardManifest>(yaml);
        assert!(result.is_err(), "should reject YAML missing 'signer'");
    }

    #[test]
    fn manifest_rejects_retired_signing_members_even_when_false_or_null() {
        for extra in [
            "allow_unsigned: false",
            "allow_unsigned: true",
            "signer_public_key: null",
            "signer_public_key: \"aabbccdd\"",
        ] {
            let yaml = format!(
                "name: g\nversion: \"1.0.0\"\nabi_version: \"1\"\nwasm_path: g.wasm\n\
                 wasm_sha256: deadbeef\nsigner: \"{TEST_SIGNER_HEX}\"\n{extra}\n"
            );
            assert!(
                yaml_serde::from_str::<GuardManifest>(&yaml).is_err(),
                "manifest with {extra:?} must be refused"
            );
        }
    }

    #[test]
    fn manifest_rejects_non_canonical_signer_key_id() {
        for signer in [
            TEST_SIGNER_HEX.to_ascii_uppercase(),
            format!("0x{TEST_SIGNER_HEX}"),
            "aabbccdd".to_string(),
        ] {
            let yaml = format!(
                "name: g\nversion: \"1.0.0\"\nabi_version: \"1\"\nwasm_path: g.wasm\n\
                 wasm_sha256: deadbeef\nsigner: \"{signer}\"\n"
            );
            assert!(yaml_serde::from_str::<GuardManifest>(&yaml).is_err());
        }
    }

    // -- verify_wasm_hash tests -----------------------------------------------

    #[test]
    fn verify_wasm_hash_accepts_matching_digest() {
        let data = b"hello wasm module";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let expected = hex::encode(hasher.finalize());

        assert!(verify_wasm_hash(data, &expected).is_ok());
    }

    #[test]
    fn verify_wasm_hash_rejects_mismatching_digest() {
        let data = b"hello wasm module";
        let result = verify_wasm_hash(
            data,
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            WasmGuardError::HashMismatch { expected, actual } => {
                assert_eq!(
                    expected,
                    "0000000000000000000000000000000000000000000000000000000000000000"
                );
                assert!(!actual.is_empty());
                assert_ne!(actual, expected);
            }
            other => panic!("expected HashMismatch, got: {other:?}"),
        }
    }

    // -- verify_abi_version tests ---------------------------------------------

    #[test]
    fn verify_abi_version_accepts_supported_version() {
        assert!(verify_abi_version("1").is_ok());
    }

    #[test]
    fn verify_abi_version_rejects_unsupported_version() {
        let result = verify_abi_version("99");
        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            WasmGuardError::UnsupportedAbiVersion { version, supported } => {
                assert_eq!(version, "99");
                assert_eq!(supported, "1");
            }
            other => panic!("expected UnsupportedAbiVersion, got: {other:?}"),
        }
    }

    // -- load_manifest tests --------------------------------------------------

    #[test]
    fn load_manifest_reads_adjacent_yaml() {
        let dir = tempfile::tempdir().unwrap();

        let manifest_content = format!(
            r#"
name: test-guard
version: "0.1.0"
abi_version: "1"
wit_world: "chio:guard/guard@0.2.0"
wasm_path: test.wasm
wasm_sha256: abcdef0123456789
signer: "{TEST_SIGNER_HEX}"
config:
  key: value
"#
        );
        let manifest_path = dir.path().join(MANIFEST_FILENAME);
        let mut f = std::fs::File::create(&manifest_path).unwrap();
        f.write_all(manifest_content.as_bytes()).unwrap();

        let wasm_path = dir.path().join("test.wasm");
        let manifest = load_manifest(wasm_path.to_str().unwrap()).unwrap();
        assert_eq!(manifest.name, "test-guard");
        assert_eq!(manifest.abi_version, "1");
        assert_eq!(manifest.config.get("key").unwrap(), "value");
    }

    #[test]
    fn load_manifest_returns_error_when_file_missing() {
        let result = load_manifest("/nonexistent/path/guard.wasm");
        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            WasmGuardError::InputFile { path, source } => {
                assert!(
                    path.ends_with("guard-manifest.yaml"),
                    "path should contain manifest filename, got: {}",
                    path.display()
                );
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("expected InputFile, got: {other:?}"),
        }
    }

    // -- Error display tests --------------------------------------------------

    #[test]
    fn error_display_manifest_parse() {
        let err = WasmGuardError::ManifestParse("bad yaml".to_string());
        assert_eq!(err.to_string(), "failed to parse guard manifest: bad yaml");
    }

    #[test]
    fn error_display_hash_mismatch() {
        let err = WasmGuardError::HashMismatch {
            expected: "aaa".to_string(),
            actual: "bbb".to_string(),
        };
        assert_eq!(err.to_string(), "wasm hash mismatch: expected aaa, got bbb");
    }

    #[test]
    fn error_display_unsupported_abi() {
        let err = WasmGuardError::UnsupportedAbiVersion {
            version: "99".to_string(),
            supported: "1".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "unsupported abi_version \"99\" (supported: 1)"
        );
    }

    #[test]
    fn error_display_manifest_load() {
        let err = WasmGuardError::ManifestLoad {
            path: "/foo/bar".to_string(),
            reason: "not found".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "failed to load guard manifest for /foo/bar: not found"
        );
    }

    // -- Signing tests --------------------------------------------------------

    const SIGN_TEST_WASM: &[u8] = b"\x00asm\x01\x00\x00\x00dummy-guard-bytes";

    fn publisher(seed: u8) -> (RoleSigner, PublicKey) {
        let keypair = Keypair::from_seed(&[seed; 32]);
        let key = keypair.public_key();
        (
            RoleSigner::new(AuthorityRole::GuardModule, Arc::new(keypair)),
            key,
        )
    }

    fn trusted(keys: &[&PublicKey]) -> TrustedGuardModuleKeys {
        TrustedGuardModuleKeys::new(keys.iter().map(|key| (*key).clone())).unwrap()
    }

    fn manifest_for(signer: KeyId) -> GuardManifest {
        GuardManifest {
            name: "g".to_string(),
            version: "0.1.0".to_string(),
            abi_version: "1".to_string(),
            wit_world: Some(REQUIRED_WIT_WORLD.to_string()),
            wasm_path: "g.wasm".to_string(),
            wasm_sha256: hex::encode(Sha256::digest(SIGN_TEST_WASM)),
            config: HashMap::new(),
            signer,
        }
    }

    fn verify(
        bytes: &[u8],
        signed: &SignedWasmModule,
        key: &PublicKey,
        keys: &TrustedGuardModuleKeys,
    ) -> Result<VerifiedModule, WasmGuardError> {
        verify_signed_module(bytes.to_vec(), signed, "g", "0.1.0", &key.id(), keys)
    }

    fn error_chain(error: &dyn std::error::Error) -> String {
        let mut text = error.to_string();
        let mut source = error.source();
        while let Some(next) = source {
            text.push_str(" | ");
            text.push_str(&next.to_string());
            source = next.source();
        }
        text
    }

    #[test]
    fn sign_module_round_trips_through_verify_signed_module() {
        let (signer, key) = publisher(7);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        assert_eq!(signed.signer, key.id());
        assert_eq!(
            signed.module_hash,
            hex::encode(Sha256::digest(SIGN_TEST_WASM))
        );

        let verified = verify(SIGN_TEST_WASM, &signed, &key, &trusted(&[&key])).unwrap();
        assert_eq!(verified.bytes(), SIGN_TEST_WASM);
        assert_eq!(verified.signer(), &key.id());
        assert_eq!(verified.module_hash(), signed.module_hash);
        assert_eq!(verified.name(), "g");
        assert_eq!(verified.version(), "0.1.0");

        // The sidecar survives its JSON round trip.
        let wire = serde_json::to_vec(&signed).unwrap();
        let decoded: SignedWasmModule = crate::input::decode(&wire).unwrap();
        verify(SIGN_TEST_WASM, &decoded, &key, &trusted(&[&key])).unwrap();
    }

    #[test]
    fn signature_sidecar_path_appends_sig_suffix() {
        let p = signature_sidecar_path("/opt/guards/pii/pii.wasm");
        assert_eq!(p.to_string_lossy(), "/opt/guards/pii/pii.wasm.sig");
    }

    #[test]
    fn empty_guard_module_trust_is_refused() {
        assert!(matches!(
            TrustedGuardModuleKeys::new(Vec::new()),
            Err(WasmGuardError::GuardModuleTrustedSignersUnconfigured)
        ));
        assert!(WasmGuardError::GuardModuleTrustedSignersUnconfigured
            .to_string()
            .starts_with("guard_module_trusted_signers_unconfigured"));
    }

    #[test]
    fn duplicate_guard_module_trust_is_refused() {
        let (_, key) = publisher(7);
        assert!(TrustedGuardModuleKeys::new([key.clone(), key]).is_err());
    }

    #[test]
    fn untrusted_guard_module_signer_is_refused() {
        let (signer, key) = publisher(7);
        let (_, other) = publisher(8);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        let err = verify(SIGN_TEST_WASM, &signed, &key, &trusted(&[&other])).unwrap_err();
        assert!(matches!(err, WasmGuardError::GuardModuleSignerUntrusted(_)));
        assert!(err.to_string().starts_with("guard_module_signer_untrusted"));
    }

    #[test]
    fn sidecar_signer_other_than_the_pin_is_refused() {
        let (signer, key) = publisher(7);
        let (_, other) = publisher(8);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        let keys = trusted(&[&key, &other]);
        let err = verify(SIGN_TEST_WASM, &signed, &other, &keys).unwrap_err();
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("pinned signer")),
            "{err:?}"
        );
    }

    #[test]
    fn changed_module_bytes_are_refused() {
        let (signer, key) = publisher(7);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        let mut tampered = SIGN_TEST_WASM.to_vec();
        tampered.push(0xAA);
        let err = verify(&tampered, &signed, &key, &trusted(&[&key])).unwrap_err();
        assert!(
            matches!(err, WasmGuardError::HashMismatch { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn changed_module_name_is_refused() {
        let (signer, key) = publisher(7);
        let keys = trusted(&[&key]);
        // A sidecar for another name does not admit this guard.
        let other_name = sign_module(&signer, SIGN_TEST_WASM, "evil", "0.1.0").unwrap();
        let err = verify(SIGN_TEST_WASM, &other_name, &key, &keys).unwrap_err();
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("module_name")),
            "{err:?}"
        );
        // Rewriting the signed name breaks the signature.
        let mut renamed = other_name;
        renamed.module_name = "g".to_string();
        let err = verify(SIGN_TEST_WASM, &renamed, &key, &keys).unwrap_err();
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("rejected")),
            "{err:?}"
        );
    }

    #[test]
    fn changed_module_version_is_refused() {
        let (signer, key) = publisher(7);
        let keys = trusted(&[&key]);
        let other_version = sign_module(&signer, SIGN_TEST_WASM, "g", "0.2.0").unwrap();
        let err = verify(SIGN_TEST_WASM, &other_version, &key, &keys).unwrap_err();
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("version")),
            "{err:?}"
        );
        let mut downgraded = other_version;
        downgraded.version = "0.1.0".to_string();
        let err = verify(SIGN_TEST_WASM, &downgraded, &key, &keys).unwrap_err();
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("rejected")),
            "{err:?}"
        );
    }

    #[test]
    fn forged_signature_is_refused() {
        let (signer, key) = publisher(7);
        let (forger, _) = publisher(9);
        let mut signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        signed.signature = sign_module(&forger, SIGN_TEST_WASM, "g", "0.1.0")
            .unwrap()
            .signature;
        let err = verify(SIGN_TEST_WASM, &signed, &key, &trusted(&[&key])).unwrap_err();
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("rejected")),
            "{err:?}"
        );
    }

    #[test]
    fn guard_module_wrong_role_is_refused() {
        let keypair = Keypair::from_seed(&[7; 32]);
        let key = keypair.public_key();
        let shared: Arc<dyn chio_core::crypto::Signer> = Arc::new(keypair);
        for role in [
            AuthorityRole::Capability,
            AuthorityRole::Receipt,
            AuthorityRole::OperatorConfig,
        ] {
            let signer = RoleSigner::new(role, shared.clone());
            let err = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap_err();
            assert!(matches!(err, WasmGuardError::ModuleSigning(_)), "{err:?}");
            // The role signer itself refuses the guard module wrapper.
            let module_hash = hex::encode(Sha256::digest(SIGN_TEST_WASM));
            let statement = ModuleStatement {
                module_hash: &module_hash,
                module_name: "g",
                signer: &key.id(),
                version: "0.1.0",
            };
            assert!(
                chio_core::crypto::sign_wrapped(&signer, WASM_MODULE_SCHEMA, &statement).is_err()
            );
        }
    }

    #[test]
    fn wasm_sidecar_with_unknown_member_is_refused() {
        let (signer, _) = publisher(7);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        let mut value = serde_json::to_value(&signed).unwrap();
        value["suite"] = serde_json::json!("ml-dsa-87");
        let wire = serde_json::to_vec(&value).unwrap();
        assert!(crate::input::decode::<SignedWasmModule>(&wire).is_err());
    }

    #[test]
    fn wasm_sidecar_with_signer_public_key_member_is_refused() {
        let (signer, key) = publisher(7);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        let mut value = serde_json::to_value(&signed).unwrap();
        value["signer_public_key"] = serde_json::json!(key.to_text());
        let wire = serde_json::to_vec(&value).unwrap();
        assert!(crate::input::decode::<SignedWasmModule>(&wire).is_err());
    }

    #[test]
    fn wasm_statement_with_uppercase_or_0x_module_hash_is_refused() {
        let (signer, key) = publisher(7);
        let keys = trusted(&[&key]);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        for spelling in [
            signed.module_hash.to_ascii_uppercase(),
            format!("0x{}", signed.module_hash),
        ] {
            let mut variant = signed.clone();
            variant.module_hash = spelling;
            let err = verify(SIGN_TEST_WASM, &variant, &key, &keys).unwrap_err();
            assert!(
                matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("module_hash")),
                "{err:?}"
            );
        }
    }

    #[test]
    fn wasm_statement_name_and_version_bounds_are_enforced() {
        let (signer, _) = publisher(7);
        assert!(sign_module(&signer, SIGN_TEST_WASM, "", "0.1.0").is_err());
        assert!(sign_module(&signer, SIGN_TEST_WASM, "g", "").is_err());
        let long_name = "n".repeat(MAX_MODULE_NAME_CHARS + 1);
        assert!(sign_module(&signer, SIGN_TEST_WASM, &long_name, "0.1.0").is_err());
        let long_version = "1".repeat(MAX_MODULE_VERSION_CHARS + 1);
        assert!(sign_module(&signer, SIGN_TEST_WASM, "g", &long_version).is_err());
        let max_name = "n".repeat(MAX_MODULE_NAME_CHARS);
        assert!(sign_module(&signer, SIGN_TEST_WASM, &max_name, "0.1.0").is_ok());
    }

    #[test]
    fn wasm_signature_length_precedes_label_failure() {
        let (signer, _) = publisher(7);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        let mut value = serde_json::to_value(&signed).unwrap();
        // Wrong label and wrong length: the length rule reports first.
        value["signature"] = serde_json::json!("ed25519.AAAA");
        let wire = serde_json::to_vec(&value).unwrap();
        let err = crate::input::decode::<SignedWasmModule>(&wire).unwrap_err();
        let chain = error_chain(&err);
        assert!(chain.contains("wrong length"), "{chain}");
        assert!(!chain.contains("sig1."), "{chain}");
    }

    #[test]
    fn unsigned_module_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let wasm_path = dir.path().join("g.wasm");
        std::fs::write(&wasm_path, SIGN_TEST_WASM).unwrap();
        let (_, key) = publisher(7);

        let err = verify_guard_signature(
            wasm_path.to_str().unwrap(),
            SIGN_TEST_WASM.to_vec(),
            &manifest_for(key.id()),
            &trusted(&[&key]),
        )
        .unwrap_err();
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("not signed")),
            "{err:?}"
        );
    }

    #[test]
    fn leftover_bundle_does_not_admit_unsigned_module() {
        let dir = tempfile::tempdir().unwrap();
        let wasm_path = dir.path().join("g.wasm");
        std::fs::write(&wasm_path, SIGN_TEST_WASM).unwrap();
        std::fs::write(dir.path().join("sigstore-bundle.json"), b"{}").unwrap();
        let (_, key) = publisher(7);

        let err = verify_guard_signature(
            wasm_path.to_str().unwrap(),
            SIGN_TEST_WASM.to_vec(),
            &manifest_for(key.id()),
            &trusted(&[&key]),
        )
        .unwrap_err();
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("not signed")),
            "{err:?}"
        );
    }

    #[test]
    fn verify_guard_signature_accepts_valid_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let wasm_path = dir.path().join("g.wasm");
        std::fs::write(&wasm_path, SIGN_TEST_WASM).unwrap();

        let (signer, key) = publisher(7);
        let signed = sign_module(&signer, SIGN_TEST_WASM, "g", "0.1.0").unwrap();
        write_signature_sidecar(wasm_path.to_str().unwrap(), &signed).unwrap();

        let verified = verify_guard_signature(
            wasm_path.to_str().unwrap(),
            SIGN_TEST_WASM.to_vec(),
            &manifest_for(key.id()),
            &trusted(&[&key]),
        )
        .unwrap();
        assert_eq!(verified.signer(), &key.id());
    }

    #[test]
    fn verify_guard_signature_refuses_malformed_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let wasm_path = dir.path().join("g.wasm");
        std::fs::write(&wasm_path, SIGN_TEST_WASM).unwrap();
        std::fs::write(
            dir.path().join(format!("g.wasm{SIGNATURE_SUFFIX}")),
            b"{not-json",
        )
        .unwrap();
        let (_, key) = publisher(7);

        assert!(verify_guard_signature(
            wasm_path.to_str().unwrap(),
            SIGN_TEST_WASM.to_vec(),
            &manifest_for(key.id()),
            &trusted(&[&key]),
        )
        .is_err());
    }
}
