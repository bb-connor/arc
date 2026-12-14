//! Startup wiring for the guard pipeline.
//!
//! This module provides the integration point where guard manifests meet the
//! kernel pipeline. It exposes two public functions:
//!
//! - [`load_wasm_guards`]: Load and verify WASM guards from configuration
//!   entries with manifest-based integrity checks.
//! - [`build_guard_pipeline`]: Compose a full guard pipeline with correct tier
//!   ordering (HushSpec first, then WASM guards sorted by priority).
//!
//! # Pipeline tiers
//!
//! The guard pipeline is organized in two tiers:
//!
//! - **Tier 1 -- HushSpec-compiled guards**: Deterministic, native Rust guards
//!   compiled from HushSpec policy YAML via `chio_policy::compile_policy()`.
//!   These run first because they are the fastest and most predictable.
//!
//! - **Tier 2 -- WASM guards**: Guards loaded from `.wasm` modules, sorted by
//!   priority (lower values first). Within the same priority, non-advisory
//!   guards run before advisory guards.

use std::sync::Arc;

use chio_config::schema::WasmGuardEntry;
use chio_kernel::Guard;
use wasmtime::Engine;

use crate::abi::WasmGuardAbi;
use crate::error::WasmGuardError;
use crate::manifest::{self, TrustedGuardModuleKeys};
use crate::runtime::guard::WasmGuard;
use crate::runtime::wasmtime_backend::{WasmtimeBackend, DEFAULT_MAX_MODULE_SIZE};

/// Load WASM guards from [`WasmGuardEntry`] configs with manifest verification.
///
/// Entries are sorted by priority (lower first) before loading. Non-advisory
/// guards are loaded before advisory guards at equal priority.
///
/// Each module is admitted under its manifest pin, its `.wasm.sig` sidecar
/// and the host's `trusted` guard module keys before a backend is built from
/// the verified bytes. The configured entry name must equal the verified
/// module name.
pub fn load_wasm_guards(
    entries: &[WasmGuardEntry],
    engine: Arc<Engine>,
    trusted: &TrustedGuardModuleKeys,
) -> Result<Vec<WasmGuard>, WasmGuardError> {
    let mut sorted: Vec<WasmGuardEntry> = entries.to_vec();
    // Priority ascending first, advisory flag as tie-breaker so the documented
    // ordering ("priority ascending, advisory as tie-breaker") holds instead of
    // partitioning non-advisory guards ahead of all advisory ones regardless
    // of numeric priority.
    sorted.sort_by_key(|e| (e.priority, e.advisory as u8));

    let mut guards = Vec::with_capacity(sorted.len());

    for entry in &sorted {
        let guard_manifest = manifest::load_manifest(&entry.path)?;
        manifest::verify_abi_version(&guard_manifest.abi_version)?;

        let wasm_bytes =
            crate::input::read_file(std::path::Path::new(&entry.path), DEFAULT_MAX_MODULE_SIZE)
                .map_err(|source| WasmGuardError::InputFile {
                    path: entry.path.clone().into(),
                    source,
                })?;

        manifest::verify_wasm_hash(&wasm_bytes, &guard_manifest.wasm_sha256)?;
        let module =
            manifest::verify_guard_signature(&entry.path, wasm_bytes, &guard_manifest, trusted)?;
        if module.name() != entry.name {
            return Err(WasmGuardError::SignatureVerification(format!(
                "configured guard name {:?} does not match verified module name {:?}",
                entry.name,
                module.name()
            )));
        }

        let mut backend =
            WasmtimeBackend::with_engine_and_config(engine.clone(), guard_manifest.config.clone());
        backend.load_module(module.bytes(), entry.fuel_limit)?;

        let guard = WasmGuard::new_with_metadata(
            entry.name.clone(),
            guard_manifest.version.clone(),
            Box::new(backend),
            entry.advisory,
            Some(guard_manifest.wasm_sha256.clone()),
        );

        guards.push(guard);
    }

    Ok(guards)
}

/// Build a complete guard pipeline with the correct tier ordering.
///
/// The `hushspec_guards` parameter accepts pre-compiled HushSpec guards
/// (from `chio_policy::compile_policy().guards`). Pass an empty `Vec` if no
/// HushSpec policy is configured.
pub fn build_guard_pipeline(
    hushspec_guards: Vec<Box<dyn Guard>>,
    wasm_guards: Vec<WasmGuard>,
) -> Vec<Box<dyn Guard>> {
    let mut pipeline: Vec<Box<dyn Guard>> = Vec::new();

    // Tier 1: HushSpec guards
    pipeline.extend(hushspec_guards);

    // Tier 2: WASM guards (already sorted by load_wasm_guards)
    for g in wasm_guards {
        pipeline.push(Box::new(g));
    }

    pipeline
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
    use chio_kernel::{GuardContext, GuardDecision, KernelError};
    use sha2::{Digest, Sha256};
    use std::io::Write;

    /// Minimal valid WASM module bytes (an empty module).
    const MINIMAL_WASM: &[u8] = b"\x00asm\x01\x00\x00\x00";

    /// Compute SHA-256 hex digest of the given bytes.
    fn sha256_hex(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hex::encode(hasher.finalize())
    }

    fn publisher(seed: u8) -> RoleSigner {
        RoleSigner::new(
            AuthorityRole::GuardModule,
            Arc::new(Keypair::from_seed(&[seed; 32])),
        )
    }

    fn pin(signer: &RoleSigner) -> chio_core::crypto::PublicKey {
        chio_core::crypto::Signer::public_key(signer).unwrap()
    }

    /// The host trust used by every test: the seed-41 publisher.
    fn host_trust() -> TrustedGuardModuleKeys {
        TrustedGuardModuleKeys::new([pin(&publisher(41))]).unwrap()
    }

    /// Write a guard manifest YAML pinned to the seed-41 publisher.
    fn write_manifest(dir: &std::path::Path, name: &str, wasm_filename: &str, wasm_sha256: &str) {
        write_manifest_with_config(dir, name, wasm_filename, wasm_sha256, "1", "");
    }

    /// Write a guard manifest YAML to the given directory with custom ABI
    /// version and optional config block.
    fn write_manifest_with_config(
        dir: &std::path::Path,
        name: &str,
        wasm_filename: &str,
        wasm_sha256: &str,
        abi_version: &str,
        config_yaml: &str,
    ) {
        let manifest_content = format!(
            "name: {name}\n\
             version: \"1.0.0\"\n\
             abi_version: \"{abi_version}\"\n\
             wit_world: \"{wit_world}\"\n\
             wasm_path: {wasm_filename}\n\
             wasm_sha256: {wasm_sha256}\n\
             signer: \"{signer}\"\n\
             {config_yaml}",
            wit_world = crate::manifest::REQUIRED_WIT_WORLD,
            signer = pin(&publisher(41)).id().to_hex(),
        );
        let manifest_path = dir.join(crate::manifest::MANIFEST_FILENAME);
        let mut f = std::fs::File::create(&manifest_path).unwrap();
        f.write_all(manifest_content.as_bytes()).unwrap();
    }

    /// Sign `bytes` as `name` 1.0.0 and write the sidecar next to `wasm_path`.
    fn write_sidecar(wasm_path: &str, bytes: &[u8], name: &str, signer: &RoleSigner) {
        let signed = crate::manifest::sign_module(signer, bytes, name, "1.0.0").unwrap();
        crate::manifest::write_signature_sidecar(wasm_path, &signed).unwrap();
    }

    /// Create a temp directory with a minimal WASM module, a valid manifest
    /// and a sidecar signed by the trusted publisher.
    /// Returns (dir, wasm_path, wasm_sha256).
    fn create_guard_dir(suffix: &str, name: &str) -> (tempfile::TempDir, String, String) {
        let dir = tempfile::Builder::new()
            .prefix(&format!("chio_wiring_{suffix}_"))
            .tempdir()
            .unwrap();
        let wasm_path = dir.path().join("guard.wasm");
        std::fs::write(&wasm_path, MINIMAL_WASM).unwrap();
        let hash = sha256_hex(MINIMAL_WASM);
        write_manifest(dir.path(), name, "guard.wasm", &hash);
        let path_str = wasm_path.to_str().unwrap().to_string();
        write_sidecar(&path_str, MINIMAL_WASM, name, &publisher(41));
        (dir, path_str, hash)
    }

    fn make_entry(name: &str, path: &str, priority: u32, advisory: bool) -> WasmGuardEntry {
        WasmGuardEntry {
            name: name.to_string(),
            path: path.to_string(),
            fuel_limit: 10_000_000,
            priority,
            advisory,
        }
    }

    // -----------------------------------------------------------------------
    // Priority sorting tests
    // -----------------------------------------------------------------------

    #[test]
    fn entries_sorted_by_priority_before_loading() {
        let (_d1, p1, _) = create_guard_dir("prio_500", "guard-500");
        let (_d2, p2, _) = create_guard_dir("prio_100", "guard-100");
        let (_d3, p3, _) = create_guard_dir("prio_300", "guard-300");

        let entries = vec![
            make_entry("guard-500", &p1, 500, false),
            make_entry("guard-100", &p2, 100, false),
            make_entry("guard-300", &p3, 300, false),
        ];

        let engine = Arc::new(Engine::default());
        let guards = load_wasm_guards(&entries, engine, &host_trust()).unwrap();

        assert_eq!(guards.len(), 3);
        assert_eq!(guards[0].name(), "guard-100");
        assert_eq!(guards[1].name(), "guard-300");
        assert_eq!(guards[2].name(), "guard-500");
    }

    // -----------------------------------------------------------------------
    // Advisory ordering tests
    // -----------------------------------------------------------------------

    #[test]
    fn advisory_guards_placed_after_non_advisory_at_same_priority() {
        let (_d1, p1, _) = create_guard_dir("adv_yes", "advisory-guard");
        let (_d2, p2, _) = create_guard_dir("adv_no", "normal-guard");

        let entries = vec![
            make_entry("advisory-guard", &p1, 100, true),
            make_entry("normal-guard", &p2, 100, false),
        ];

        let engine = Arc::new(Engine::default());
        let guards = load_wasm_guards(&entries, engine, &host_trust()).unwrap();

        assert_eq!(guards.len(), 2);
        assert_eq!(guards[0].name(), "normal-guard");
        assert_eq!(guards[1].name(), "advisory-guard");
    }

    // -----------------------------------------------------------------------
    // Manifest config passthrough test
    // -----------------------------------------------------------------------

    #[test]
    fn manifest_config_passed_through_to_backend() {
        let dir = tempfile::Builder::new()
            .prefix("chio_wiring_config_")
            .tempdir()
            .unwrap();
        let wasm_path = dir.path().join("guard.wasm");
        std::fs::write(&wasm_path, MINIMAL_WASM).unwrap();
        let hash = sha256_hex(MINIMAL_WASM);
        write_manifest_with_config(
            dir.path(),
            "config-guard",
            "guard.wasm",
            &hash,
            "1",
            "config:\n  threshold: \"0.8\"\n  mode: strict\n",
        );
        write_sidecar(
            wasm_path.to_str().unwrap(),
            MINIMAL_WASM,
            "config-guard",
            &publisher(41),
        );

        let entries = vec![make_entry(
            "config-guard",
            wasm_path.to_str().unwrap(),
            100,
            false,
        )];

        let engine = Arc::new(Engine::default());
        let guards = load_wasm_guards(&entries, engine, &host_trust()).unwrap();

        assert_eq!(guards.len(), 1);
        // The guard was loaded successfully with the manifest config.
        // Config values are passed to the backend constructor (WasmtimeBackend::with_engine_and_config).
        // We verify the guard was created with the correct manifest SHA-256.
        assert_eq!(guards[0].manifest_sha256().as_deref(), Some(hash.as_str()));
    }

    // -----------------------------------------------------------------------
    // SHA-256 mismatch test
    // -----------------------------------------------------------------------

    #[test]
    fn sha256_mismatch_returns_error() {
        let dir = tempfile::Builder::new()
            .prefix("chio_wiring_hashmismatch_")
            .tempdir()
            .unwrap();
        let wasm_path = dir.path().join("guard.wasm");
        std::fs::write(&wasm_path, MINIMAL_WASM).unwrap();
        // Write manifest with wrong hash
        write_manifest(
            dir.path(),
            "bad-hash-guard",
            "guard.wasm",
            "0000000000000000000000000000000000000000000000000000000000000000",
        );

        let entries = vec![make_entry(
            "bad-hash-guard",
            wasm_path.to_str().unwrap(),
            100,
            false,
        )];

        let engine = Arc::new(Engine::default());
        let result = load_wasm_guards(&entries, engine, &host_trust());

        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            WasmGuardError::HashMismatch { .. } => {} // expected
            other => panic!("expected HashMismatch, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Unsupported ABI version test
    // -----------------------------------------------------------------------

    #[test]
    fn unsupported_abi_version_returns_error() {
        let dir = tempfile::Builder::new()
            .prefix("chio_wiring_badabi_")
            .tempdir()
            .unwrap();
        let wasm_path = dir.path().join("guard.wasm");
        std::fs::write(&wasm_path, MINIMAL_WASM).unwrap();
        let hash = sha256_hex(MINIMAL_WASM);
        write_manifest_with_config(dir.path(), "bad-abi-guard", "guard.wasm", &hash, "99", "");

        let entries = vec![make_entry(
            "bad-abi-guard",
            wasm_path.to_str().unwrap(),
            100,
            false,
        )];

        let engine = Arc::new(Engine::default());
        let result = load_wasm_guards(&entries, engine, &host_trust());

        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            WasmGuardError::UnsupportedAbiVersion { version, .. } => {
                assert_eq!(version, "99");
            }
            other => panic!("expected UnsupportedAbiVersion, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Missing manifest test
    // -----------------------------------------------------------------------

    #[test]
    fn missing_manifest_returns_error_with_path() {
        let dir = tempfile::Builder::new()
            .prefix("chio_wiring_nomanifest_")
            .tempdir()
            .unwrap();
        let wasm_path = dir.path().join("guard.wasm");
        std::fs::write(&wasm_path, MINIMAL_WASM).unwrap();
        // No manifest written

        let entries = vec![make_entry(
            "no-manifest-guard",
            wasm_path.to_str().unwrap(),
            100,
            false,
        )];

        let engine = Arc::new(Engine::default());
        let result = load_wasm_guards(&entries, engine, &host_trust());

        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            WasmGuardError::InputFile { path, source } => {
                assert!(
                    path.ends_with("guard-manifest.yaml"),
                    "error should identify the manifest path, got: {}",
                    path.display()
                );
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("expected InputFile, got: {other:?}"),
        }
    }

    fn load_refused(entry_name: &str, path: &str) -> WasmGuardError {
        let entries = vec![make_entry(entry_name, path, 100, false)];
        match load_wasm_guards(&entries, Arc::new(Engine::default()), &host_trust()) {
            Err(error) => error,
            Ok(guards) => panic!("load must be refused, loaded {}", guards.len()),
        }
    }

    #[test]
    fn unsigned_module_is_refused() {
        let (_dir, path, _) = create_guard_dir("unsigned", "test-guard");
        std::fs::remove_file(crate::manifest::signature_sidecar_path(&path)).unwrap();
        let err = load_refused("test-guard", &path);
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("not signed")),
            "{err:?}"
        );
    }

    #[test]
    fn untrusted_guard_module_signer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let wasm_path = dir.path().join("guard.wasm");
        std::fs::write(&wasm_path, MINIMAL_WASM).unwrap();
        let foreign = publisher(42);
        let manifest = format!(
            "name: test-guard\nversion: \"1.0.0\"\nabi_version: \"1\"\nwit_world: \"{}\"\n\
             wasm_path: guard.wasm\nwasm_sha256: {}\nsigner: \"{}\"\n",
            crate::manifest::REQUIRED_WIT_WORLD,
            sha256_hex(MINIMAL_WASM),
            pin(&foreign).id().to_hex(),
        );
        std::fs::write(
            dir.path().join(crate::manifest::MANIFEST_FILENAME),
            manifest,
        )
        .unwrap();
        let path = wasm_path.to_str().unwrap();
        write_sidecar(path, MINIMAL_WASM, "test-guard", &foreign);

        let err = load_refused("test-guard", path);
        assert!(
            matches!(err, WasmGuardError::GuardModuleSignerUntrusted(_)),
            "{err:?}"
        );
    }

    #[test]
    fn sidecar_signed_by_a_key_other_than_the_manifest_pin_is_refused() {
        let (_dir, path, _) = create_guard_dir("swap", "test-guard");
        write_sidecar(&path, MINIMAL_WASM, "test-guard", &publisher(42));
        let err = load_refused("test-guard", &path);
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("pinned signer")),
            "{err:?}"
        );
    }

    #[test]
    fn configured_name_other_than_the_verified_name_is_refused() {
        let (_dir, path, _) = create_guard_dir("rename", "test-guard");
        let err = load_refused("other-guard", &path);
        assert!(
            matches!(&err, WasmGuardError::SignatureVerification(msg) if msg.contains("configured guard name")),
            "{err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Pipeline composition test
    // -----------------------------------------------------------------------

    #[derive(Debug)]
    struct MockGuard {
        guard_name: String,
    }

    impl Guard for MockGuard {
        fn name(&self) -> &str {
            &self.guard_name
        }
        fn evidence_declaration(&self) -> chio_kernel::GuardEvidenceDeclaration {
            chio_kernel::GuardEvidenceDeclaration::SAFE
        }
        fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
            Ok(GuardDecision::allow())
        }
    }

    #[test]
    fn build_pipeline_places_hushspec_guards_before_wasm_guards() {
        let (_d1, p1, _) = create_guard_dir("pipeline", "wasm-guard-1");

        let entries = vec![make_entry("wasm-guard-1", &p1, 100, false)];

        let engine = Arc::new(Engine::default());
        let wasm_guards = load_wasm_guards(&entries, engine, &host_trust()).unwrap();

        let hushspec_guards: Vec<Box<dyn Guard>> = vec![
            Box::new(MockGuard {
                guard_name: "hushspec-1".to_string(),
            }),
            Box::new(MockGuard {
                guard_name: "hushspec-2".to_string(),
            }),
        ];

        let pipeline = build_guard_pipeline(hushspec_guards, wasm_guards);

        assert_eq!(pipeline.len(), 3);
        assert_eq!(pipeline[0].name(), "hushspec-1");
        assert_eq!(pipeline[1].name(), "hushspec-2");
        assert_eq!(pipeline[2].name(), "wasm-guard-1");
    }

    #[test]
    fn build_pipeline_with_no_hushspec_guards() {
        let (_d1, p1, _) = create_guard_dir("nohush", "wasm-only");

        let entries = vec![make_entry("wasm-only", &p1, 100, false)];

        let engine = Arc::new(Engine::default());
        let wasm_guards = load_wasm_guards(&entries, engine, &host_trust()).unwrap();

        let pipeline = build_guard_pipeline(Vec::new(), wasm_guards);

        assert_eq!(pipeline.len(), 1);
        assert_eq!(pipeline[0].name(), "wasm-only");
    }

    #[test]
    fn build_pipeline_with_no_wasm_guards() {
        let hushspec_guards: Vec<Box<dyn Guard>> = vec![Box::new(MockGuard {
            guard_name: "hushspec-only".to_string(),
        })];

        let pipeline = build_guard_pipeline(hushspec_guards, Vec::new());

        assert_eq!(pipeline.len(), 1);
        assert_eq!(pipeline[0].name(), "hushspec-only");
    }

    fn load_refused_module(entry_path: &std::path::Path) -> std::io::Error {
        let entries = vec![make_entry(
            "bounded-module",
            entry_path.to_str().unwrap(),
            100,
            false,
        )];
        match load_wasm_guards(&entries, Arc::new(Engine::default()), &host_trust()) {
            Err(WasmGuardError::InputFile { path, source }) => {
                assert_eq!(path, entry_path);
                source
            }
            other => panic!("expected InputFile, got: {:?}", other.map(|g| g.len())),
        }
    }

    #[test]
    fn load_wasm_guards_refuses_module_over_size_bound() {
        let (_dir, path, _) = create_guard_dir("oversized", "bounded-module");
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(u64::try_from(DEFAULT_MAX_MODULE_SIZE).unwrap() + 1)
            .unwrap();

        let source = load_refused_module(std::path::Path::new(&path));
        assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn load_wasm_guards_refuses_symlinked_module() {
        let (dir, path, _) = create_guard_dir("symlink", "bounded-module");
        let target = dir.path().join("real.wasm");
        std::fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let source = load_refused_module(std::path::Path::new(&path));
        assert_eq!(source.raw_os_error(), Some(libc::ELOOP));
    }

    #[cfg(unix)]
    #[test]
    fn load_wasm_guards_refuses_fifo_module() {
        let (_dir, path, _) = create_guard_dir("fifo", "bounded-module");
        std::fs::remove_file(&path).unwrap();
        let created = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(created.success());

        let source = load_refused_module(std::path::Path::new(&path));
        assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput);
    }
}
