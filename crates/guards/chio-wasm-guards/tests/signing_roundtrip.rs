//! Integration test for WASM guard module signing.
//!
//! Covers:
//!
//! - sign a wasm module + load it through `load_signed_guard` succeeds.
//! - tampering with the wasm bytes after signing causes load to fail.
//! - a missing sidecar causes load to fail with a clear "not signed" error.
//! - a sidecar signed by a key outside the host's trusted set is refused.

#![cfg(feature = "wasmtime-runtime")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner};
use chio_wasm_guards::manifest::{
    sign_module, write_signature_sidecar, GuardManifest, REQUIRED_WIT_WORLD, SIGNATURE_SUFFIX,
};
use chio_wasm_guards::{load_signed_guard, TrustedGuardModuleKeys, WasmGuardError};
use sha2::{Digest, Sha256};
use wasmtime::Engine;

/// A minimal valid core WASM module (empty but recognized by wasmparser).
const MINIMAL_WASM: &[u8] = b"\x00asm\x01\x00\x00\x00";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_wasm(dir: &Path, filename: &str) -> std::path::PathBuf {
    let p = dir.join(filename);
    std::fs::write(&p, MINIMAL_WASM).unwrap();
    p
}

fn publisher(seed: u8) -> (RoleSigner, PublicKey) {
    let keypair = Keypair::from_seed(&[seed; 32]);
    let key = keypair.public_key();
    (
        RoleSigner::new(AuthorityRole::GuardModule, Arc::new(keypair)),
        key,
    )
}

fn make_manifest(
    name: &str,
    version: &str,
    wasm_filename: &str,
    wasm_sha256: &str,
    signer: KeyId,
) -> GuardManifest {
    GuardManifest {
        name: name.to_string(),
        version: version.to_string(),
        abi_version: "1".to_string(),
        wit_world: Some(REQUIRED_WIT_WORLD.to_string()),
        wasm_path: wasm_filename.to_string(),
        wasm_sha256: wasm_sha256.to_string(),
        config: HashMap::new(),
        signer,
    }
}

#[test]
fn signed_module_loads_successfully() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_wasm(dir.path(), "g.wasm");

    let (signer, key) = publisher(11);
    let signed = sign_module(&signer, MINIMAL_WASM, "g", "0.1.0").unwrap();
    write_signature_sidecar(wasm_path.to_str().unwrap(), &signed).unwrap();

    let manifest = make_manifest("g", "0.1.0", "g.wasm", &sha256_hex(MINIMAL_WASM), key.id());
    let trusted = TrustedGuardModuleKeys::new([key]).unwrap();

    let engine = Arc::new(Engine::default());
    let backend = match load_signed_guard(
        engine,
        wasm_path.to_str().unwrap(),
        1_000_000,
        &manifest,
        &trusted,
    ) {
        Ok(b) => b,
        Err(e) => panic!("signed module should load: {e}"),
    };
    assert_eq!(backend.backend_name(), "wasmtime");
}

#[test]
fn tampered_bytes_fail_to_load() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = dir.path().join("g.wasm");

    // Sign over the original bytes.
    let (signer, key) = publisher(11);
    let signed = sign_module(&signer, MINIMAL_WASM, "g", "0.1.0").unwrap();

    // But write DIFFERENT bytes to disk after signing.
    let mut tampered = MINIMAL_WASM.to_vec();
    tampered.push(0x00); // extra byte changes digest
    std::fs::write(&wasm_path, &tampered).unwrap();
    write_signature_sidecar(wasm_path.to_str().unwrap(), &signed).unwrap();

    // The manifest hash matches the tampered bytes, so only the signed
    // statement catches the change.
    let manifest = make_manifest("g", "0.1.0", "g.wasm", &sha256_hex(&tampered), key.id());
    let trusted = TrustedGuardModuleKeys::new([key]).unwrap();

    let engine = Arc::new(Engine::default());
    let result = load_signed_guard(
        engine,
        wasm_path.to_str().unwrap(),
        1_000_000,
        &manifest,
        &trusted,
    );
    let err = match result {
        Ok(_) => panic!("tampered bytes must fail"),
        Err(e) => e,
    };
    match err {
        WasmGuardError::HashMismatch { .. } => {}
        other => panic!("expected HashMismatch, got: {other:?}"),
    }
}

#[test]
fn missing_sidecar_fails_with_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_wasm(dir.path(), "g.wasm");
    // No sidecar written.

    let (_, key) = publisher(11);
    let manifest = make_manifest("g", "0.1.0", "g.wasm", &sha256_hex(MINIMAL_WASM), key.id());
    let trusted = TrustedGuardModuleKeys::new([key]).unwrap();

    let engine = Arc::new(Engine::default());
    let result = load_signed_guard(
        engine,
        wasm_path.to_str().unwrap(),
        1_000_000,
        &manifest,
        &trusted,
    );
    let err = match result {
        Ok(_) => panic!("unsigned load must fail"),
        Err(e) => e,
    };

    // The error must name the file and explain that the module is not signed.
    let msg = format!("{err}");
    assert!(msg.contains("g.wasm"), "error should name the file: {msg}");
    assert!(
        msg.contains("not signed"),
        "error should say not signed: {msg}"
    );
}

#[test]
fn module_signed_outside_the_trusted_set_fails_to_load() {
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_wasm(dir.path(), "g.wasm");

    let (signer, key) = publisher(11);
    let (_, host_key) = publisher(12);
    let signed = sign_module(&signer, MINIMAL_WASM, "g", "0.1.0").unwrap();
    write_signature_sidecar(wasm_path.to_str().unwrap(), &signed).unwrap();

    let manifest = make_manifest("g", "0.1.0", "g.wasm", &sha256_hex(MINIMAL_WASM), key.id());
    let trusted = TrustedGuardModuleKeys::new([host_key]).unwrap();

    let engine = Arc::new(Engine::default());
    let err = match load_signed_guard(
        engine,
        wasm_path.to_str().unwrap(),
        1_000_000,
        &manifest,
        &trusted,
    ) {
        Ok(_) => panic!("untrusted publisher must fail"),
        Err(e) => e,
    };
    assert!(
        matches!(err, WasmGuardError::GuardModuleSignerUntrusted(_)),
        "{err:?}"
    );
}

#[test]
fn signature_sidecar_has_sig_suffix() {
    // Regression: confirm the sidecar filename is derived deterministically.
    let dir = tempfile::tempdir().unwrap();
    let wasm_path = write_wasm(dir.path(), "h.wasm");

    let (signer, _) = publisher(11);
    let signed = sign_module(&signer, MINIMAL_WASM, "h", "0.1.0").unwrap();
    let sidecar_path = write_signature_sidecar(wasm_path.to_str().unwrap(), &signed).unwrap();

    let expected = dir.path().join(format!("h.wasm{SIGNATURE_SUFFIX}"));
    assert_eq!(sidecar_path, expected);
    assert!(sidecar_path.exists());
}
