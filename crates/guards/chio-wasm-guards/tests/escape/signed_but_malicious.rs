//! Escape class: signed but malicious modules.
//!
//! Threat: an attacker who controls a signing key (or whose key has
//! been transitively trusted) signs a perfectly-malformed-or-malicious
//! module. The ML-DSA-87 signing layer cannot tell the
//! difference between a benign and a malicious module: it only
//! certifies provenance. The runtime guard layer is therefore the
//! second line of defense, and a "signed-but-malicious" module must
//! still trip a typed `WasmGuardError`.
//!
//! Defense: `verify_signed_module` checks SHA-256 of the bytes and the
//! publisher signature against the trusted key; it accepts a malicious
//! module that hashes correctly and was signed by the trusted key.
//! Loading and running that module then surfaces the malicious
//! behavior through the standard escape paths (ImportViolation,
//! ModuleTooLarge, FuelExhausted, Trap...).
//!
//! The registry transport carries the same sidecar, so the same
//! content-agnostic acceptance applies to pulled modules.

use chio_wasm_guards::abi::WasmGuardAbi;
use chio_wasm_guards::error::WasmGuardError;
use chio_wasm_guards::manifest::{
    sign_module, verify_signed_module, SignedWasmModule, TrustedGuardModuleKeys, VerifiedModule,
};

use super::common::{fresh_wasmtime_backend, load_frozen_config};

/// Sign `bytes` as `name` 1.0.0 with a fresh guard module publisher and
/// return the sidecar and a host trust holding only that publisher.
fn sign_bytes(bytes: &[u8], name: &str) -> (SignedWasmModule, TrustedGuardModuleKeys) {
    super::common::sign_with_fresh_publisher(bytes, name)
}

fn admit(
    bytes: &[u8],
    signed: &SignedWasmModule,
    name: &str,
    trusted: &TrustedGuardModuleKeys,
) -> Result<VerifiedModule, WasmGuardError> {
    verify_signed_module(
        bytes.to_vec(),
        signed,
        name,
        "1.0.0",
        &signed.signer,
        trusted,
    )
}

/// A module that imports `wasi_snapshot_preview1.fd_write`, signed
/// by a freshly generated guard module publisher. The signing layer accepts the
/// signature; the runtime layer rejects the import via the import-namespace check.
#[test]
fn signed_undeclared_import_is_rejected() {
    let cfg = load_frozen_config();
    let wat = r#"
        (module
          (import "wasi_snapshot_preview1" "fd_write"
            (func $fd_write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0)))
    "#;
    let bytes = wat::parse_str(wat).expect("wat compile");

    // Sign it.
    let (signed, trusted) = sign_bytes(&bytes, "evil");

    // Signing layer accepts: the bytes hash correctly, the signature
    // verifies. This is the "signed-but-malicious" precondition.
    let module = admit(&bytes, &signed, "evil", &trusted)
        .expect("malicious module is correctly signed; signing layer accepts it");

    // Runtime layer catches it.
    let (_engine, mut backend) = fresh_wasmtime_backend();
    let err = backend
        .load_module(module.bytes(), cfg.escape_fuel_limit)
        .expect_err("runtime must reject the undeclared import");

    match err {
        WasmGuardError::ImportViolation { module, .. } => {
            assert_eq!(module, "wasi_snapshot_preview1");
        }
        other => panic!("expected ImportViolation, got {other:?}"),
    }
}

/// A module that declares 1024 pages of linear memory, signed.
/// Signing layer accepts; runtime layer surfaces a Trap when the
/// per-Store memory limiter denies instantiation.
#[test]
fn signed_oversize_memory_is_caught_at_instantiate() {
    let cfg = load_frozen_config();
    let wat = r#"
        (module
          (memory (export "memory") 1024)
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0)))
    "#;
    let bytes = wat::parse_str(wat).expect("wat compile");

    let (signed, trusted) = sign_bytes(&bytes, "evil-mem");

    let module =
        admit(&bytes, &signed, "evil-mem", &trusted).expect("malicious module is correctly signed");

    let (_engine, mut backend) = fresh_wasmtime_backend();
    backend
        .load_module(module.bytes(), cfg.escape_fuel_limit)
        .expect("oversize-memory module loads");

    let request = super::common::minimal_request();
    let err = backend
        .evaluate(&request)
        .expect_err("instantiation must trap on oversize declared memory");

    match err {
        WasmGuardError::Trap(_) => {}
        other => panic!("expected Trap, got {other:?}"),
    }
}

/// Hash-grafting attempt: an attacker tries to substitute different
/// bytes into the slot referenced by a valid signature. The signing
/// layer catches this BEFORE the runtime ever sees the bytes; the
/// fixture documents that the trust-boundary order is signing-first,
/// runtime-second.
#[test]
fn grafted_bytes_are_caught_at_signing_layer() {
    let cfg = load_frozen_config();
    let _ = cfg; // frozen-config drift assertion runs as a side effect

    let wat_a = r#"
        (module
          (memory (export "memory") 1)
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0)))
    "#;
    let wat_b = r#"
        (module
          (memory (export "memory") 2)
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 1)))
    "#;
    let bytes_a = wat::parse_str(wat_a).expect("wat compile A");
    let bytes_b = wat::parse_str(wat_b).expect("wat compile B");

    // Signature is over bytes_a; we present bytes_b at verify time.
    let (signed, trusted) = sign_bytes(&bytes_a, "evil-graft");

    let err = admit(&bytes_b, &signed, "evil-graft", &trusted)
        .expect_err("grafted bytes must be rejected at the signing layer");
    match err {
        WasmGuardError::HashMismatch { .. } => {}
        other => panic!("expected HashMismatch, got {other:?}"),
    }
}
