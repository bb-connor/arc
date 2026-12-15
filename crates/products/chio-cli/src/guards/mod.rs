//! CLI subcommands for WASM guard module signing and verification.
//!
//! Guard modules carry an ML-DSA-87 signature by a `guard_module` key:
//!
//! - `chio guard sign <wasm> --signing-seed-file <seed-file> --name --version`
//!   writes a `.wasm.sig` sidecar alongside the given WASM file.
//! - `chio guard verify <wasm> --trusted-key <pk1.>...` admits the module
//!   under the adjacent `guard-manifest.yaml` and the trusted keys (exit 0
//!   on success, 1 on any failure).
//!
//! The seed file is a `chio-seed.v1` file bound to `guard_module`, made by
//! `chio key generate --role guard_module`.

pub mod sign;
