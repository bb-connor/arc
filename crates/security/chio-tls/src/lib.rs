#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
#![forbid(unsafe_code)]

//! The one place in Chio that builds a rustls configuration.
//!
//! Two profiles exist. `Profile::Chio` is for links between Chio processes:
//! TLS 1.3, the `MLKEM1024` key exchange group only, ML-DSA-87 certificates
//! and CertificateVerify, and `TLS13_AES_256_GCM_SHA384`. `Profile::External`
//! is for links to third parties: TLS 1.3, the hybrid groups
//! `X25519MLKEM768` and `secp384r1MLKEM1024` only, and WebPKI trust.
//!
//! No function widens a profile and no function accepts a certificate
//! verifier from the caller. The `ensure_*` functions check that a config,
//! the process default provider, and a finished handshake match a profile.
//!
//! `External` trust is the Mozilla root set plus the operator's extra roots,
//! read from the PEM bundle named by `CHIO_TLS_EXTRA_ROOTS`
//! ([`ExternalTrust::from_environment`]). The operating system trust store is
//! never read. [`unknown_root_hint`] turns an unknown-issuer failure into an
//! operator hint that names the variable.

mod check;
mod client;
mod error;
mod key_binding;
mod profile;
mod server;
mod trust;

#[cfg(test)]
mod tests;

pub use check::{
    ensure_client_profile, ensure_negotiated, ensure_server_profile, install_process_default,
};
pub use client::{
    chio_client, chio_provider_parts, external_client, external_provider_parts, ProviderParts,
};
pub use error::{unknown_root_hint, TlsError};
pub use profile::Profile;
pub use server::{chio_server, public_server};
pub use trust::{
    extra_roots_notice, leaf_sha256, operator_extra_root_fingerprints, operator_extra_roots,
    ChioTrust, ClientAuth, ExternalTrust, Identity, EXTRA_ROOTS_ENV,
};

/// The rustls crate this crate was built with. Dependents name rustls types
/// through this path so that a config built here is the same type they use.
pub use rustls;
