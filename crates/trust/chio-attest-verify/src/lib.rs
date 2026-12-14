//! TEE quote verification for Chio kernels.
//!
//! # Trust boundary
//!
//! Every [`QuoteVerifier`] backend is fail-closed. A method that returns
//! `Ok(VerifiedQuote)` MUST mean that the quote parsed, its collateral
//! chained to the backend's trusted root, its TCB status is acceptable, and
//! its 64-byte `report_data` slot byte-matches [`expect_report_data`] for the
//! kernel `KeyId` and receipt root. Any other input yields an
//! [`AttestError`].
//!
//! # Forbidden constructs
//!
//! This crate sits on a trust boundary: it forbids `unwrap`, `expect`, and
//! unsafe blocks at the lint level, and contains no `todo!`,
//! `unimplemented!`, or `panic!` constructs.

#![forbid(unsafe_code)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::expect_used)]

#[cfg(feature = "tee-quotes")]
pub mod nitro;
mod quote;
#[cfg(feature = "tee-quotes")]
pub mod sev_snp;
#[cfg(feature = "tee-quotes")]
pub mod tdx;
#[cfg(feature = "tee-quotes")]
mod tee_signature;

#[cfg(kani)]
mod kani_public_harnesses;

pub use crate::quote::{
    expect_report_data, QuoteTcbStatus, QuoteVerificationContext, TeeKind, VerifiedQuote,
};

/// Errors are deliberately non-exhaustive so callers cannot pattern-match
/// past a future variant and silently accept. Every variant denies access.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AttestError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("signature does not verify")]
    SignatureMismatch,
    #[error("certificate is outside its validity window")]
    CertificateExpired,
    #[error("trust root is missing or stale")]
    TrustRoot,
    #[error("malformed bundle: {0}")]
    Malformed(String),
    #[error("quote report_data does not match expected kernel and receipt binding")]
    ReportDataMismatch,
    #[error("quote verification failed: {0}")]
    QuoteRejected(String),
}

/// The single trait every TEE quote backend implements against.
///
/// # Trust boundary
///
/// Every implementation of [`QuoteVerifier::verify_quote`] is fail-closed.
/// A method that returns `Ok(VerifiedQuote)` MUST mean that:
///
/// - the quote envelope was parsed and matched the backend's TEE kind,
/// - the backend's collateral (TDX DCAP, SEV-SNP VLEK / VCEK, Nitro NSM
///   root) chained to its trusted root,
/// - the TCB status is acceptable per [`QuoteTcbStatus::is_acceptable`],
/// - and the 64-byte `report_data` slot byte-matches the expected
///   binding produced by [`expect_report_data`] for the supplied kernel
///   `KeyId` and receipt root.
///
/// Any input that does not satisfy all of those properties yields one
/// of the [`AttestError`] variants ([`AttestError::ReportDataMismatch`],
/// [`AttestError::QuoteRejected`], [`AttestError::TrustRoot`],
/// [`AttestError::CertificateExpired`], or [`AttestError::Malformed`]).
/// There is no path through any backend that returns `Ok(_)` on a
/// partial verification.
///
/// # Downstream consumers
///
/// - The revocation oracle binds a revocation root to the kernel that
///   signed it through [`VerifiedQuote::report_data`].
/// - Hardware custody envelopes attest that the kernel taking custody
///   runs inside a known-good TEE.
pub trait QuoteVerifier: Send + Sync {
    /// Verify a raw TEE quote and bind it to the kernel key plus
    /// receipt root. The `quote` byte slice is the on-the-wire envelope
    /// produced by the TEE; the `context` carries the kernel `KeyId`
    /// and receipt root every backend MUST commit into `report_data`
    /// before declaring success.
    fn verify_quote(
        &self,
        quote: &[u8],
        context: &QuoteVerificationContext<'_>,
    ) -> Result<VerifiedQuote, AttestError>;
}

// Unproved research obligations are opt-in and never part of mandatory enrollment.
#[cfg(all(kani, feature = "kani-research"))]
mod kani_crypto_research;
