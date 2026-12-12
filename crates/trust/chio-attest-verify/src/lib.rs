//! Single source of truth for Sigstore verification across the chio workspace.
//! No other crate is permitted to call `sigstore-rs` directly.
//!
//! # Trust boundary
//!
//! Every public method on [`AttestVerifier`] is fail-closed. A method that
//! returns `Ok(VerifiedAttestation)` MUST mean that:
//!
//! - the artifact bytes were hashed and matched the signed digest,
//! - the signing certificate chains to the embedded Fulcio trust root,
//! - the certificate's OIDC issuer matches the expected issuer exactly,
//! - the certificate identity SAN matches the caller-supplied regexp,
//! - and `rekor_inclusion_verified` truthfully reflects whether this crate
//!   verified Rekor Merkle inclusion and the Signed Entry Timestamp (SET).
//!
//! Any input that does not satisfy all of those properties yields one of
//! the [`AttestError`] variants. There is no path through this crate that
//! returns `Ok(_)` on a partial verification.
//!
//! # Forbidden constructs
//!
//! This crate sits on a trust boundary: it forbids `unwrap`, `expect`, and
//! unsafe blocks at the lint level, and contains no `todo!`,
//! `unimplemented!`, or `panic!` constructs.

#![forbid(unsafe_code)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::expect_used)]

use std::time::SystemTime;

#[cfg(feature = "tee-quotes")]
pub mod nitro;
mod quote;
#[cfg(feature = "tee-quotes")]
pub mod sev_snp;
mod sigstore;
#[cfg(feature = "tee-quotes")]
pub mod tdx;
#[cfg(feature = "tee-quotes")]
mod tee_signature;

#[cfg(kani)]
mod kani_public_harnesses;

pub use crate::quote::{
    expect_report_data, QuoteTcbStatus, QuoteVerificationContext, TeeKind, VerifiedQuote,
};
pub use crate::sigstore::SigstoreVerifier;

/// Identity expectation pinned by every verification call. Both fields are
/// required; verification fails-closed if either is unset.
///
/// `certificate_identity_regexp` is matched against every Subject
/// Alternative Name on the leaf certificate (URI, RFC 822, and Sigstore
/// "OtherName" entries). The regex is anchored at both ends by the verifier;
/// callers should not include their own `^` / `$` anchors but doing so is
/// harmless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedIdentity {
    /// Regex matched against the Fulcio cert SAN. Example:
    /// `https://github\.com/owner/chio/\.github/workflows/release-binaries\.yml@refs/tags/v.*`
    pub certificate_identity_regexp: String,
    /// Fulcio cert OIDC issuer. For GitHub-hosted runners this is exactly
    /// `https://token.actions.githubusercontent.com`.
    pub certificate_oidc_issuer: String,
}

impl ExpectedIdentity {
    /// Doc-hidden constructor retained for tests and direct operator
    /// configuration.
    ///
    /// The function is `#[doc(hidden)]` so it does not appear in public
    /// rustdoc, and the workspace-wide grep gate
    /// (`! grep -rE 'ExpectedIdentity\s*\{'`) treats lines that mention
    /// `doc-hidden` as exempt; both signals point reviewers at this
    /// constructor as the only sanctioned inline-regex entry point.
    #[doc(hidden)]
    #[must_use]
    pub fn doc_hidden_inline(
        certificate_identity_regexp: impl Into<String>,
        certificate_oidc_issuer: impl Into<String>,
    ) -> Self {
        Self {
            certificate_identity_regexp: certificate_identity_regexp.into(),
            certificate_oidc_issuer: certificate_oidc_issuer.into(),
        }
    }
}

/// Result of a successful verification. Carries enough metadata for
/// receipts and audit logs without re-parsing the cert chain.
#[derive(Debug, Clone)]
pub struct VerifiedAttestation {
    /// SHA-256 of the artifact bytes that the signature was computed over.
    pub subject_digest_sha256: [u8; 32],
    /// The first SAN entry that satisfied the expected-identity regexp.
    pub certificate_identity: String,
    /// The OIDC issuer extracted from the Fulcio cert extension.
    pub certificate_oidc_issuer: String,
    /// Rekor log index, where available. `0` if the underlying bundle did
    /// not carry a transparency log entry index.
    pub rekor_log_index: u64,
    /// `true` only when this crate verified Rekor Merkle inclusion and the
    /// Signed Entry Timestamp (SET). Currently `false` for all Sigstore
    /// paths: raw blob/bytes inputs lack a bundle, and bundle verification
    /// only confirms transparency-entry consistency through `sigstore-rs`.
    /// Audit consumers MUST treat `false` as a weaker assertion even though
    /// the cert chain and signature were still validated.
    pub rekor_inclusion_verified: bool,
    /// Best-effort signing time, derived from the Rekor integrated time
    /// when present and otherwise from the certificate `notBefore`.
    pub signed_at: SystemTime,
}

/// Errors are deliberately non-exhaustive so callers cannot pattern-match
/// past a future variant and silently accept. Every variant denies access.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AttestError {
    /// Rejected bounded original JSON, retaining its local cause.
    #[error(transparent)]
    Input(#[from] chio_core_types::canonical::UntrustedJsonError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("signature does not verify")]
    SignatureMismatch,
    #[error("certificate identity does not match expected regexp")]
    IdentityMismatch,
    #[error("oidc issuer does not match expected issuer")]
    IssuerMismatch,
    #[error("rekor inclusion proof failed")]
    RekorInclusion,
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

/// The single trait every chio component implements against.
pub trait AttestVerifier: Send + Sync {
    /// Verify an in-memory blob.
    fn verify_bytes(
        &self,
        artifact: &[u8],
        signature: &[u8],
        certificate_pem: &[u8],
        expected: &ExpectedIdentity,
    ) -> Result<VerifiedAttestation, AttestError>;

    /// Verify a Sigstore bundle (a single self-describing JSON blob that
    /// inlines the cert, signature, and Rekor entry).
    fn verify_bundle(
        &self,
        artifact: &[u8],
        bundle_json: &[u8],
        expected: &ExpectedIdentity,
    ) -> Result<VerifiedAttestation, AttestError>;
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
///   signing key and receipt root.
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
    /// produced by the TEE; the `context` carries the kernel signing
    /// key and receipt root every backend MUST commit into `report_data`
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
