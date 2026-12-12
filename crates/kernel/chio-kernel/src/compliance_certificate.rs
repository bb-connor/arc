//! Session compliance certificate issuance.
//!
//! A `SessionComplianceCertificate` is a kernel-signed envelope that
//! attests a session's receipt log was free of policy violations against
//! a specific `policy_hash`. It is the artifact that external auditors
//! consume when they need a compact, signed summary of a session without
//! re-walking the underlying receipt store.
//!
//! The kernel signs the envelope through a `&dyn SigningBackend`. The body
//! has the same shape as the `chio-acp-proxy` form.
//!
//! Spec reference: `spec/COMPLIANCE-CERTIFICATE.md`.

use chio_core::crypto::{
    sign_wrapped_for_identity, verify_wrapped, PublicKey, Signature, SigningBackend,
};
use serde::{Deserialize, Serialize};

/// Signing-wrapper schema id of a session compliance certificate.
pub const SESSION_COMPLIANCE_CERTIFICATE_SCHEMA: &str = "chio.session-compliance-certificate.v1";

/// Body of a session compliance certificate.
///
/// Mirrors the fields the auditor consumes (`session_id`, `policy_hash`,
/// receipt counts, `all_signatures_valid`). Unknown members are refused.
/// Canonical JSON of this body is the byte input to
/// `SigningBackend::sign_bytes`; downstream verifiers reproduce the
/// canonical bytes and call `PublicKey::verify` on the resulting
/// signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionComplianceCertificateBody {
    /// Session this certificate covers.
    pub session_id: String,
    /// SHA-256 hash of the policy applied to every receipt in the
    /// session.
    pub policy_hash: String,
    /// Number of receipts walked while issuing this certificate.
    pub receipt_count: u64,
    /// Whether every receipt's signature re-verified during issuance.
    pub all_signatures_valid: bool,
    /// Unix timestamp (seconds) when the certificate was issued.
    pub issued_at: u64,
}

/// A signed session compliance certificate.
///
/// Wraps a [`SessionComplianceCertificateBody`] with the issuing kernel's
/// public key and a signature over the signing wrapper of the body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionComplianceCertificate {
    /// Body the signature covers.
    pub body: SessionComplianceCertificateBody,
    /// Public key of the issuing kernel; its encoding alone selects the
    /// signature algorithm.
    pub signer_key: PublicKey,
    /// Signature over the signing wrapper of the canonical `body` under
    /// `chio.session-compliance-certificate.v1`.
    pub signature: Signature,
}

/// Errors raised during compliance certificate issuance and verification.
#[derive(Debug, thiserror::Error)]
pub enum ComplianceCertificateError {
    /// Canonical JSON serialization or signing failed.
    #[error("compliance certificate signing failed: {0}")]
    SigningFailed(String),

    /// Signature verification rejected the certificate.
    #[error("compliance certificate signature verification failed")]
    SignatureVerificationFailed,

    /// The certificate's signer is not the key the verifier trusts.
    #[error("compliance certificate signer is not the expected signer")]
    UntrustedSigner,
}

/// Issue a session compliance certificate signed through `backend`.
///
/// # Errors
///
/// Returns [`ComplianceCertificateError::SigningFailed`] when the backend
/// identity, canonical JSON or signing fails.
pub fn issue_session_compliance_certificate(
    body: SessionComplianceCertificateBody,
    backend: &dyn SigningBackend,
) -> Result<SessionComplianceCertificate, ComplianceCertificateError> {
    let signer_key = backend
        .public_key()
        .map_err(|error| ComplianceCertificateError::SigningFailed(error.to_string()))?;
    let (outcome, _) = sign_wrapped_for_identity(
        backend,
        &signer_key,
        SESSION_COMPLIANCE_CERTIFICATE_SCHEMA,
        &body,
    )
    .map_err(|error| ComplianceCertificateError::SigningFailed(error.to_string()))?;

    Ok(SessionComplianceCertificate {
        body,
        signer_key,
        signature: outcome.signature,
    })
}

/// Verify a session compliance certificate signed by `expected_signer`.
///
/// # Errors
///
/// Returns [`ComplianceCertificateError::UntrustedSigner`] when the signer
/// is not `expected_signer`, and
/// [`ComplianceCertificateError::SignatureVerificationFailed`] when the
/// cryptographic check fails.
pub fn verify_session_compliance_certificate(
    cert: &SessionComplianceCertificate,
    expected_signer: &PublicKey,
) -> Result<(), ComplianceCertificateError> {
    if &cert.signer_key != expected_signer {
        return Err(ComplianceCertificateError::UntrustedSigner);
    }

    if verify_wrapped(
        expected_signer,
        SESSION_COMPLIANCE_CERTIFICATE_SCHEMA,
        &cert.body,
        &cert.signature,
    )
    .is_err()
    {
        return Err(ComplianceCertificateError::SignatureVerificationFailed);
    }

    Ok(())
}

#[cfg(test)]
#[path = "compliance_certificate/tests.rs"]
mod tests;
