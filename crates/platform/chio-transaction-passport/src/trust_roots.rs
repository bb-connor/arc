//! `chio.proof.first-run.trust-roots.v1`: the signed list of
//! `ProofBundleIssuer` roots and bundle-manifest DSSE signers of one proof
//! bundle.
//!
//! The body names its signer by `KeyId`. The verifier resolves that id
//! through the caller's pinned `ProofBundleIssuer` set and never trusts a key
//! the artifact carries.

use chio_core_types::crypto::{
    ensure_schema_role, sign_wrapped_for_identity, verify_wrapped, AuthorityRole, KeyId,
    PublicKey, Signature, Signer,
};
use serde::{Deserialize, Serialize};

use super::error::TransactionPassportError;
use super::ids::FIRST_RUN_TRUST_ROOTS_SCHEMA_ID;

/// Domain of the trust roots body digest (f2-proof-bundles 3.3 (d)).
const BODY_DIGEST_DOMAIN: &[u8] = b"chio.proof.first-run-trust-roots.body-digest.v1\0";
const MAX_ROOTS: usize = 16;
const MAX_DSSE_SIGNER_IDS: usize = 16;
const MAX_LABEL_BYTES: usize = 256;
const TRUST_DOMAIN_PREFIX: &str = "chio-proof-room:";
const MAX_TRUST_DOMAIN_SUFFIX_BYTES: usize = 240;

/// The signed first-run trust roots of a proof bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirstRunTrustRoots {
    pub schema: String,
    pub id: String,
    pub trust_domain: String,
    /// The `ProofBundleIssuer` key that signs this body. It must be one of
    /// `roots`.
    pub signer: KeyId,
    /// Strictly ascending by `key_id`, 1 to 16 entries.
    pub roots: Vec<FirstRunTrustRootEntry>,
    /// Bundle-manifest DSSE signers, strictly ascending, 1 to 16 entries,
    /// disjoint from `roots`.
    pub dsse_signer_ids: Vec<KeyId>,
    pub signature: Signature,
}

/// One `ProofBundleIssuer` root.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirstRunTrustRootEntry {
    pub label: String,
    pub key_id: KeyId,
}

/// The signed body: every member but `signature`.
#[derive(Serialize)]
struct FirstRunTrustRootsBody<'a> {
    schema: &'a str,
    id: &'a str,
    trust_domain: &'a str,
    signer: &'a KeyId,
    roots: &'a [FirstRunTrustRootEntry],
    dsse_signer_ids: &'a [KeyId],
}

impl FirstRunTrustRoots {
    fn body(&self) -> FirstRunTrustRootsBody<'_> {
        FirstRunTrustRootsBody {
            schema: &self.schema,
            id: &self.id,
            trust_domain: &self.trust_domain,
            signer: &self.signer,
            roots: &self.roots,
            dsse_signer_ids: &self.dsse_signer_ids,
        }
    }

    fn validate(&self) -> Result<(), TransactionPassportError> {
        if self.schema != FIRST_RUN_TRUST_ROOTS_SCHEMA_ID {
            return Err(invalid(format!(
                "trust roots schema is not {FIRST_RUN_TRUST_ROOTS_SCHEMA_ID}"
            )));
        }
        require_label(&self.id, "trust roots id")?;
        validate_trust_domain(&self.trust_domain)?;
        if self.roots.is_empty() || self.roots.len() > MAX_ROOTS {
            return Err(invalid(format!(
                "trust roots must list 1 to {MAX_ROOTS} roots"
            )));
        }
        for root in &self.roots {
            require_label(&root.label, "trust root label")?;
        }
        if !self
            .roots
            .windows(2)
            .all(|pair| pair[0].key_id < pair[1].key_id)
        {
            return Err(invalid(
                "trust roots must be strictly ascending by key_id",
            ));
        }
        if self.dsse_signer_ids.is_empty() || self.dsse_signer_ids.len() > MAX_DSSE_SIGNER_IDS {
            return Err(invalid(format!(
                "trust roots must list 1 to {MAX_DSSE_SIGNER_IDS} DSSE signer ids"
            )));
        }
        if !self.dsse_signer_ids.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(invalid(
                "trust roots DSSE signer ids must be strictly ascending",
            ));
        }
        if self
            .dsse_signer_ids
            .iter()
            .any(|id| self.roots.iter().any(|root| root.key_id == *id))
        {
            return Err(invalid(
                "trust roots DSSE signer ids must be disjoint from the roots",
            ));
        }
        if !self.roots.iter().any(|root| root.key_id == self.signer) {
            return Err(invalid("trust roots signer is not one of the roots"));
        }
        Ok(())
    }
}

/// Sign `trust_roots` under `chio.proof.first-run.trust-roots.v1` and set
/// its signature. The body's `signer` must name the key `signer` signs with.
pub fn sign_first_run_trust_roots(
    trust_roots: &mut FirstRunTrustRoots,
    signer: &dyn Signer,
) -> Result<(), TransactionPassportError> {
    trust_roots.validate()?;
    ensure_schema_role(FIRST_RUN_TRUST_ROOTS_SCHEMA_ID, AuthorityRole::ProofBundleIssuer)
        .map_err(|error| signature_error(error.to_string()))?;
    let signer_key = signer
        .public_key()
        .map_err(|error| signature_error(error.to_string()))?;
    if signer_key.id() != trust_roots.signer {
        return Err(signature_error("signer does not match the trust roots signer"));
    }
    let (outcome, _) = sign_wrapped_for_identity(
        signer,
        &signer_key,
        FIRST_RUN_TRUST_ROOTS_SCHEMA_ID,
        &trust_roots.body(),
    )
    .map_err(|error| signature_error(error.to_string()))?;
    trust_roots.signature = outcome.signature;
    Ok(())
}

/// The semantic identity of `trust_roots`: SHA-256 of the body digest
/// domain, a zero byte and the canonical body without `signature`, in
/// lowercase hex. Re-signing an unchanged body keeps this digest, while the
/// SHA-256 of the delivered file, signature included, changes. Callers must
/// use this digest, never the file hash, to identify the trust roots.
pub fn first_run_trust_roots_body_digest(
    trust_roots: &FirstRunTrustRoots,
) -> Result<String, TransactionPassportError> {
    trust_roots.validate()?;
    let canonical = chio_core_types::CanonicalBytes::from_serializable(&trust_roots.body())
        .map_err(|error| invalid(format!("trust roots body is not canonical: {error}")))?;
    let mut preimage = Vec::with_capacity(BODY_DIGEST_DOMAIN.len() + canonical.as_bytes().len());
    preimage.extend_from_slice(BODY_DIGEST_DOMAIN);
    preimage.extend_from_slice(canonical.as_bytes());
    Ok(super::sha256_hex(&preimage))
}

/// Parse `bytes` once into the closed type and verify it under the
/// `ProofBundleIssuer` key its `signer` names in `trusted_root_signer_keys`.
/// `expected_trust_domain` is the caller's pinned domain: a body naming any
/// other domain is refused even when its signature verifies.
pub fn verify_first_run_trust_roots(
    bytes: &[u8],
    trusted_root_signer_keys: &[PublicKey],
    expected_trust_domain: &str,
) -> Result<FirstRunTrustRoots, TransactionPassportError> {
    validate_trust_domain(expected_trust_domain)
        .map_err(|_| invalid("expected trust domain is malformed"))?;
    let trust_roots: FirstRunTrustRoots = crate::decode_evidence_json(bytes)?;
    trust_roots.validate()?;
    if trusted_root_signer_keys.is_empty() {
        return Err(signature_error("trusted transaction root keys missing"));
    }
    ensure_schema_role(FIRST_RUN_TRUST_ROOTS_SCHEMA_ID, AuthorityRole::ProofBundleIssuer)
        .map_err(|error| signature_error(error.to_string()))?;
    let pinned = trusted_root_signer_keys
        .iter()
        .find(|key| key.id() == trust_roots.signer)
        .ok_or_else(|| signature_error("trust roots signer is not trusted"))?;
    verify_wrapped(
        pinned,
        FIRST_RUN_TRUST_ROOTS_SCHEMA_ID,
        &trust_roots.body(),
        &trust_roots.signature,
    )
    .map_err(|_| signature_error("trust roots signature invalid"))?;
    if trust_roots.trust_domain != expected_trust_domain {
        return Err(invalid(
            "trust roots trust domain does not match the pinned trust domain",
        ));
    }
    Ok(trust_roots)
}

fn validate_trust_domain(trust_domain: &str) -> Result<(), TransactionPassportError> {
    let suffix = trust_domain
        .strip_prefix(TRUST_DOMAIN_PREFIX)
        .ok_or_else(|| invalid(format!("trust domain must start with {TRUST_DOMAIN_PREFIX}")))?;
    if suffix.is_empty()
        || suffix.len() > MAX_TRUST_DOMAIN_SUFFIX_BYTES
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    {
        return Err(invalid("trust domain label is malformed"));
    }
    Ok(())
}

fn require_label(value: &str, field: &str) -> Result<(), TransactionPassportError> {
    if value.is_empty() || value.len() > MAX_LABEL_BYTES {
        return Err(invalid(format!(
            "{field} must be 1 to {MAX_LABEL_BYTES} bytes"
        )));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> TransactionPassportError {
    TransactionPassportError::InvalidEvidenceGraphArtifact(format!(
        "minimal governed action evidence invalid: {}",
        message.into()
    ))
}

fn signature_error(message: impl Into<String>) -> TransactionPassportError {
    TransactionPassportError::EvidenceGraphBindingSignatureInvalid(format!(
        "minimal governed action evidence signature invalid: trust roots: {}",
        message.into()
    ))
}
