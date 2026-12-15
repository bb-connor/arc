//! The pinned trusted-partner-issuer set. Each partner names the pk1 issuer
//! keys the challenge and federated-issue doors pin for `Capability` besides
//! the service's own authority keys. Keys are never taken from the message.
//!
//! File shape (JSON, unknown fields refused):
//! `{ "partners": [ { "partnerId": "acme", "issuerPublicKeys": ["pk1...."] } ] }`

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use chio_core::crypto::{KeyId, PublicKey};
use serde::Deserialize;

use super::{CliError, TrustServiceConfig};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TrustedPartnerIssuersFile {
    partners: Vec<TrustedPartnerIssuerEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TrustedPartnerIssuerEntry {
    partner_id: String,
    issuer_public_keys: Vec<String>,
}

/// Why a trusted-partner-issuer file was refused. Every variant fails the
/// door closed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TrustedPartnerIssuersError {
    #[error("trusted partner issuer file is unreadable: {0}")]
    Unreadable(String),
    #[error("trusted partner issuer file is malformed: {0}")]
    Malformed(String),
    #[error("trusted partner issuer file names an empty partner id")]
    EmptyPartnerId,
    #[error("trusted partner issuer file repeats partner `{0}`")]
    DuplicatePartner(String),
    #[error("trusted partner `{0}` pins no issuer key")]
    NoIssuerKeys(String),
    #[error("trusted partner `{partner_id}` issuer key is not pk1 text: {reason}")]
    InvalidIssuerKey { partner_id: String, reason: String },
    #[error("trusted partner `{partner_id}` repeats issuer key {key_id}")]
    DuplicateIssuerKey { partner_id: String, key_id: KeyId },
    #[error("trusted partner `{partner_id}` pins the service's own authority key {key_id}")]
    OwnAuthorityKey { partner_id: String, key_id: KeyId },
}

/// Reads the pinned partner issuer keys at `path`. A key repeated anywhere in
/// the file, or equal to one of `own_authority_keys`, refuses the file.
pub(crate) fn load_trusted_partner_issuer_keys(
    path: &Path,
    own_authority_keys: &[PublicKey],
) -> Result<Vec<PublicKey>, TrustedPartnerIssuersError> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| TrustedPartnerIssuersError::Unreadable(error.to_string()))?;
    let file: TrustedPartnerIssuersFile = serde_json::from_str(&text)
        .map_err(|error| TrustedPartnerIssuersError::Malformed(error.to_string()))?;
    let own: BTreeSet<KeyId> = own_authority_keys.iter().map(PublicKey::id).collect();
    let mut partners = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    for entry in file.partners {
        if entry.partner_id.trim().is_empty() {
            return Err(TrustedPartnerIssuersError::EmptyPartnerId);
        }
        if !partners.insert(entry.partner_id.clone()) {
            return Err(TrustedPartnerIssuersError::DuplicatePartner(entry.partner_id));
        }
        if entry.issuer_public_keys.is_empty() {
            return Err(TrustedPartnerIssuersError::NoIssuerKeys(entry.partner_id));
        }
        for text in &entry.issuer_public_keys {
            let key = PublicKey::from_text(text).map_err(|error| {
                TrustedPartnerIssuersError::InvalidIssuerKey {
                    partner_id: entry.partner_id.clone(),
                    reason: error.to_string(),
                }
            })?;
            let key_id = key.id();
            if own.contains(&key_id) {
                return Err(TrustedPartnerIssuersError::OwnAuthorityKey {
                    partner_id: entry.partner_id.clone(),
                    key_id,
                });
            }
            if !seen.insert(key_id) {
                return Err(TrustedPartnerIssuersError::DuplicateIssuerKey {
                    partner_id: entry.partner_id.clone(),
                    key_id,
                });
            }
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Refusal when pins are configured but the service has no Capability
/// issuance authority to check them against.
pub(crate) const PARTNER_PINS_WITHOUT_ISSUANCE_AUTHORITY: &str =
    "trusted partner issuer pins require the trust service's Capability issuance authority";

/// Loads and validates `config.trusted_partner_issuers_file` once at
/// trust-service startup. The own key the pins must stay disjoint from is the
/// enrolled head of the Capability issuance authority the service signs
/// with; no seed or database is read here. Absent pins mean no partner key;
/// any loader error, or pins without an issuance authority, refuses to start.
pub(crate) fn load_trusted_partner_issuers(
    config: &TrustServiceConfig,
) -> Result<Arc<[PublicKey]>, CliError> {
    let Some(path) = config.trusted_partner_issuers_file.as_deref() else {
        return Ok(Arc::from(Vec::new()));
    };
    let source = config
        .capability_issuance
        .as_ref()
        .ok_or_else(|| CliError::cli_other_error(PARTNER_PINS_WITHOUT_ISSUANCE_AUTHORITY))?;
    let own_head = source.with_current_head(|_, issuer| issuer.clone())?;
    let keys = load_trusted_partner_issuer_keys(path, &[own_head])
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    Ok(Arc::from(keys))
}
