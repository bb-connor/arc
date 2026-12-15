//! The pinned trusted-partner-issuer set. Each partner names the pk1 issuer
//! keys the challenge and federated-issue doors pin for `Capability` besides
//! the service's own authority keys. Keys are never taken from the message.
//!
//! File shape (JSON, unknown fields refused):
//! `{ "partners": [ { "partnerId": "acme", "issuerPublicKeys": ["pk1...."] } ] }`

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use chio_core::canonical::UntrustedJsonText;
use chio_core::crypto::{AuthorityRole, KeyId, PublicKey, RoleKeyResolver};
use chio_kernel::CapabilityIssuerLease;
use serde::Deserialize;

use super::{CliError, TrustServiceConfig, TrustServiceState};

/// One ML-DSA-87 `pk1.` key is 3,460 characters. 1 MiB holds about 280
/// pinned partner keys with their partner ids and JSON framing; a larger
/// file is refused before it is parsed.
pub(crate) const TRUSTED_PARTNER_ISSUERS_MAX_BYTES: usize = 1024 * 1024;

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
/// the file, or one the own Capability lineage `own` resolves (current head
/// or a key retained after rotation), refuses the file.
pub(crate) fn load_trusted_partner_issuer_keys(
    path: &Path,
    own: &dyn RoleKeyResolver,
) -> Result<Vec<PublicKey>, TrustedPartnerIssuersError> {
    let bytes =
        crate::signed_input::read_bounded_with_limit(path, TRUSTED_PARTNER_ISSUERS_MAX_BYTES)
            .map_err(|error| TrustedPartnerIssuersError::Unreadable(error.to_string()))?;
    // Original-byte reader: the bound applies first, and a member given
    // twice is refused rather than resolved to its last value.
    let file: TrustedPartnerIssuersFile =
        UntrustedJsonText::from_wire(&bytes, TRUSTED_PARTNER_ISSUERS_MAX_BYTES)
            .and_then(|input| input.decode_document())
            .map_err(|error| TrustedPartnerIssuersError::Malformed(error.code().to_owned()))?;
    let mut partners = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    for entry in file.partners {
        if entry.partner_id.trim().is_empty() {
            return Err(TrustedPartnerIssuersError::EmptyPartnerId);
        }
        if !partners.insert(entry.partner_id.clone()) {
            return Err(TrustedPartnerIssuersError::DuplicatePartner(
                entry.partner_id,
            ));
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
            if own.resolve(AuthorityRole::Capability, &key_id).is_some() {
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

/// Refusal when the Capability lineage cannot be pinned for verification.
pub(crate) const CAPABILITY_AUTHORITY_UNAVAILABLE: &str =
    "trust-control Capability authority is unavailable for verification";

/// The own Capability key set: the issuance source's verification lease,
/// covering the current head and every key retained after rotation.
pub(crate) fn own_capability_lineage(
    config: &TrustServiceConfig,
) -> Result<Option<CapabilityIssuerLease>, &'static str> {
    let Some(source) = config.capability_issuance.as_ref() else {
        return Ok(None);
    };
    source
        .verification_keys()
        .map(Some)
        .map_err(|_| CAPABILITY_AUTHORITY_UNAVAILABLE)
}

/// The one issuer set for every passport the trust service verifies,
/// publishes or offers: the own Capability lineage (current head, configured
/// issuers, retained keys) plus the pinned partner keys. No issuance source
/// and an unavailable lineage are both the named authority-unavailable error.
pub(crate) fn issuer_key_set(
    state: &TrustServiceState,
) -> Result<PresentationIssuerKeys, &'static str> {
    let own = own_capability_lineage(&state.config)?.ok_or(CAPABILITY_AUTHORITY_UNAVAILABLE)?;
    Ok(PresentationIssuerKeys::new(
        Arc::clone(&state.trusted_partner_issuer_keys),
        own,
    ))
}

/// Loads and validates `config.trusted_partner_issuers_file` once at
/// trust-service startup, disjoint from the own Capability lineage the
/// service signs and verifies with. Absent pins mean no partner key; any
/// loader error, pins without an issuance authority, or an unavailable
/// lineage refuses to start.
pub(crate) fn load_trusted_partner_issuers(
    config: &TrustServiceConfig,
) -> Result<Arc<[PublicKey]>, CliError> {
    let Some(path) = config.trusted_partner_issuers_file.as_deref() else {
        return Ok(Arc::from(Vec::new()));
    };
    let own = own_capability_lineage(config)
        .map_err(CliError::cli_other_error)?
        .ok_or_else(|| CliError::cli_other_error(PARTNER_PINS_WITHOUT_ISSUANCE_AUTHORITY))?;
    let keys = load_trusted_partner_issuer_keys(path, &own)
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    Ok(Arc::from(keys))
}

/// The one Capability resolver a passport presentation verifies under: the
/// pinned partner issuer keys, then the own Capability lineage. Every other
/// role resolves to nothing.
pub(crate) struct PresentationIssuerKeys {
    partners: Arc<[PublicKey]>,
    own: CapabilityIssuerLease,
}

impl PresentationIssuerKeys {
    pub(crate) fn new(partners: Arc<[PublicKey]>, own: CapabilityIssuerLease) -> Self {
        Self { partners, own }
    }
}

impl RoleKeyResolver for PresentationIssuerKeys {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        if role != AuthorityRole::Capability {
            return None;
        }
        self.partners
            .iter()
            .find(|key| key.id() == *id)
            .cloned()
            .or_else(|| self.own.resolve(role, id))
    }
}
