use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chio_core::crypto::{AuthorityRole, RoleKeyResolver};
use chio_core::{canonical_json_bytes, sha256_hex, Keypair};
use chio_credentials::{
    build_oid4vci_passport_offer, ensure_signed_passport_verifier_policy_active,
    issue_chio_passport_jwt_vc_json, issue_chio_passport_sd_jwt_vc, verify_agent_passport,
    verify_passport_presentation_challenge, verify_signed_passport_verifier_policy, AgentPassport,
    Oid4vciChioPassportStatusReference, Oid4vciCredentialIssuerMetadata, Oid4vciCredentialOffer,
    Oid4vciCredentialRequest, Oid4vciCredentialResponse, Oid4vciTokenRequest, Oid4vciTokenResponse,
    Oid4vpRequestObject, PassportLifecycleRecord, PassportLifecycleResolution,
    PassportLifecycleState, PassportPresentationChallenge, PassportPresentationResponse,
    PassportStatusDistribution, SignedPassportVerifierPolicy, WalletExchangeTransactionState,
    WalletExchangeTransactionStatus, CHIO_PASSPORT_JWT_VC_JSON_FORMAT,
    CHIO_PASSPORT_OID4VCI_CREDENTIAL_CONFIGURATION_ID, CHIO_PASSPORT_SD_JWT_VC_FORMAT,
};
use chrono::DateTime;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::CliError;

#[cfg(test)]
#[path = "passport_verifier/tests/signed_readback.rs"]
mod signed_readback_tests;

#[cfg(test)]
#[path = "passport_verifier/tests/bounded_persistence.rs"]
mod bounded_persistence_tests;

#[cfg(test)]
#[path = "passport_verifier/tests/fixtures.rs"]
pub(crate) mod test_fixtures;

#[cfg(test)]
#[path = "passport_verifier/tests/revocation_capacity.rs"]
pub(crate) mod revocation_capacity_tests;

#[cfg(test)]
#[path = "passport_verifier/tests/older_registry_files.rs"]
mod older_registry_files_tests;

#[cfg(test)]
#[path = "passport_verifier/tests/registry_writer_lock.rs"]
mod registry_writer_lock_tests;

#[cfg(all(test, unix))]
#[path = "passport_verifier/tests/adjacent_registry_transactions.rs"]
mod adjacent_registry_transactions;

/// No verifier policy signer is pinned: every registry policy is refused.
pub const PASSPORT_VERIFIER_POLICY_SIGNERS_UNCONFIGURED: &str = "passport_verifier_policy_trusted_signers_unconfigured: no --trusted-passport-verifier-policy-key is configured; every registry verifier policy is refused";
const VERIFIER_POLICY_REGISTRY_VERSION: &str = "chio.passport-verifier-policies.v1";
const PASSPORT_STATUS_REGISTRY_VERSION: &str = "chio.passport-status-registry.v1";
const PASSPORT_ISSUANCE_REGISTRY_VERSION: &str = "chio.passport-issuance-offers.v1";
const CHALLENGE_STATUS_ISSUED: &str = "issued";
const CHALLENGE_STATUS_VERIFIED: &str = "verified";
const CHALLENGE_STATUS_CONSUMED: &str = "consumed";
const CHALLENGE_STATUS_EXPIRED: &str = "expired";
const OID4VP_TRANSACTION_STATUS_ISSUED: &str = "issued";
const OID4VP_TRANSACTION_STATUS_CONSUMED: &str = "consumed";
const OID4VP_TRANSACTION_STATUS_EXPIRED: &str = "expired";

fn sqlite_i64(value: u64, field: &str) -> Result<i64, CliError> {
    i64::try_from(value).map_err(|_| {
        CliError::cli_other_error(format!(
            "{field} value {value} exceeds SQLite INTEGER range"
        ))
    })
}

fn sqlite_u64(value: i64, field: &str) -> Result<u64, CliError> {
    u64::try_from(value).map_err(|_| {
        CliError::cli_other_error(format!(
            "{field} value {value} is outside the supported u64 range"
        ))
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifierPolicyRegistry {
    pub version: String,
    #[serde(default)]
    pub policies: BTreeMap<String, SignedPassportVerifierPolicy>,
}

impl Default for VerifierPolicyRegistry {
    fn default() -> Self {
        Self {
            version: VERIFIER_POLICY_REGISTRY_VERSION.to_string(),
            policies: BTreeMap::new(),
        }
    }
}

impl VerifierPolicyRegistry {
    pub fn load(path: &Path) -> Result<Self, CliError> {
        match crate::signed_input::read_bounded(path) {
            Ok(bytes) => {
                let registry: Self = crate::signed_input::decode(&bytes)?;
                if registry.version != VERIFIER_POLICY_REGISTRY_VERSION {
                    return Err(CliError::policy_error(format!(
                        "unsupported verifier policy registry version: {}",
                        registry.version
                    )));
                }
                // Integrity only: a stored policy from an unpinned signer stays
                // listable and deletable, but is never stored or applied.
                for (key, document) in &registry.policies {
                    if key != &document.body.policy_id {
                        return Err(CliError::RecordBinding("policy_id"));
                    }
                }
                Ok(registry)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(CliError::Io(error)),
        }
    }

    /// Updates the latest verified registry under its stable writer lock,
    /// returning the outcome only after durable bounded persistence.
    ///
    /// `change` receives freshly verified state under the lock and must change
    /// it in place, preserving signatures and domain invariants. It is a
    /// trusted Rust caller: replacing state with an earlier copy defeats writer
    /// exclusion. Persistence does not revalidate arbitrary mutations.
    pub fn update<R, E>(
        path: &Path,
        change: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<R, RegistryTransactionError<E>> {
        crate::signed_input::update_bounded_registry(
            path,
            Self::load,
            crate::signed_input::MAX_SIGNED_FILE_BYTES,
            change,
        )
    }

    #[cfg(test)]
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        crate::signed_input::write_bounded_json(path, self)
    }

    pub fn get(&self, policy_id: &str) -> Option<&SignedPassportVerifierPolicy> {
        self.policies.get(policy_id)
    }

    /// The stored policy `policy_id`, signed by a `trusted` Subject key and
    /// active at `now`.
    pub fn active_policy(
        &self,
        policy_id: &str,
        now: u64,
        trusted: &dyn RoleKeyResolver,
    ) -> Result<&SignedPassportVerifierPolicy, CliError> {
        let Some(document) = self.get(policy_id) else {
            return Err(CliError::policy_error(format!(
                "verifier policy `{policy_id}` was not found"
            )));
        };
        verify_trusted_passport_verifier_policy(document, trusted)?;
        ensure_signed_passport_verifier_policy_active(document, now)
            .map_err(|error| CliError::policy_error(error.to_string()))?;
        Ok(document)
    }

    /// Stores `document` only when a `trusted` Subject key signed it.
    pub fn upsert(
        &mut self,
        document: SignedPassportVerifierPolicy,
        trusted: &dyn RoleKeyResolver,
    ) -> Result<(), CliError> {
        verify_trusted_passport_verifier_policy(&document, trusted)?;
        self.policies
            .insert(document.body.policy_id.clone(), document);
        Ok(())
    }

    pub fn remove(&mut self, policy_id: &str) -> bool {
        self.policies.remove(policy_id).is_some()
    }
}

/// Accepts a registry verifier policy only from a pinned signer: an unpinned
/// signer is refused before any signature work, then the signature is
/// checked under the pinned Subject key.
pub fn verify_trusted_passport_verifier_policy(
    document: &SignedPassportVerifierPolicy,
    trusted: &dyn RoleKeyResolver,
) -> Result<(), CliError> {
    if trusted
        .resolve(AuthorityRole::Subject, &document.body.signer)
        .is_none()
    {
        return Err(CliError::policy_error(format!(
            "passport_verifier_policy_signer_untrusted: passport verifier policy signer {} is not a trusted signer",
            document.body.signer
        )));
    }
    verify_signed_passport_verifier_policy(document, trusted)
        .map_err(|error| CliError::policy_error(error.to_string()))
}

/// A registry transaction failure, preserving the caller's typed refusal.
#[derive(Debug)]
pub enum RegistryTransactionError<E> {
    /// The lock, verified load, or durable persistence failed.
    Registry(RegistryUpdateError),
    /// The operation refused to change the verified current registry.
    Refused(E),
}

impl<E: std::fmt::Display> std::fmt::Display for RegistryTransactionError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Registry(error) => std::fmt::Display::fmt(error, f),
            Self::Refused(error) => std::fmt::Display::fmt(error, f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for RegistryTransactionError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Registry(error) => Some(error),
            Self::Refused(error) => Some(error),
        }
    }
}

impl From<RegistryTransactionError<CliError>> for CliError {
    fn from(error: RegistryTransactionError<CliError>) -> Self {
        match error {
            RegistryTransactionError::Registry(error) => error.into(),
            RegistryTransactionError::Refused(error) => error,
        }
    }
}

/// Why a registry update wrote nothing, or did not finish writing.
#[derive(Debug)]
pub enum RegistryUpdateError {
    /// Another writer holds the registry's lock. Nothing was read or written;
    /// the update may be retried.
    Busy,
    /// This platform has no writer lock, so registries are never written.
    Unsupported,
    /// The registry could not be locked or loaded. Nothing was written.
    Load(CliError),
    /// The change was refused. Nothing was written.
    Refused(CliError),
    /// The changed registry could not be persisted.
    Persist(CliError),
}

impl std::fmt::Display for RegistryUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str(
                "the registry file is being written by another writer; nothing was changed, retry",
            ),
            Self::Unsupported => f.write_str(
                "registry files can be written only where an exclusive writer lock is available",
            ),
            Self::Load(error) | Self::Refused(error) | Self::Persist(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RegistryUpdateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Busy | Self::Unsupported => None,
            Self::Load(error) | Self::Refused(error) | Self::Persist(error) => Some(error),
        }
    }
}

impl From<RegistryUpdateError> for CliError {
    fn from(error: RegistryUpdateError) -> Self {
        match error {
            RegistryUpdateError::Busy | RegistryUpdateError::Unsupported => {
                CliError::cli_other_error(error.to_string())
            }
            RegistryUpdateError::Load(error)
            | RegistryUpdateError::Refused(error)
            | RegistryUpdateError::Persist(error) => error,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PassportStatusRegistry {
    pub version: String,
    #[serde(default)]
    pub passports: BTreeMap<String, PassportLifecycleRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PassportStatusListResponse {
    pub configured: bool,
    pub count: usize,
    pub passports: Vec<PassportLifecycleRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishPassportStatusRequest {
    pub passport: AgentPassport,
    #[serde(default, skip_serializing_if = "PassportStatusDistribution::is_empty")]
    pub distribution: PassportStatusDistribution,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PassportStatusRevocationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PassportIssuanceOfferState {
    Offered,
    TokenIssued,
    CredentialIssued,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PassportIssuanceOfferRecord {
    pub offer_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub state: PassportIssuanceOfferState,
    pub offer: Oid4vciCredentialOffer,
    pub passport: AgentPassport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_issued_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_issued_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PassportIssuanceOfferRegistry {
    pub version: String,
    #[serde(default)]
    pub offers: BTreeMap<String, PassportIssuanceOfferRecord>,
}

impl Default for PassportStatusRegistry {
    fn default() -> Self {
        Self {
            version: PASSPORT_STATUS_REGISTRY_VERSION.to_string(),
            passports: BTreeMap::new(),
        }
    }
}

impl Default for PassportIssuanceOfferRegistry {
    fn default() -> Self {
        Self {
            version: PASSPORT_ISSUANCE_REGISTRY_VERSION.to_string(),
            offers: BTreeMap::new(),
        }
    }
}

impl PassportStatusRegistry {
    pub fn load(path: &Path) -> Result<Self, CliError> {
        match crate::signed_input::read_bounded(path) {
            Ok(bytes) => {
                let registry: Self = crate::signed_input::decode(&bytes)?;
                if registry.version != PASSPORT_STATUS_REGISTRY_VERSION {
                    return Err(CliError::policy_error(format!(
                        "unsupported passport status registry version: {}",
                        registry.version
                    )));
                }
                for (key, record) in &registry.passports {
                    if key != &record.passport_id {
                        return Err(CliError::RecordBinding("passport_id"));
                    }
                    if record.updated_at == 0 {
                        return Err(CliError::policy_error(
                            "passport updated_at must be present and nonzero",
                        ));
                    }
                    verify_passport_lifecycle_record(record)?;
                }
                Ok(registry)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(CliError::Io(error)),
        }
    }

    /// Loads the registry at `path` under its writer lock, applies `change`,
    /// and persists the result, keeping room for every record to be revoked,
    /// before the lock is released. This is the registry's only writer.
    ///
    /// `change` receives the registry freshly loaded under the lock and must
    /// change it in place. Replacing it with a different or earlier value
    /// would persist that value and defeat the single-writer guarantee, so
    /// callers are trusted to only mutate the loaded registry, as the
    /// trust-control handlers and CLI commands do.
    pub fn update<R>(
        path: &Path,
        change: impl FnOnce(&mut Self) -> Result<R, CliError>,
    ) -> Result<R, RegistryUpdateError> {
        crate::signed_input::update_registry(path, Self::load, change)
    }

    /// Persists this copy under the writer lock without loading the file
    /// first; test fixtures only.
    #[cfg(test)]
    pub(crate) fn save(&self, path: &Path) -> Result<(), CliError> {
        let lock = crate::signed_input::lock_registry(path).map_err(CliError::from)?;
        crate::signed_input::write_reserving_registry(&lock, self)
    }

    pub fn get(&self, passport_id: &str) -> Option<&PassportLifecycleRecord> {
        self.passports.get(passport_id)
    }

    pub fn publish(
        &mut self,
        passport: &AgentPassport,
        published_at: u64,
        distribution: PassportStatusDistribution,
        keys: &dyn RoleKeyResolver,
    ) -> Result<PassportLifecycleRecord, CliError> {
        let verification = verify_agent_passport(passport, keys, published_at)
            .map_err(|error| CliError::policy_error(error.to_string()))?;
        self.version = PASSPORT_STATUS_REGISTRY_VERSION.to_string();
        if let Some(existing) = self.passports.get(&verification.passport_id) {
            return Ok(existing.clone());
        }

        let credential_digests = chio_credentials::passport_credential_digests(passport)
            .map_err(|error| CliError::policy_error(error.to_string()))?;
        let record = PassportLifecycleRecord {
            passport_id: verification.passport_id.clone(),
            subject: verification.subject.clone(),
            issuers: verification.issuers.clone(),
            issuer_count: verification.issuer_count,
            credential_digests,
            published_at,
            updated_at: published_at,
            status: PassportLifecycleState::Active,
            superseded_by: None,
            revoked_at: None,
            revoked_reason: None,
            distribution,
            valid_until: verification.valid_until.clone(),
        };
        // Load refuses an invalid record, so neither the new record nor a
        // record it supersedes is changed unless load would accept the result.
        verify_passport_lifecycle_record(&record)?;
        let mut superseded = Vec::new();
        for existing in self.passports.values() {
            if existing.subject == verification.subject
                && existing.issuers == verification.issuers
                && existing.status == PassportLifecycleState::Active
            {
                if published_at < existing.published_at {
                    return Err(CliError::policy_error(format!(
                        "passport `{}` published at {published_at} cannot supersede passport `{}`, published later at {}",
                        verification.passport_id, existing.passport_id, existing.published_at
                    )));
                }
                let mut replaced = existing.clone();
                replaced.status = PassportLifecycleState::Superseded;
                replaced.superseded_by = Some(verification.passport_id.clone());
                replaced.updated_at = published_at;
                verify_passport_lifecycle_record(&replaced)?;
                superseded.push(replaced);
            }
        }
        for replaced in superseded {
            self.passports
                .insert(replaced.passport_id.clone(), replaced);
        }
        self.passports
            .insert(verification.passport_id, record.clone());
        Ok(record)
    }

    /// The lifecycle of `passport`, whose credentials must verify under
    /// `keys`.
    pub fn resolve_for_passport(
        &self,
        passport: &AgentPassport,
        at: u64,
        keys: &dyn RoleKeyResolver,
    ) -> Result<PassportLifecycleResolution, CliError> {
        let verification = verify_agent_passport(passport, keys, at)
            .map_err(|error| CliError::policy_error(error.to_string()))?;
        Ok(self
            .get(&verification.passport_id)
            .map(|record| passport_lifecycle_resolution_from_record(record, at))
            .unwrap_or_else(|| PassportLifecycleResolution {
                passport_id: verification.passport_id,
                subject: verification.subject,
                issuers: verification.issuers,
                issuer_count: verification.issuer_count,
                state: PassportLifecycleState::NotFound,
                published_at: None,
                updated_at: None,
                superseded_by: None,
                revoked_at: None,
                revoked_reason: None,
                distribution: PassportStatusDistribution::default(),
                valid_until: verification.valid_until,
                source: None,
            }))
    }

    pub fn resolve(
        &self,
        passport_id: &str,
    ) -> Result<PassportLifecycleResolution, crate::CliError> {
        let clock_now = unix_timestamp_now()?;
        Ok(self.resolve_at(passport_id, clock_now))
    }

    pub fn resolve_at(&self, passport_id: &str, at: u64) -> PassportLifecycleResolution {
        self.get(passport_id)
            .map(|record| passport_lifecycle_resolution_from_record(record, at))
            .unwrap_or_else(|| PassportLifecycleResolution {
                passport_id: passport_id.to_string(),
                subject: String::new(),
                issuers: Vec::new(),
                issuer_count: 0,
                state: PassportLifecycleState::NotFound,
                published_at: None,
                updated_at: None,
                superseded_by: None,
                revoked_at: None,
                revoked_reason: None,
                distribution: PassportStatusDistribution::default(),
                valid_until: String::new(),
                source: None,
            })
    }

    pub fn revoke(
        &mut self,
        passport_id: &str,
        reason: Option<&str>,
        revoked_at: Option<u64>,
    ) -> Result<PassportLifecycleRecord, CliError> {
        let Some(entry) = self.passports.get_mut(passport_id) else {
            return Err(CliError::policy_error(format!(
                "passport `{passport_id}` was not found in the lifecycle registry"
            )));
        };
        // The reason bound is the one the save reserve accounts for; a blank
        // reason or a time before publication would make load refuse the file.
        if let Some(reason) = reason {
            crate::signed_input::check_revocation_text("revocation reason", reason)?;
            if reason.trim().is_empty() {
                return Err(CliError::policy_error(
                    "revocation reason must not be blank when present",
                ));
            }
        }
        let revoked_at = match revoked_at {
            Some(at) => at,
            None => unix_timestamp_now()?,
        };
        if revoked_at < entry.published_at {
            return Err(CliError::policy_error(format!(
                "passport `{passport_id}` cannot be revoked at {revoked_at}, before its publication at {}",
                entry.published_at
            )));
        }
        entry.status = PassportLifecycleState::Revoked;
        entry.revoked_at = Some(revoked_at);
        entry.updated_at = revoked_at;
        entry.revoked_reason = reason.map(str::to_string);
        // Passport lifecycle revocation is NOT a capability revocation, so it
        // must not emit chio_capability_revocation_lag_seconds. That family is
        // observed from the actual capability revoke paths instead, keeping the
        // capability-revocation SLO measured on real capability revokes.
        Ok(entry.clone())
    }

    pub(crate) fn portable_status_reference_for_passport(
        &self,
        passport: &AgentPassport,
        at: u64,
        keys: &dyn RoleKeyResolver,
    ) -> Result<Oid4vciChioPassportStatusReference, CliError> {
        let resolution = self.resolve_for_passport(passport, at, keys)?;
        resolution
            .validate()
            .map_err(|error| CliError::policy_error(error.to_string()))?;
        match resolution.state {
            PassportLifecycleState::Active => {}
            PassportLifecycleState::Stale => {
                return Err(CliError::policy_error(format!(
                    "passport `{}` has stale lifecycle state and cannot be delivered with portable lifecycle support",
                    resolution.passport_id
                )))
            }
            PassportLifecycleState::Superseded => {
                return Err(CliError::policy_error(format!(
                    "passport `{}` is superseded and cannot be delivered with portable lifecycle support",
                    resolution.passport_id
                )))
            }
            PassportLifecycleState::Revoked => {
                return Err(CliError::policy_error(format!(
                    "passport `{}` is revoked and cannot be delivered with portable lifecycle support",
                    resolution.passport_id
                )))
            }
            PassportLifecycleState::NotFound => {
                return Err(CliError::policy_error(format!(
                    "passport `{}` must be published into the lifecycle registry before portable issuance can advertise lifecycle support",
                    resolution.passport_id
                )))
            }
        }
        if resolution.distribution.is_empty() {
            return Err(CliError::policy_error(format!(
                "passport `{}` must publish at least one resolve_url before portable issuance can advertise lifecycle support",
                resolution.passport_id
            )));
        }
        Ok(Oid4vciChioPassportStatusReference {
            passport_id: resolution.passport_id,
            distribution: resolution.distribution,
        })
    }
}

impl crate::signed_input::RevocationReserve for PassportStatusRegistry {
    fn revocation_reserve(&self) -> Result<usize, CliError> {
        let mut reserved = 0usize;
        for record in self.passports.values() {
            let largest = largest_revoked_lifecycle_record(record)?;
            reserved = reserved
                .saturating_add(crate::signed_input::revocation_headroom(record, &largest)?);
        }
        Ok(reserved)
    }
}

impl PassportIssuanceOfferRegistry {
    pub fn load(path: &Path) -> Result<Self, CliError> {
        match crate::signed_input::read_bounded(path) {
            Ok(bytes) => {
                let registry: Self = crate::signed_input::decode(&bytes)?;
                if registry.version != PASSPORT_ISSUANCE_REGISTRY_VERSION {
                    return Err(CliError::policy_error(format!(
                        "unsupported passport issuance registry version: {}",
                        registry.version
                    )));
                }
                // Structure only: the embedded passport is verified under the
                // issuer set whenever an offer is issued or redeemed.
                for (key, record) in &registry.offers {
                    if key != &record.offer_id {
                        return Err(CliError::RecordBinding("offer_id"));
                    }
                    check_passport_issuance_offer_record_shape(record)?;
                }
                Ok(registry)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(CliError::Io(error)),
        }
    }

    /// Updates a live redemption under the registry's stable writer lock.
    /// No outcome is returned before the bounded file replacement is durable.
    ///
    /// `change` receives freshly verified state under the lock and must change
    /// it in place, preserving signatures and domain invariants. It is a
    /// trusted Rust caller: replacing state with an earlier copy defeats writer
    /// exclusion. Persistence does not revalidate arbitrary mutations.
    pub fn update<R, E>(
        path: &Path,
        change: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<R, RegistryTransactionError<E>> {
        crate::signed_input::update_bounded_registry(
            path,
            Self::load,
            crate::signed_input::MAX_SIGNED_FILE_BYTES,
            change,
        )
    }

    /// Updates offer issuance while preserving its existing redemption reserve.
    ///
    /// `change` receives freshly verified state under the lock and must change
    /// it in place, preserving signatures and domain invariants. It is a
    /// trusted Rust caller: replacing state with an earlier copy defeats writer
    /// exclusion. Persistence does not revalidate arbitrary mutations.
    pub fn update_for_issuance<R, E>(
        path: &Path,
        change: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<R, RegistryTransactionError<E>> {
        crate::signed_input::update_bounded_registry(
            path,
            Self::load,
            crate::signed_input::MAX_SIGNED_FILE_BYTES
                - crate::signed_input::ISSUANCE_RESERVE_BYTES,
            change,
        )
    }

    #[cfg(test)]
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        crate::signed_input::write_bounded_json(path, self)
    }

    /// Persists after an issuance, refusing to fill the reserve that live
    /// redemptions need.
    #[cfg(test)]
    pub fn save_for_issuance(&self, path: &Path) -> Result<(), CliError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        crate::signed_input::write_bounded_json_with_limit(
            path,
            self,
            crate::signed_input::MAX_SIGNED_FILE_BYTES
                - crate::signed_input::ISSUANCE_RESERVE_BYTES,
        )
    }

    /// Removes offers that can never be redeemed again: fully redeemed,
    /// already expired, or past their own expiry at `now`.
    pub fn prune_dead(&mut self, now: u64) -> usize {
        let before = self.offers.len();
        self.offers.retain(|_, record| {
            !matches!(
                record.state,
                PassportIssuanceOfferState::CredentialIssued | PassportIssuanceOfferState::Expired
            ) && !passport_issuance_offer_expired(record, now)
        });
        before - self.offers.len()
    }

    pub fn issue_offer(
        &mut self,
        metadata: &Oid4vciCredentialIssuerMetadata,
        passport: AgentPassport,
        credential_configuration_id: Option<&str>,
        ttl_secs: u64,
        now: u64,
        keys: &dyn RoleKeyResolver,
    ) -> Result<PassportIssuanceOfferRecord, CliError> {
        if ttl_secs == 0 {
            return Err(CliError::cli_other_error(
                "passport issuance offers require ttl_secs greater than zero".to_string(),
            ));
        }
        self.prune_dead(now);
        let credential_configuration_id = credential_configuration_id
            .unwrap_or(CHIO_PASSPORT_OID4VCI_CREDENTIAL_CONFIGURATION_ID);
        metadata
            .credential_configuration(credential_configuration_id)
            .map_err(CliError::from)?;
        let offer_id = KeyId::generate();
        let pre_authorized_code = KeyId::generate();
        let expires_at = now.saturating_add(ttl_secs);
        let offer = build_oid4vci_passport_offer(
            metadata,
            credential_configuration_id,
            &pre_authorized_code,
            &passport,
            keys,
            expires_at,
        )?;
        let record = PassportIssuanceOfferRecord {
            offer_id: offer_id.clone(),
            issued_at: now,
            expires_at,
            state: PassportIssuanceOfferState::Offered,
            offer,
            passport,
            access_token: None,
            access_token_expires_at: None,
            token_issued_at: None,
            credential_issued_at: None,
        };
        verify_passport_issuance_offer_record(&record, keys)?;
        self.offers.insert(offer_id, record.clone());
        Ok(record)
    }

    pub fn redeem_pre_authorized_code(
        &mut self,
        metadata: &Oid4vciCredentialIssuerMetadata,
        request: &Oid4vciTokenRequest,
        now: u64,
        token_ttl_secs: u64,
        keys: &dyn RoleKeyResolver,
    ) -> Result<Oid4vciTokenResponse, CliError> {
        request.validate()?;
        metadata.validate()?;
        let Some(offer_id) = self
            .offers
            .iter()
            .find(|(_, record)| {
                record
                    .offer
                    .grants
                    .pre_authorized_code
                    .as_ref()
                    .is_some_and(|grant| grant.pre_authorized_code == request.pre_authorized_code)
            })
            .map(|(offer_id, _)| offer_id.clone())
        else {
            return Err(CliError::cli_other_error(
                "pre-authorized code is not present in the issuance registry".to_string(),
            ));
        };
        let Some(record) = self.offers.get_mut(&offer_id) else {
            return Err(CliError::cli_other_error(
                "pre-authorized code resolved to a missing issuance offer".to_string(),
            ));
        };
        // A stored offer is acted on only after its passport verifies.
        verify_passport_issuance_offer_record(record, keys)?;
        refresh_passport_issuance_offer_state(record, now);
        if normalize_credential_issuer(&record.offer.credential_issuer)?
            != normalize_credential_issuer(&metadata.credential_issuer)?
        {
            return Err(CliError::policy_error(
                "offer credential_issuer does not match the configured issuer metadata".to_string(),
            ));
        }
        match record.state {
            PassportIssuanceOfferState::Offered => {}
            PassportIssuanceOfferState::TokenIssued => {
                return Err(CliError::cli_other_error(
                    "pre-authorized code has already been redeemed".to_string(),
                ))
            }
            PassportIssuanceOfferState::CredentialIssued => {
                return Err(CliError::policy_error(
                    "credential has already been issued for this offer".to_string(),
                ))
            }
            PassportIssuanceOfferState::Expired => {
                return Err(CliError::cli_other_error(
                    "issuance offer has expired".to_string(),
                ))
            }
        }
        let access_token = KeyId::generate();
        let token_expires_at = now
            .saturating_add(token_ttl_secs.max(1))
            .min(record.expires_at);
        if token_expires_at <= now {
            record.state = PassportIssuanceOfferState::Expired;
            return Err(CliError::cli_other_error(
                "issuance offer expired before an access token could be minted".to_string(),
            ));
        }
        record.access_token = Some(access_token.clone());
        record.access_token_expires_at = Some(token_expires_at);
        record.token_issued_at = Some(now);
        record.state = PassportIssuanceOfferState::TokenIssued;
        Ok(Oid4vciTokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in: token_expires_at.saturating_sub(now),
        })
    }

    /// Check current wallet redemption authority without refreshing or consuming it.
    pub(crate) fn validate_credential_entitlement(
        &self,
        configured_credential_issuer: &str,
        access_token: &str,
        now: u64,
    ) -> Result<&PassportIssuanceOfferRecord, CliError> {
        let record = self
            .offers
            .values()
            .find(|record| record.access_token.as_deref() == Some(access_token))
            .ok_or_else(|| {
                CliError::cli_other_error(
                    "access token is not present in the issuance registry".to_string(),
                )
            })?;
        match record.state {
            PassportIssuanceOfferState::TokenIssued => {}
            PassportIssuanceOfferState::Offered => {
                return Err(CliError::cli_other_error(
                    "access token has not been issued for this offer".to_string(),
                ));
            }
            PassportIssuanceOfferState::CredentialIssued => {
                return Err(CliError::cli_other_error(
                    "credential has already been issued for this access token".to_string(),
                ));
            }
            PassportIssuanceOfferState::Expired => {
                return Err(CliError::cli_other_error(
                    "access token entitlement has expired".to_string(),
                ));
            }
        }
        if passport_issuance_offer_expired(record, now) {
            return Err(CliError::cli_other_error(
                "access token entitlement has expired".to_string(),
            ));
        }
        if normalize_credential_issuer(&record.offer.credential_issuer)?
            != normalize_credential_issuer(configured_credential_issuer)?
        {
            return Err(CliError::policy_error(
                "offer credential_issuer does not match the configured issuer metadata".to_string(),
            ));
        }
        Ok(record)
    }

    pub fn redeem_credential(
        &mut self,
        metadata: &Oid4vciCredentialIssuerMetadata,
        access_token: &str,
        request: &Oid4vciCredentialRequest,
        now: u64,
        portable_signing_keypair: Option<&Keypair>,
        portable_status_registry: Option<(&Path, &PassportStatusRegistry)>,
        keys: &dyn RoleKeyResolver,
    ) -> Result<Oid4vciCredentialResponse, CliError> {
        request.validate()?;
        metadata.validate()?;
        let offer_id = self
            .validate_credential_entitlement(&metadata.credential_issuer, access_token, now)?
            .offer_id
            .clone();
        let Some(record) = self.offers.get_mut(&offer_id) else {
            return Err(CliError::cli_other_error(
                "access token resolved to a missing issuance offer".to_string(),
            ));
        };
        // A stored offer is acted on only after its passport verifies.
        verify_passport_issuance_offer_record(record, keys)?;
        refresh_passport_issuance_offer_state(record, now);

        let credential_configuration_id = request
            .validate_against_metadata(metadata)
            .map_err(CliError::from)?;
        let expected_configuration_id = record.offer.primary_configuration_id()?;
        if credential_configuration_id != expected_configuration_id {
            return Err(CliError::policy_error(format!(
                "credential_configuration_id `{credential_configuration_id}` does not match offer configuration `{expected_configuration_id}`"
            )));
        }

        let expected_subject = record
            .offer
            .chio_offer_context
            .as_ref()
            .map(|context| context.subject.as_str())
            .unwrap_or(record.passport.subject.as_str());
        if request.subject != expected_subject {
            return Err(CliError::cli_other_error(format!(
                "credential request subject `{}` does not match offer subject `{expected_subject}`",
                request.subject
            )));
        }

        let format = metadata
            .credential_configuration(expected_configuration_id)
            .map_err(CliError::from)?
            .format
            .clone();
        if request
            .format
            .as_ref()
            .is_some_and(|requested_format| requested_format != &format)
        {
            return Err(CliError::cli_other_error(format!(
                "credential request format does not match offer format `{format}`"
            )));
        }
        let portable_status_reference = portable_status_registry
            .map(|(path, registry)| {
                crate::passport_revocation::portable_passport_status_reference(
                    path,
                    registry,
                    &record.passport,
                    now,
                    keys,
                )
            })
            .transpose()?;

        let response = if format == CHIO_PASSPORT_SD_JWT_VC_FORMAT {
            let keypair = portable_signing_keypair.ok_or_else(|| {
                CliError::cli_other_error(
                    "portable sd-jwt vc issuance requires a signing keypair".to_string(),
                )
            })?;
            let status_reference = portable_status_reference.clone();
            let envelope = issue_chio_passport_sd_jwt_vc(
                &record.passport,
                &metadata.credential_issuer,
                keypair,
                now,
                status_reference.clone(),
            )
            .map_err(|error| CliError::policy_error(error.to_string()))?;
            Oid4vciCredentialResponse::new_portable_sd_jwt(
                format.clone(),
                envelope.compact,
                envelope.passport_id,
                envelope.subject_did,
                status_reference,
                envelope.issuer_jwk,
            )
            .map_err(|error| CliError::policy_error(error.to_string()))?
        } else if format == CHIO_PASSPORT_JWT_VC_JSON_FORMAT {
            let keypair = portable_signing_keypair.ok_or_else(|| {
                CliError::cli_other_error(
                    "portable jwt_vc_json issuance requires a signing keypair".to_string(),
                )
            })?;
            let status_reference = portable_status_reference.clone();
            let envelope = issue_chio_passport_jwt_vc_json(
                &record.passport,
                &metadata.credential_issuer,
                keypair,
                now,
                status_reference.clone(),
            )
            .map_err(|error| CliError::policy_error(error.to_string()))?;
            Oid4vciCredentialResponse::new_portable_jwt_vc_json(
                format.clone(),
                envelope.compact,
                envelope.passport_id,
                envelope.subject_did,
                status_reference,
                envelope.issuer_jwk,
            )
            .map_err(|error| CliError::policy_error(error.to_string()))?
        } else {
            Oid4vciCredentialResponse::new_with_status_reference(
                format.clone(),
                record.passport.clone(),
                portable_status_reference,
            )
            .map_err(|error| CliError::policy_error(error.to_string()))?
        };
        response.validate(now, Some(&format), Some(expected_subject))?;
        record.state = PassportIssuanceOfferState::CredentialIssued;
        record.credential_issued_at = Some(now);
        Ok(response)
    }
}

/// What a challenge is spent on. A challenge is single use: verification
/// spends an issued challenge, and federated issuance spends an issued
/// challenge or one verified for exactly the presentation it issues against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeConsumer {
    Verification,
    FederatedIssuance,
}

#[derive(Debug, Clone)]
pub struct PassportVerifierChallengeStore {
    path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Oid4vpVerifierTransactionStore {
    path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Oid4vpTransactionSnapshot {
    pub request: Oid4vpRequestObject,
    pub request_jwt: String,
    pub transaction: WalletExchangeTransactionState,
}

impl PassportVerifierChallengeStore {
    pub fn open(path: &Path) -> Result<Self, CliError> {
        let store = Self {
            path: path.to_path_buf(),
        };
        let connection = store.connection()?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS passport_verifier_challenges (
                challenge_id TEXT PRIMARY KEY,
                verifier TEXT NOT NULL,
                nonce TEXT NOT NULL,
                policy_id TEXT,
                challenge_hash TEXT NOT NULL,
                challenge_json TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL,
                consumed_at INTEGER,
                presentation_hash TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_passport_verifier_challenges_status
                ON passport_verifier_challenges(status, expires_at);",
        )?;
        Ok(store)
    }

    pub fn register(&self, challenge: &PassportPresentationChallenge) -> Result<(), CliError> {
        let connection = self.connection()?;
        let stored = stored_challenge_row(challenge)?;
        connection.execute(
            "INSERT INTO passport_verifier_challenges (
                challenge_id,
                verifier,
                nonce,
                policy_id,
                challenge_hash,
                challenge_json,
                issued_at,
                expires_at,
                status,
                consumed_at,
                presentation_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL)",
            params![
                stored.challenge_id,
                stored.verifier,
                stored.nonce,
                stored.policy_id,
                stored.challenge_hash,
                stored.challenge_json,
                sqlite_i64(stored.issued_at, "passport verifier challenge issued_at")?,
                sqlite_i64(stored.expires_at, "passport verifier challenge expires_at")?,
                CHALLENGE_STATUS_ISSUED,
            ],
        )?;
        Ok(())
    }

    pub fn fetch_active(
        &self,
        challenge_id: &str,
        now: u64,
    ) -> Result<PassportPresentationChallenge, CliError> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let Some((challenge_json, status, expires_at_raw)) = transaction
            .query_row(
                "SELECT challenge_json, status, expires_at
                 FROM passport_verifier_challenges
                 WHERE challenge_id = ?1",
                [challenge_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Err(CliError::cli_other_error(format!(
                "challenge `{challenge_id}` is not registered in the verifier challenge store"
            )));
        };
        let expires_at = sqlite_u64(expires_at_raw, "passport verifier challenge expires_at")?;
        match status.as_str() {
            CHALLENGE_STATUS_ISSUED => {}
            CHALLENGE_STATUS_VERIFIED | CHALLENGE_STATUS_CONSUMED => {
                return Err(CliError::cli_other_error(format!(
                    "challenge `{challenge_id}` has already been consumed"
                )))
            }
            CHALLENGE_STATUS_EXPIRED => {
                return Err(CliError::cli_other_error(format!(
                    "challenge `{challenge_id}` has already expired"
                )))
            }
            other => {
                return Err(CliError::cli_other_error(format!(
                    "challenge `{challenge_id}` has unknown stored status `{other}`"
                )))
            }
        }
        if now > expires_at {
            transaction.execute(
                "UPDATE passport_verifier_challenges
                 SET status = ?2
                 WHERE challenge_id = ?1",
                params![challenge_id, CHALLENGE_STATUS_EXPIRED],
            )?;
            transaction.commit()?;
            return Err(CliError::cli_other_error(format!(
                "challenge `{challenge_id}` expired before it could be fetched"
            )));
        }
        let challenge: PassportPresentationChallenge =
            crate::signed_input::decode(challenge_json.as_bytes())?;
        if challenge_identifier(&challenge) != challenge_id
            || unix_from_rfc3339(&challenge.expires_at)? != expires_at
        {
            return Err(CliError::RecordBinding("challenge_id/expires_at"));
        }
        verify_passport_presentation_challenge(&challenge, now)
            .map_err(|error| CliError::policy_error(error.to_string()))?;
        transaction.commit()?;
        Ok(challenge)
    }

    /// Spends `challenge` for `consumer` with `presentation`. Each challenge
    /// admits one verification and one federated issuance at most, and the
    /// issuance after a verification must carry the verified presentation;
    /// every other reuse is refused as already consumed.
    pub fn consume(
        &self,
        challenge: &PassportPresentationChallenge,
        presentation: &PassportPresentationResponse,
        consumer: ChallengeConsumer,
        now: u64,
    ) -> Result<(), CliError> {
        let presented_hash = sha256_hex(&canonical_json_bytes(presentation)?);
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let challenge_id = challenge_identifier(challenge);
        let Some((stored_challenge_hash, status, expires_at_raw, verified_hash)) = transaction
            .query_row(
                "SELECT challenge_hash, status, expires_at, presentation_hash
                 FROM passport_verifier_challenges
                 WHERE challenge_id = ?1",
                [AsRef::<str>::as_ref(&challenge_id)],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional()?
        else {
            return Err(CliError::cli_other_error(format!(
                "challenge `{}` is not registered in the verifier challenge store",
                challenge_id
            )));
        };
        let expected_hash = challenge_hash(challenge)?;
        if stored_challenge_hash != expected_hash {
            return Err(CliError::cli_other_error(format!(
                "stored verifier challenge `{}` does not match the provided challenge payload",
                challenge_id
            )));
        }
        let expires_at = sqlite_u64(expires_at_raw, "passport verifier challenge expires_at")?;
        let spent_from = match (status.as_str(), consumer) {
            (CHALLENGE_STATUS_ISSUED, _) => CHALLENGE_STATUS_ISSUED,
            (CHALLENGE_STATUS_VERIFIED, ChallengeConsumer::FederatedIssuance)
                if verified_hash.as_deref() == Some(presented_hash.as_str()) =>
            {
                CHALLENGE_STATUS_VERIFIED
            }
            (CHALLENGE_STATUS_VERIFIED | CHALLENGE_STATUS_CONSUMED, _) => {
                return Err(CliError::cli_other_error(format!(
                    "challenge `{}` has already been consumed",
                    challenge_id
                )))
            }
            (CHALLENGE_STATUS_EXPIRED, _) => {
                return Err(CliError::cli_other_error(format!(
                    "challenge `{}` has already expired",
                    challenge_id
                )))
            }
            (other, _) => {
                return Err(CliError::cli_other_error(format!(
                    "challenge `{}` has unknown stored status `{other}`",
                    challenge_id
                )))
            }
        };
        if now > expires_at {
            transaction.execute(
                "UPDATE passport_verifier_challenges
                 SET status = ?2
                 WHERE challenge_id = ?1",
                params![
                    AsRef::<str>::as_ref(&challenge_id),
                    CHALLENGE_STATUS_EXPIRED
                ],
            )?;
            transaction.commit()?;
            return Err(CliError::cli_other_error(format!(
                "challenge `{}` expired before it could be consumed",
                challenge_id
            )));
        }
        let spent_to = match consumer {
            ChallengeConsumer::Verification => CHALLENGE_STATUS_VERIFIED,
            ChallengeConsumer::FederatedIssuance => CHALLENGE_STATUS_CONSUMED,
        };
        let updated = transaction.execute(
            "UPDATE passport_verifier_challenges
             SET status = ?2, consumed_at = ?3, presentation_hash = ?5
             WHERE challenge_id = ?1 AND status = ?4",
            params![
                AsRef::<str>::as_ref(&challenge_id),
                spent_to,
                sqlite_i64(now, "passport verifier challenge consumed_at")?,
                spent_from,
                presented_hash,
            ],
        )?;
        if updated != 1 {
            return Err(CliError::cli_other_error(format!(
                "challenge `{}` could not be consumed safely",
                challenge_id
            )));
        }
        transaction.commit()?;
        Ok(())
    }

    fn connection(&self) -> Result<Connection, CliError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(Connection::open(&self.path)?)
    }
}

impl Oid4vpVerifierTransactionStore {
    pub fn open(path: &Path) -> Result<Self, CliError> {
        let store = Self {
            path: path.to_path_buf(),
        };
        let connection = store.connection()?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS passport_oid4vp_transactions (
                request_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                state TEXT NOT NULL,
                response_uri TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                request_json TEXT NOT NULL,
                request_jwt TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL,
                consumed_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_passport_oid4vp_transactions_status
                ON passport_oid4vp_transactions(status, expires_at);",
        )?;
        Ok(store)
    }

    pub fn register(
        &self,
        request: &Oid4vpRequestObject,
        request_jwt: &str,
    ) -> Result<(), CliError> {
        let connection = self.connection()?;
        let stored = stored_oid4vp_request_row(request, request_jwt)?;
        connection.execute(
            "INSERT INTO passport_oid4vp_transactions (
                request_id,
                client_id,
                nonce,
                state,
                response_uri,
                request_hash,
                request_json,
                request_jwt,
                issued_at,
                expires_at,
                status,
                consumed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL)",
            params![
                stored.request_id,
                stored.client_id,
                stored.nonce,
                stored.state,
                stored.response_uri,
                stored.request_hash,
                stored.request_json,
                stored.request_jwt,
                sqlite_i64(stored.issued_at, "OID4VP transaction issued_at")?,
                sqlite_i64(stored.expires_at, "OID4VP transaction expires_at")?,
                OID4VP_TRANSACTION_STATUS_ISSUED,
            ],
        )?;
        Ok(())
    }

    pub fn fetch_active(
        &self,
        request_id: &str,
        now: u64,
    ) -> Result<(Oid4vpRequestObject, String), CliError> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let Some((request_json, request_jwt, status, expires_at_raw)) = transaction
            .query_row(
                "SELECT request_json, request_jwt, status, expires_at
                 FROM passport_oid4vp_transactions
                 WHERE request_id = ?1",
                [request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?
        else {
            return Err(CliError::cli_other_error(format!(
                "OID4VP request `{request_id}` is not registered in the verifier transaction store"
            )));
        };
        let expires_at = sqlite_u64(expires_at_raw, "OID4VP transaction expires_at")?;
        match status.as_str() {
            OID4VP_TRANSACTION_STATUS_ISSUED => {}
            OID4VP_TRANSACTION_STATUS_CONSUMED => {
                return Err(CliError::cli_other_error(format!(
                    "OID4VP request `{request_id}` has already been consumed"
                )))
            }
            OID4VP_TRANSACTION_STATUS_EXPIRED => {
                return Err(CliError::cli_other_error(format!(
                    "OID4VP request `{request_id}` has already expired"
                )))
            }
            other => {
                return Err(CliError::cli_other_error(format!(
                    "OID4VP request `{request_id}` has unknown stored status `{other}`"
                )))
            }
        }
        if now > expires_at {
            transaction.execute(
                "UPDATE passport_oid4vp_transactions
                 SET status = ?2
                 WHERE request_id = ?1",
                params![request_id, OID4VP_TRANSACTION_STATUS_EXPIRED],
            )?;
            transaction.commit()?;
            return Err(CliError::cli_other_error(format!(
                "OID4VP request `{request_id}` expired before it could be fetched"
            )));
        }
        let request: Oid4vpRequestObject = crate::signed_input::decode(request_json.as_bytes())?;
        if request.jti != request_id || request.exp != expires_at {
            return Err(CliError::RecordBinding("request_id/expires_at"));
        }
        transaction.commit()?;
        Ok((request, request_jwt))
    }

    pub fn snapshot(
        &self,
        request_id: &str,
        now: u64,
    ) -> Result<Oid4vpTransactionSnapshot, CliError> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let Some((
            request_json,
            request_jwt,
            status,
            issued_at_raw,
            expires_at_raw,
            consumed_at_raw,
        )) = transaction
            .query_row(
                "SELECT request_json, request_jwt, status, issued_at, expires_at, consumed_at
                 FROM passport_oid4vp_transactions
                 WHERE request_id = ?1",
                [request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                    ))
                },
            )
            .optional()?
        else {
            return Err(CliError::cli_other_error(format!(
                "OID4VP request `{request_id}` is not registered in the verifier transaction store"
            )));
        };
        let issued_at = sqlite_u64(issued_at_raw, "OID4VP transaction issued_at")?;
        let expires_at = sqlite_u64(expires_at_raw, "OID4VP transaction expires_at")?;
        let consumed_at = consumed_at_raw
            .map(|value| sqlite_u64(value, "OID4VP transaction consumed_at"))
            .transpose()?;
        let mut status = wallet_exchange_status_from_store(status.as_str())?;
        if status == WalletExchangeTransactionStatus::Issued && now > expires_at {
            transaction.execute(
                "UPDATE passport_oid4vp_transactions
                 SET status = ?2
                 WHERE request_id = ?1",
                params![request_id, OID4VP_TRANSACTION_STATUS_EXPIRED],
            )?;
            status = WalletExchangeTransactionStatus::Expired;
        }
        let request: Oid4vpRequestObject = crate::signed_input::decode(request_json.as_bytes())?;
        if request.jti != request_id || request.iat != issued_at || request.exp != expires_at {
            return Err(CliError::RecordBinding("request_id/issued_at/expires_at"));
        }
        let transaction_state = build_wallet_exchange_transaction_state(
            &request.jti,
            status,
            issued_at,
            expires_at,
            consumed_at,
        )?;
        transaction.commit()?;
        Ok(Oid4vpTransactionSnapshot {
            request,
            request_jwt,
            transaction: transaction_state,
        })
    }

    pub fn consume(
        &self,
        request: &Oid4vpRequestObject,
        request_jwt: &str,
        now: u64,
    ) -> Result<(), CliError> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let Some((request_hash, status, expires_at_raw)) = transaction
            .query_row(
                "SELECT request_hash, status, expires_at
                 FROM passport_oid4vp_transactions
                 WHERE request_id = ?1",
                [request.jti.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Err(CliError::cli_other_error(format!(
                "OID4VP request `{}` is not registered in the verifier transaction store",
                request.jti
            )));
        };
        let expected_hash = sha256_hex(request_jwt.as_bytes());
        if request_hash != expected_hash {
            return Err(CliError::cli_other_error(format!(
                "stored OID4VP request `{}` does not match the provided request JWT",
                request.jti
            )));
        }
        let expires_at = sqlite_u64(expires_at_raw, "OID4VP transaction expires_at")?;
        match status.as_str() {
            OID4VP_TRANSACTION_STATUS_CONSUMED => {
                return Err(CliError::cli_other_error(format!(
                    "OID4VP request `{}` has already been consumed",
                    request.jti
                )))
            }
            OID4VP_TRANSACTION_STATUS_EXPIRED => {
                return Err(CliError::cli_other_error(format!(
                    "OID4VP request `{}` has already expired",
                    request.jti
                )))
            }
            OID4VP_TRANSACTION_STATUS_ISSUED => {}
            other => {
                return Err(CliError::cli_other_error(format!(
                    "OID4VP request `{}` has unknown stored status `{other}`",
                    request.jti
                )))
            }
        }
        if now > expires_at {
            transaction.execute(
                "UPDATE passport_oid4vp_transactions
                 SET status = ?2
                 WHERE request_id = ?1",
                params![request.jti.as_str(), OID4VP_TRANSACTION_STATUS_EXPIRED],
            )?;
            transaction.commit()?;
            return Err(CliError::cli_other_error(format!(
                "OID4VP request `{}` expired before it could be consumed",
                request.jti
            )));
        }
        let updated = transaction.execute(
            "UPDATE passport_oid4vp_transactions
             SET status = ?2, consumed_at = ?3
             WHERE request_id = ?1 AND status = ?4",
            params![
                request.jti.as_str(),
                OID4VP_TRANSACTION_STATUS_CONSUMED,
                sqlite_i64(now, "OID4VP transaction consumed_at")?,
                OID4VP_TRANSACTION_STATUS_ISSUED,
            ],
        )?;
        if updated != 1 {
            return Err(CliError::cli_other_error(format!(
                "OID4VP request `{}` could not be consumed safely",
                request.jti
            )));
        }
        transaction.commit()?;
        Ok(())
    }

    fn connection(&self) -> Result<Connection, CliError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(Connection::open(&self.path)?)
    }
}

#[derive(Debug)]
struct StoredChallengeRow {
    challenge_id: String,
    verifier: String,
    nonce: String,
    policy_id: Option<String>,
    challenge_hash: String,
    challenge_json: String,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Debug)]
struct StoredOid4vpRequestRow {
    request_id: String,
    client_id: String,
    nonce: String,
    state: String,
    response_uri: String,
    request_hash: String,
    request_json: String,
    request_jwt: String,
    issued_at: u64,
    expires_at: u64,
}

fn wallet_exchange_status_from_store(
    value: &str,
) -> Result<WalletExchangeTransactionStatus, CliError> {
    match value {
        OID4VP_TRANSACTION_STATUS_ISSUED => Ok(WalletExchangeTransactionStatus::Issued),
        OID4VP_TRANSACTION_STATUS_CONSUMED => Ok(WalletExchangeTransactionStatus::Consumed),
        OID4VP_TRANSACTION_STATUS_EXPIRED => Ok(WalletExchangeTransactionStatus::Expired),
        other => Err(CliError::cli_other_error(format!(
            "OID4VP request has unknown stored status `{other}`"
        ))),
    }
}

fn build_wallet_exchange_transaction_state(
    request_id: &str,
    status: WalletExchangeTransactionStatus,
    issued_at: u64,
    expires_at: u64,
    consumed_at: Option<u64>,
) -> Result<WalletExchangeTransactionState, CliError> {
    let state = match status {
        WalletExchangeTransactionStatus::Issued => {
            WalletExchangeTransactionState::issued(request_id, request_id, issued_at, expires_at)
        }
        WalletExchangeTransactionStatus::Consumed => {
            let consumed_at = consumed_at.ok_or_else(|| {
                CliError::cli_other_error(format!(
                    "OID4VP request `{request_id}` is marked consumed without consumed_at"
                ))
            })?;
            WalletExchangeTransactionState::consumed(
                request_id,
                request_id,
                issued_at,
                expires_at,
                consumed_at,
            )
        }
        WalletExchangeTransactionStatus::Expired => {
            WalletExchangeTransactionState::expired(request_id, request_id, issued_at, expires_at)
        }
    };
    state
        .validate()
        .map_err(|error| CliError::policy_error(error.to_string()))?;
    Ok(state)
}

fn stored_challenge_row(
    challenge: &PassportPresentationChallenge,
) -> Result<StoredChallengeRow, CliError> {
    Ok(StoredChallengeRow {
        challenge_id: challenge_identifier(challenge).into_owned(),
        verifier: challenge.verifier.clone(),
        nonce: challenge.nonce.clone(),
        policy_id: challenge
            .policy_ref
            .as_ref()
            .map(|reference| reference.policy_id.clone()),
        challenge_hash: challenge_hash(challenge)?,
        challenge_json: serde_json::to_string(challenge)?,
        issued_at: unix_from_rfc3339(&challenge.issued_at)?,
        expires_at: unix_from_rfc3339(&challenge.expires_at)?,
    })
}

fn stored_oid4vp_request_row(
    request: &Oid4vpRequestObject,
    request_jwt: &str,
) -> Result<StoredOid4vpRequestRow, CliError> {
    Ok(StoredOid4vpRequestRow {
        request_id: request.jti.clone(),
        client_id: request.client_id.clone(),
        nonce: request.nonce.clone(),
        state: request.state.clone(),
        response_uri: request.response_uri.clone(),
        request_hash: sha256_hex(request_jwt.as_bytes()),
        request_json: serde_json::to_string(request)?,
        request_jwt: request_jwt.to_string(),
        issued_at: request.iat,
        expires_at: request.exp,
    })
}

pub fn challenge_identifier(challenge: &PassportPresentationChallenge) -> Cow<'_, str> {
    challenge
        .challenge_id
        .as_deref()
        .map(Cow::Borrowed)
        .unwrap_or_else(|| Cow::Borrowed(&challenge.nonce))
}

fn challenge_hash(challenge: &PassportPresentationChallenge) -> Result<String, CliError> {
    Ok(sha256_hex(&canonical_json_bytes(challenge)?))
}

fn unix_from_rfc3339(value: &str) -> Result<u64, CliError> {
    let datetime = DateTime::parse_from_rfc3339(value).map_err(|error| {
        CliError::cli_other_error(format!("invalid RFC3339 timestamp: {error}"))
    })?;
    u64::try_from(datetime.timestamp())
        .map_err(|_| CliError::cli_other_error(format!("invalid RFC3339 timestamp: {value}")))
}

fn unix_timestamp_now() -> Result<u64, chio_security_types::clock::ClockError> {
    use chio_security_types::clock::{Clock, SystemClock};
    SystemClock.unix_millis().map(|now| now.as_secs())
}

fn verify_passport_lifecycle_record(record: &PassportLifecycleRecord) -> Result<(), CliError> {
    record
        .validate()
        .map_err(|error| CliError::policy_error(error.to_string()))
}

/// `record` with every field a revocation writes set to the larger, by JSON
/// encoding, of its current value and the largest value a revocation may
/// write. Revoking `record` any number of times leaves it no larger than
/// this form, and never makes this form larger.
fn largest_revoked_lifecycle_record(
    record: &PassportLifecycleRecord,
) -> Result<PassportLifecycleRecord, CliError> {
    use crate::signed_input::{encoded_len, largest_revocation_reason};
    let mut largest = record.clone();
    if encoded_len(&record.status)? < encoded_len(&PassportLifecycleState::Revoked)? {
        largest.status = PassportLifecycleState::Revoked;
    }
    largest.updated_at = u64::MAX;
    largest.revoked_at = Some(u64::MAX);
    largest.revoked_reason = Some(largest_revocation_reason(record.revoked_reason.as_deref())?);
    Ok(largest)
}

fn passport_lifecycle_resolution_from_record(
    record: &PassportLifecycleRecord,
    at: u64,
) -> PassportLifecycleResolution {
    let state = if record.status == PassportLifecycleState::Active
        && passport_lifecycle_is_stale(record, at)
    {
        PassportLifecycleState::Stale
    } else {
        record.status
    };
    PassportLifecycleResolution {
        passport_id: record.passport_id.clone(),
        subject: record.subject.clone(),
        issuers: record.issuers.clone(),
        issuer_count: record.issuer_count,
        state,
        published_at: Some(record.published_at),
        updated_at: Some(record.updated_at),
        superseded_by: record.superseded_by.clone(),
        revoked_at: record.revoked_at,
        revoked_reason: record.revoked_reason.clone(),
        distribution: record.distribution.clone(),
        valid_until: record.valid_until.clone(),
        source: None,
    }
}

fn passport_lifecycle_is_stale(record: &PassportLifecycleRecord, at: u64) -> bool {
    record
        .distribution
        .cache_ttl_secs
        .is_some_and(|ttl| record.updated_at.saturating_add(ttl) < at)
}

/// The stored shape of an offer record: id, offer and state invariants. It
/// trusts nothing about the embedded passport.
fn check_passport_issuance_offer_record_shape(
    record: &PassportIssuanceOfferRecord,
) -> Result<(), CliError> {
    if record.offer_id.trim().is_empty() {
        return Err(CliError::cli_other_error(
            "passport issuance offer entries must include a non-empty offer_id".to_string(),
        ));
    }
    record.offer.validate().map_err(CliError::from)?;
    if record.state == PassportIssuanceOfferState::TokenIssued && record.access_token.is_none() {
        return Err(CliError::cli_other_error(format!(
            "passport issuance offer `{}` cannot be token-issued without an access_token",
            record.offer_id
        )));
    }
    if record.state == PassportIssuanceOfferState::CredentialIssued
        && record.credential_issued_at.is_none()
    {
        return Err(CliError::cli_other_error(format!(
            "passport issuance offer `{}` cannot be credential-issued without credential_issued_at",
            record.offer_id
        )));
    }
    Ok(())
}

/// An offer record the service may act on: its shape, its embedded passport
/// verified under `keys` at the offer's issue time, and the offer context
/// bound to that verified passport.
fn verify_passport_issuance_offer_record(
    record: &PassportIssuanceOfferRecord,
    keys: &dyn RoleKeyResolver,
) -> Result<(), CliError> {
    check_passport_issuance_offer_record_shape(record)?;
    let verification = verify_agent_passport(&record.passport, keys, record.issued_at)
        .map_err(CliError::from)?;
    if let Some(context) = record.offer.chio_offer_context.as_ref() {
        if context.passport_id != verification.passport_id {
            return Err(CliError::cli_other_error(format!(
                    "passport issuance offer `{}` stores a passport_id that does not match the embedded passport",
                record.offer_id
            )));
        }
        if context.subject != verification.subject {
            return Err(CliError::cli_other_error(format!(
                    "passport issuance offer `{}` stores a subject that does not match the embedded passport",
                record.offer_id
            )));
        }
        if unix_from_rfc3339(&context.expires_at)? != record.expires_at {
            return Err(CliError::cli_other_error(format!(
                "passport issuance offer `{}` has mismatched expires_at metadata",
                record.offer_id
            )));
        }
    }
    Ok(())
}

fn refresh_passport_issuance_offer_state(record: &mut PassportIssuanceOfferRecord, now: u64) {
    if record.state == PassportIssuanceOfferState::CredentialIssued {
        return;
    }
    if passport_issuance_offer_expired(record, now) {
        record.state = PassportIssuanceOfferState::Expired;
    }
}

fn passport_issuance_offer_expired(record: &PassportIssuanceOfferRecord, now: u64) -> bool {
    now > record.expires_at
        || record
            .access_token_expires_at
            .is_some_and(|expires_at| now > expires_at)
}

fn normalize_credential_issuer(value: &str) -> Result<String, CliError> {
    let normalized = value.trim().trim_end_matches('/');
    if normalized.is_empty() {
        return Err(CliError::policy_constraint_error(
            "credential_issuer must be non-empty".to_string(),
        ));
    }
    Ok(normalized.to_string())
}

struct KeyId;

impl KeyId {
    fn generate() -> String {
        chio_core::Keypair::generate().public_key().id().to_hex()
    }
}

#[cfg(test)]
mod revocation_lag_tests {
    use super::*;

    /// Insert a minimal active lifecycle record so revoke() finds an entry.
    fn seed_one_passport(registry: &mut PassportStatusRegistry) -> String {
        let passport_id = "passport-revocation-lag".to_string();
        let record = PassportLifecycleRecord {
            passport_id: passport_id.clone(),
            subject: "did:example:subject".to_string(),
            issuers: Vec::new(),
            issuer_count: 0,
            credential_digests: vec!["ab".repeat(32)],
            published_at: 1_000,
            updated_at: 1_000,
            status: PassportLifecycleState::Active,
            superseded_by: None,
            revoked_at: None,
            revoked_reason: None,
            distribution: PassportStatusDistribution::default(),
            valid_until: "2099-01-01T00:00:00Z".to_string(),
        };
        registry.passports.insert(passport_id.clone(), record);
        passport_id
    }

    #[test]
    fn passport_lifecycle_revoke_does_not_observe_capability_revocation_lag() {
        // A passport lifecycle revoke must NOT emit the capability-revocation lag
        // family; that SLO is observed from the actual capability revoke paths
        // (see the cluster delta module).
        let mut registry = PassportStatusRegistry::default();
        let passport_id = seed_one_passport(&mut registry);

        let mut before = String::new();
        chio_metrics_spec::runtime::families::CAPABILITY_REVOCATION_LAG.render(&mut before);

        let now =
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
        let revoked_at = now.saturating_sub(45);
        let _ = registry
            .revoke(&passport_id, Some("compromise"), Some(revoked_at))
            .unwrap_or_else(|error| panic!("revoke succeeds: {error:?}"));

        let mut after = String::new();
        chio_metrics_spec::runtime::families::CAPABILITY_REVOCATION_LAG.render(&mut after);
        assert_eq!(
            before, after,
            "a passport lifecycle revoke must not observe a capability revocation lag sample"
        );
    }
}

#[cfg(test)]
mod registry_update_error_tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn registry_update_error_source_reaches_retained_cli_error() {
        for error in [
            RegistryUpdateError::Load(CliError::cli_other_error("cause")),
            RegistryUpdateError::Refused(CliError::cli_other_error("cause")),
            RegistryUpdateError::Persist(CliError::cli_other_error("cause")),
        ] {
            let source = error.source();
            assert!(
                source.is_some_and(|cause| cause.downcast_ref::<CliError>().is_some()),
                "{error:?} must expose its retained CliError"
            );
        }
    }

    #[test]
    fn registry_update_error_without_native_cause_has_no_source() {
        assert!(RegistryUpdateError::Busy.source().is_none());
        assert!(RegistryUpdateError::Unsupported.source().is_none());
    }
}
