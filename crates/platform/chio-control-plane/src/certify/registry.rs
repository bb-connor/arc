use std::collections::BTreeMap;
use std::path::Path;

use crate::passport_verifier::RegistryUpdateError;
use crate::CliError;

use super::helpers::unix_now;
use super::schema::{
    is_supported_certification_registry_version, CERTIFICATION_PUBLIC_SEARCH_SCHEMA,
    CERTIFICATION_PUBLIC_TRANSPARENCY_SCHEMA, CERTIFICATION_REGISTRY_VERSION,
};
use super::types::{
    CertificationDisputeRecord, CertificationDisputeRequest, CertificationDisputeState,
    CertificationEntryView, CertificationPublicPublisher, CertificationPublicSearchQuery,
    CertificationPublicSearchResponse, CertificationPublicSearchResult, CertificationRegistry,
    CertificationRegistryEntry, CertificationRegistryState, CertificationResolutionResponse,
    CertificationResolutionState, CertificationTransparencyEvent,
    CertificationTransparencyEventKind, CertificationTransparencyQuery,
    CertificationTransparencyResponse, SignedCertificationCheck,
};
use super::verify::{
    certification_artifact_id, verify_certification_registry_entry,
    verify_signed_certification_check, TrustedCertificationKeys,
};

#[cfg(test)]
#[path = "registry/fixtures.rs"]
pub(crate) mod test_fixtures;

#[cfg(test)]
#[path = "registry/revocation_capacity.rs"]
pub(crate) mod revocation_capacity;

#[cfg(test)]
#[path = "registry/older_registry_files.rs"]
mod older_registry_files;

#[cfg(test)]
#[path = "registry/registry_writer_lock.rs"]
mod registry_writer_lock;

impl Default for CertificationRegistry {
    fn default() -> Self {
        Self {
            version: CERTIFICATION_REGISTRY_VERSION.to_string(),
            artifacts: BTreeMap::new(),
        }
    }
}

impl CertificationRegistry {
    pub(crate) fn load(path: &Path) -> Result<Self, CliError> {
        match crate::signed_input::read_bounded(path) {
            Ok(bytes) => {
                let registry: Self = crate::signed_input::decode(&bytes)?;
                if !is_supported_certification_registry_version(&registry.version) {
                    return Err(CliError::attest_error(format!(
                        "unsupported certification registry version: {}",
                        registry.version
                    )));
                }
                for (key, entry) in &registry.artifacts {
                    if key != &entry.artifact_id {
                        return Err(CliError::RecordBinding("artifact_id"));
                    }
                    verify_certification_registry_entry(entry)?;
                }
                Ok(registry)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(CliError::Io(error)),
        }
    }

    /// Loads the registry at `path` under its writer lock, applies `change`,
    /// and persists the result, keeping room for every entry to be revoked,
    /// before the lock is released. This is the registry's only writer.
    ///
    /// `change` receives the registry freshly loaded under the lock and must
    /// change it in place. Replacing it with a different or earlier value
    /// would persist that value and defeat the single-writer guarantee, so
    /// callers are trusted to only mutate the loaded registry, as the
    /// trust-control handlers and CLI commands do.
    pub(crate) fn update<R>(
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

    pub(crate) fn get(&self, artifact_id: &str) -> Option<&CertificationRegistryEntry> {
        self.artifacts.get(artifact_id)
    }

    /// Publishes `artifact` when its signer is one of the `trusted` keys.
    pub(crate) fn publish(
        &mut self,
        artifact: SignedCertificationCheck,
        trusted: &TrustedCertificationKeys,
    ) -> Result<CertificationRegistryEntry, CliError> {
        verify_signed_certification_check(&artifact, trusted)?;
        let clock_now = unix_now()?;
        self.version = CERTIFICATION_REGISTRY_VERSION.to_string();
        let artifact_id = certification_artifact_id(&artifact)?;
        if let Some(existing) = self.artifacts.get(&artifact_id) {
            return Ok(existing.clone());
        }

        let published_at = clock_now;
        for existing in self.artifacts.values_mut() {
            if existing.tool_server_id == artifact.body.target.tool_server_id
                && existing.status == CertificationRegistryState::Active
            {
                existing.status = CertificationRegistryState::Superseded;
                existing.superseded_at = Some(published_at);
                existing.superseded_by = Some(artifact_id.clone());
            }
        }

        let entry = CertificationRegistryEntry {
            artifact_sha256: artifact_id.clone(),
            artifact_id: artifact_id.clone(),
            tool_server_id: artifact.body.target.tool_server_id.clone(),
            tool_server_name: artifact.body.target.tool_server_name.clone(),
            verdict: artifact.body.verdict,
            checked_at: artifact.body.checked_at,
            published_at,
            status: CertificationRegistryState::Active,
            superseded_at: None,
            superseded_by: None,
            revoked_at: None,
            revoked_reason: None,
            dispute: None,
            artifact,
        };
        self.artifacts.insert(artifact_id, entry.clone());
        Ok(entry)
    }

    pub(crate) fn resolve(&self, tool_server_id: &str) -> CertificationResolutionResponse {
        let mut matches = self
            .artifacts
            .values()
            .filter(|entry| entry.tool_server_id == tool_server_id)
            .cloned()
            .collect::<Vec<_>>();
        matches.sort_by(|left, right| {
            left.published_at
                .cmp(&right.published_at)
                .then(left.checked_at.cmp(&right.checked_at))
                .then(left.artifact_id.cmp(&right.artifact_id))
        });
        let total_entries = matches.len();
        let current = matches
            .iter()
            .rev()
            .find(|entry| entry.status == CertificationRegistryState::Active)
            .cloned()
            .or_else(|| {
                matches
                    .iter()
                    .rev()
                    .filter(|entry| entry.status == CertificationRegistryState::Revoked)
                    .max_by(|left, right| {
                        left.revoked_at
                            .cmp(&right.revoked_at)
                            .then(left.published_at.cmp(&right.published_at))
                            .then(left.checked_at.cmp(&right.checked_at))
                    })
                    .cloned()
            })
            .or_else(|| matches.last().cloned());
        let state = match current.as_ref().map(|entry| entry.status) {
            Some(CertificationRegistryState::Active) => CertificationResolutionState::Active,
            Some(CertificationRegistryState::Superseded) => {
                CertificationResolutionState::Superseded
            }
            Some(CertificationRegistryState::Revoked) => CertificationResolutionState::Revoked,
            None => CertificationResolutionState::NotFound,
        };
        CertificationResolutionResponse {
            tool_server_id: tool_server_id.to_string(),
            state,
            total_entries,
            current,
        }
    }

    pub(crate) fn revoke(
        &mut self,
        artifact_id: &str,
        reason: Option<&str>,
        revoked_at: Option<u64>,
    ) -> Result<CertificationRegistryEntry, CliError> {
        let Some(entry) = self.artifacts.get_mut(artifact_id) else {
            return Err(CliError::attest_error(format!(
                "certification artifact `{artifact_id}` was not found"
            )));
        };
        if let Some(reason) = reason {
            crate::signed_input::check_revocation_text("revocation reason", reason)?;
        }
        let revoked_at = match revoked_at {
            Some(at) => at,
            None => unix_now()?,
        };
        entry.status = CertificationRegistryState::Revoked;
        entry.revoked_at = Some(revoked_at);
        entry.revoked_reason = reason.map(str::to_string);
        Ok(entry.clone())
    }

    pub(crate) fn dispute(
        &mut self,
        artifact_id: &str,
        request: &CertificationDisputeRequest,
    ) -> Result<CertificationRegistryEntry, CliError> {
        let Some(entry) = self.artifacts.get_mut(artifact_id) else {
            return Err(CliError::attest_error(format!(
                "certification artifact `{artifact_id}` was not found"
            )));
        };
        // A resolved-revoked note becomes the revocation reason, so it carries
        // the reason bound; load refuses a zero dispute time.
        if let Some(note) = request.note.as_deref() {
            crate::signed_input::check_revocation_text("dispute note", note)?;
        }
        let updated_at = match request.updated_at {
            Some(at) => at,
            None => unix_now()?,
        };
        if updated_at == 0 {
            return Err(CliError::attest_error(
                "certification dispute updated_at must be nonzero",
            ));
        }
        let dispute = CertificationDisputeRecord {
            state: request.state,
            updated_at,
            note: request.note.clone(),
        };
        if request.state == CertificationDisputeState::ResolvedRevoked {
            entry.status = CertificationRegistryState::Revoked;
            entry.revoked_at = Some(updated_at);
            if entry.revoked_reason.is_none() {
                entry.revoked_reason = Some(
                    request
                        .note
                        .clone()
                        .unwrap_or_else(|| "dispute resolved as revoked".to_string()),
                );
            }
        }
        entry.dispute = Some(dispute);
        Ok(entry.clone())
    }

    pub(crate) fn search_public(
        &self,
        publisher: &CertificationPublicPublisher,
        metadata_expires_at: u64,
        query: &CertificationPublicSearchQuery,
    ) -> Result<CertificationPublicSearchResponse, crate::CliError> {
        let clock_now = unix_now()?;
        let mut results = self
            .artifacts
            .values()
            .filter(|entry| {
                query
                    .tool_server_id
                    .as_deref()
                    .is_none_or(|tool_server_id| entry.tool_server_id == tool_server_id)
            })
            .filter(|entry| {
                query
                    .criteria_profile
                    .as_deref()
                    .is_none_or(|criteria_profile| {
                        entry.artifact.body.criteria_profile == criteria_profile
                    })
            })
            .filter(|entry| {
                query
                    .evidence_profile
                    .as_deref()
                    .is_none_or(|evidence_profile| {
                        entry.artifact.body.evidence.evidence_profile == evidence_profile
                    })
            })
            .filter(|entry| query.status.is_none_or(|status| entry.status == status))
            .cloned()
            .map(|entry| CertificationPublicSearchResult {
                publisher: publisher.clone(),
                metadata_expires_at,
                entry,
            })
            .collect::<Vec<_>>();
        results.sort_by(|left, right| {
            left.entry
                .tool_server_id
                .cmp(&right.entry.tool_server_id)
                .then(right.entry.published_at.cmp(&left.entry.published_at))
                .then(right.entry.checked_at.cmp(&left.entry.checked_at))
                .then(left.entry.artifact_id.cmp(&right.entry.artifact_id))
        });
        Ok(CertificationPublicSearchResponse {
            schema: CERTIFICATION_PUBLIC_SEARCH_SCHEMA.to_string(),
            generated_at: clock_now,
            peer_count: 1,
            reachable_count: 1,
            count: results.len(),
            results,
            errors: Vec::new(),
        })
    }

    /// Each event's `signer_pinned` is computed from `trusted` for its entry.
    pub(crate) fn transparency(
        &self,
        publisher: &CertificationPublicPublisher,
        query: &CertificationTransparencyQuery,
        trusted: &TrustedCertificationKeys,
    ) -> Result<CertificationTransparencyResponse, crate::CliError> {
        let clock_now = unix_now()?;
        let mut events = Vec::new();
        for entry in self.artifacts.values() {
            if query
                .tool_server_id
                .as_deref()
                .is_some_and(|tool_server_id| entry.tool_server_id != tool_server_id)
            {
                continue;
            }
            let signer_pinned = CertificationEntryView::signer_pinned(&entry.artifact, trusted);
            events.push(CertificationTransparencyEvent {
                observed_at: entry.published_at,
                kind: CertificationTransparencyEventKind::Published,
                publisher: publisher.clone(),
                tool_server_id: entry.tool_server_id.clone(),
                artifact_id: entry.artifact_id.clone(),
                verdict: entry.verdict,
                status: entry.status,
                criteria_profile: entry.artifact.body.criteria_profile.clone(),
                evidence_profile: entry.artifact.body.evidence.evidence_profile.clone(),
                superseded_by: entry.superseded_by.clone(),
                revoked_reason: entry.revoked_reason.clone(),
                dispute: entry.dispute.clone(),
                signer_pinned,
            });
            if let Some(superseded_at) = entry.superseded_at {
                events.push(CertificationTransparencyEvent {
                    observed_at: superseded_at,
                    kind: CertificationTransparencyEventKind::Superseded,
                    publisher: publisher.clone(),
                    tool_server_id: entry.tool_server_id.clone(),
                    artifact_id: entry.artifact_id.clone(),
                    verdict: entry.verdict,
                    status: entry.status,
                    criteria_profile: entry.artifact.body.criteria_profile.clone(),
                    evidence_profile: entry.artifact.body.evidence.evidence_profile.clone(),
                    superseded_by: entry.superseded_by.clone(),
                    revoked_reason: entry.revoked_reason.clone(),
                    dispute: entry.dispute.clone(),
                    signer_pinned,
                });
            }
            if let Some(revoked_at) = entry.revoked_at {
                events.push(CertificationTransparencyEvent {
                    observed_at: revoked_at,
                    kind: CertificationTransparencyEventKind::Revoked,
                    publisher: publisher.clone(),
                    tool_server_id: entry.tool_server_id.clone(),
                    artifact_id: entry.artifact_id.clone(),
                    verdict: entry.verdict,
                    status: entry.status,
                    criteria_profile: entry.artifact.body.criteria_profile.clone(),
                    evidence_profile: entry.artifact.body.evidence.evidence_profile.clone(),
                    superseded_by: entry.superseded_by.clone(),
                    revoked_reason: entry.revoked_reason.clone(),
                    dispute: entry.dispute.clone(),
                    signer_pinned,
                });
            }
            if let Some(dispute) = entry.dispute.clone() {
                let kind = match dispute.state {
                    CertificationDisputeState::Open => {
                        CertificationTransparencyEventKind::DisputeOpened
                    }
                    CertificationDisputeState::UnderReview => {
                        CertificationTransparencyEventKind::DisputeUnderReview
                    }
                    CertificationDisputeState::ResolvedNoChange => {
                        CertificationTransparencyEventKind::DisputeResolvedNoChange
                    }
                    CertificationDisputeState::ResolvedRevoked => {
                        CertificationTransparencyEventKind::DisputeResolvedRevoked
                    }
                };
                events.push(CertificationTransparencyEvent {
                    observed_at: dispute.updated_at,
                    kind,
                    publisher: publisher.clone(),
                    tool_server_id: entry.tool_server_id.clone(),
                    artifact_id: entry.artifact_id.clone(),
                    verdict: entry.verdict,
                    status: entry.status,
                    criteria_profile: entry.artifact.body.criteria_profile.clone(),
                    evidence_profile: entry.artifact.body.evidence.evidence_profile.clone(),
                    superseded_by: entry.superseded_by.clone(),
                    revoked_reason: entry.revoked_reason.clone(),
                    dispute: Some(dispute),
                    signer_pinned,
                });
            }
        }
        events.sort_by(|left, right| {
            left.observed_at
                .cmp(&right.observed_at)
                .then(left.artifact_id.cmp(&right.artifact_id))
        });
        Ok(CertificationTransparencyResponse {
            schema: CERTIFICATION_PUBLIC_TRANSPARENCY_SCHEMA.to_string(),
            generated_at: clock_now,
            peer_count: 1,
            reachable_count: 1,
            count: events.len(),
            events,
            errors: Vec::new(),
        })
    }
}

impl crate::signed_input::RevocationReserve for CertificationRegistry {
    fn revocation_reserve(&self) -> Result<usize, CliError> {
        let mut reserved = 0usize;
        for entry in self.artifacts.values() {
            let largest = largest_revoked_entry(entry)?;
            reserved =
                reserved.saturating_add(crate::signed_input::revocation_headroom(entry, &largest)?);
        }
        Ok(reserved)
    }
}

/// `entry` with every field a revocation writes set to the larger, by JSON
/// encoding, of its current value and the largest value a revocation may
/// write. Revoking `entry` any number of times leaves it no larger than this
/// form, and never makes this form larger.
fn largest_revoked_entry(
    entry: &CertificationRegistryEntry,
) -> Result<CertificationRegistryEntry, CliError> {
    use crate::signed_input::{encoded_len, largest_revocation_reason};
    let mut largest = entry.clone();
    if encoded_len(&entry.status)? < encoded_len(&CertificationRegistryState::Revoked)? {
        largest.status = CertificationRegistryState::Revoked;
    }
    largest.revoked_at = Some(u64::MAX);
    largest.revoked_reason = Some(largest_revocation_reason(entry.revoked_reason.as_deref())?);
    Ok(largest)
}

#[cfg(test)]
mod certification_pin_tests {
    use super::test_fixtures::{
        artifact, artifact_signed_by, published_entry, trusted, untrusted_signer, Fallible,
        CHECKED_AT,
    };
    use super::*;
    use crate::certify::verify::{
        certification_pin_refusal, CERTIFICATION_SIGNER_UNTRUSTED,
        CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED,
    };

    type TestResult = Fallible<()>;

    /// A registry holding one entry published under the fixture set.
    fn seeded() -> Fallible<CertificationRegistry> {
        let mut registry = CertificationRegistry::default();
        registry.publish(artifact("tool-server-seed", 0)?, &trusted())?;
        Ok(registry)
    }

    fn refused_publish(
        artifact: SignedCertificationCheck,
        set: &TrustedCertificationKeys,
        identifier: &str,
    ) -> TestResult {
        let mut registry = seeded()?;
        let before = registry.clone();
        let error = registry
            .publish(artifact, set)
            .err()
            .ok_or("an unpinned publish must be refused")?;
        assert_eq!(
            certification_pin_refusal(&error),
            Some(identifier),
            "{error}"
        );
        assert_eq!(registry, before);
        Ok(())
    }

    #[test]
    fn publish_accepts_trusted_certifier() -> TestResult {
        let mut registry = seeded()?;
        let entry = registry.publish(artifact("tool-server-pinned", 0)?, &trusted())?;
        assert_eq!(entry.status, CertificationRegistryState::Active);
        assert_eq!(registry.get(&entry.artifact_id), Some(&entry));
        assert_eq!(registry.artifacts.len(), 2);
        Ok(())
    }

    #[test]
    fn publish_refuses_untrusted_certifier() -> TestResult {
        refused_publish(
            artifact_signed_by("tool-server-unpinned", 0, &untrusted_signer())?,
            &trusted(),
            CERTIFICATION_SIGNER_UNTRUSTED,
        )
    }

    #[test]
    fn publish_refuses_when_no_certifier_is_trusted() -> TestResult {
        refused_publish(
            artifact("tool-server-pinned", 0)?,
            &TrustedCertificationKeys::default(),
            CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED,
        )
    }

    #[test]
    fn load_keeps_entries_from_unpinned_signer_readable_and_revocable() -> TestResult {
        let directory = chio_test_support::private_tempdir()?;
        let path = directory.path().join("certifications.json");
        let unpinned = artifact_signed_by("tool-server-unpinned", 0, &untrusted_signer())?;
        assert!(!trusted().contains(&unpinned.signer_public_key));
        let entry = published_entry(unpinned, CHECKED_AT + 60)?;
        let artifact_id = entry.artifact_id.clone();
        let mut registry = CertificationRegistry::default();
        registry
            .artifacts
            .insert(artifact_id.clone(), entry.clone());
        registry.save(&path)?;

        let loaded = CertificationRegistry::load(&path)?;
        assert_eq!(loaded.artifacts.len(), 1);
        assert_eq!(loaded.get(&artifact_id), Some(&entry));

        let revoked = CertificationRegistry::update(&path, |registry| {
            registry.revoke(
                &artifact_id,
                Some("signer not pinned"),
                Some(CHECKED_AT + 61),
            )
        })
        .map_err(|error| error.to_string())?;
        assert_eq!(revoked.status, CertificationRegistryState::Revoked);
        let reloaded = CertificationRegistry::load(&path)?;
        assert_eq!(
            reloaded.get(&artifact_id).map(|entry| entry.status),
            Some(CertificationRegistryState::Revoked)
        );
        Ok(())
    }
    /// The stored entry type has no `signerPinned` member and does not deny
    /// unknown members, so a file that carries one loads with the member
    /// dropped, and the view computes the flag from the set alone.
    #[test]
    fn registry_file_cannot_set_signer_pinned() -> TestResult {
        let directory = chio_test_support::private_tempdir()?;
        let path = directory.path().join("certifications.json");
        let entry = published_entry(
            artifact_signed_by("tool-server-unpinned", 0, &untrusted_signer())?,
            CHECKED_AT + 60,
        )?;
        let artifact_id = entry.artifact_id.clone();
        let registry = CertificationRegistry {
            artifacts: BTreeMap::from([(artifact_id.clone(), entry.clone())]),
            ..CertificationRegistry::default()
        };
        registry.save(&path)?;
        let mut file = serde_json::to_value(&registry)?;
        let stored = file
            .get_mut("artifacts")
            .and_then(|artifacts| artifacts.get_mut(&artifact_id))
            .and_then(serde_json::Value::as_object_mut)
            .ok_or("the entry is an object in the file")?;
        stored.insert("signerPinned".to_string(), serde_json::Value::Bool(true));
        // Rewrite the saved file in place so it keeps its permissions.
        std::fs::write(&path, serde_json::to_vec(&file)?)?;

        let loaded = CertificationRegistry::load(&path)?;
        let loaded_entry = loaded.get(&artifact_id).ok_or("entry kept")?;
        assert_eq!(loaded_entry, &entry);
        let view = CertificationEntryView::new(loaded_entry.clone(), &trusted());
        assert!(!view.signer_pinned);
        Ok(())
    }
}
