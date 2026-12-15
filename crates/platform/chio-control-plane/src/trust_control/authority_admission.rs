//! Bounded authority inspection and process-local admission checks.
use super::super::cluster::cluster_consensus_view;
use super::*;
use chio_core::crypto::KeyId;
use std::num::NonZeroU64;

const AUTHORITY_CHANGED: &str = "authority state changed during inspection";
const CLUSTER_CHANGED: &str = "cluster authority context changed during inspection";

#[derive(PartialEq, Eq)]
struct InspectionClusterContext {
    self_url: String,
    leader_url: String,
    election_term: u64,
}

fn inspection_cluster_context(
    state: &TrustServiceState,
) -> Result<Option<InspectionClusterContext>, Response> {
    if state.cluster.is_none() {
        return Ok(None);
    }
    let view = cluster_consensus_view(state)
        .ok_or_else(|| plain_http_error(StatusCode::SERVICE_UNAVAILABLE, CLUSTER_CHANGED))?;
    let leader_url = view
        .leader_url
        .filter(|_| view.has_quorum)
        .ok_or_else(|| plain_http_error(StatusCode::SERVICE_UNAVAILABLE, CLUSTER_CHANGED))?;
    Ok(Some(InspectionClusterContext {
        self_url: view.self_url,
        leader_url,
        election_term: view.election_term,
    }))
}

/// Bound blocking work before submission. The blocking task owns admission
/// through completion even when the caller aborts its async future.
pub(crate) async fn run_blocking_authority_operation<T, F>(
    state: &TrustServiceState,
    operation: F,
) -> Result<T, Response>
where
    T: Send + 'static,
    F: FnOnce(&TrustServiceState) -> Result<T, Response> + Send + 'static,
{
    run_blocking_authority_task(state, move |state| {
        let context = inspection_cluster_context(state)?;
        let result = operation(state)?;
        if context != inspection_cluster_context(state)? {
            return Err(plain_http_error(
                StatusCode::SERVICE_UNAVAILABLE,
                CLUSTER_CHANGED,
            ));
        }
        Ok(result)
    })
    .await
}

/// Submit an operation that owns final admission inside its commit transaction.
/// The worker checks initial quorum/context and holds the same process permit;
/// it adds no refusal after an operation may have durably committed. A guard
/// observation is not atomic with an unrelated database's commit.
pub(crate) async fn run_authority_commit<T, F>(
    state: &TrustServiceState,
    commit: F,
) -> Result<T, Response>
where
    T: Send + 'static,
    F: FnOnce(&TrustServiceState) -> Result<T, Response> + Send + 'static,
{
    run_blocking_authority_task(state, move |state| {
        inspection_cluster_context(state)?;
        commit(state)
    })
    .await
}

pub(crate) async fn run_blocking_authority_task<T, F>(
    state: &TrustServiceState,
    operation: F,
) -> Result<T, Response>
where
    T: Send + 'static,
    F: FnOnce(&TrustServiceState) -> Result<T, Response> + Send + 'static,
{
    let permit = state
        .authority_inspection_lane
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            plain_http_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authority inspection is at capacity",
            )
        })?;
    let inspected_state = state.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation(&inspected_state)
    })
    .await
    .map_err(|_| {
        plain_http_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authority inspection did not complete",
        )
    })?
}

/// Inspect inside an already-admitted, bounded blocking worker. This guard
/// creates no task, permit or file lock. Complete it successfully before the
/// surrounding registry transaction persists any mutation. The caller binds
/// any artifact's actual signer to the admitted live head before and after
/// signing; an opaque result cannot establish that binding for the caller.
pub(crate) fn inspect_authority_state_blocking<T, F>(
    state: &TrustServiceState,
    inspect: F,
) -> Result<T, Response>
where
    F: FnOnce(&TrustServiceState) -> Result<T, Response>,
{
    let context = inspection_cluster_context(state)?;
    let before = authority_view_bytes(state)?;
    let result = inspect(state)?;
    if before != authority_view_bytes(state)? {
        return Err(plain_http_error(
            StatusCode::SERVICE_UNAVAILABLE,
            AUTHORITY_CHANGED,
        ));
    }
    if context != inspection_cluster_context(state)? {
        return Err(plain_http_error(
            StatusCode::SERVICE_UNAVAILABLE,
            CLUSTER_CHANGED,
        ));
    }
    Ok(result)
}

fn authority_view_bytes(state: &TrustServiceState) -> Result<Vec<u8>, Response> {
    canonical_json_bytes(&load_authority_status_for_state(state)?).map_err(|_| {
        plain_http_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authority inspection could not authenticate its view",
        )
    })
}

pub(super) fn role_accepts_view(
    role: &ClusterAuthorityReadRole,
    view: &chio_store_sqlite::authority::AuthorityVerificationStatus,
    now: chio_security_types::clock::UnixMillis,
) -> bool {
    if !view.is_live_at(now)
        || role
            .refused_history_commitments
            .iter()
            .any(|commitment| !view.contains_authenticated_history(commitment))
    {
        return false;
    }
    match &role.evidence {
        ClusterAuthorityServingEvidence::ConfirmedFollower { envelope_digest } => {
            view.matches_imported_envelope(envelope_digest)
        }
        ClusterAuthorityServingEvidence::ElectedLeader {
            quorum_size,
            agreements,
        } => {
            view.holds_current_signing_custody
                && view
                    .status
                    .trusted_public_keys
                    .contains(&view.status.public_key)
                && agreements
                    .iter()
                    .filter(|agreement| {
                        now.as_secs() < agreement.expires_at
                            && view.contains_authenticated_history(&agreement.chain_commitment)
                    })
                    .count()
                    .saturating_add(1)
                    >= *quorum_size
        }
    }
}

const UNRESOLVED_SIGNER: &str = "authority replication from the elected leader is unresolved";

pub(super) fn signing_admission(
    state: &TrustServiceState,
    expected: &PublicKey,
) -> Result<Option<super::super::cluster::ClusterAuthorityReadContext>, Response> {
    signing_view(state, expected).map(|view| view.context)
}

struct SigningView {
    context: Option<super::super::cluster::ClusterAuthorityReadContext>,
    status: TrustAuthorityStatus,
}

fn names_live_head(status: &TrustAuthorityStatus, expected: &PublicKey) -> bool {
    // The canonical text covers every verification-key byte. PublicKey
    // equality by itself compares only the key IDs.
    let expected_text = expected.to_text();
    status.public_key.as_deref() == Some(expected_text.as_str())
        && status.trusted_public_keys.contains(&expected_text)
}

fn signing_view(state: &TrustServiceState, expected: &PublicKey) -> Result<SigningView, Response> {
    let unavailable = || plain_http_error(StatusCode::SERVICE_UNAVAILABLE, UNRESOLVED_SIGNER);
    let before = if state.cluster.is_some() {
        let role = cluster_authority_read_role(state).ok_or_else(unavailable)?;
        if !matches!(
            role.evidence,
            ClusterAuthorityServingEvidence::ElectedLeader { .. }
        ) {
            return Err(unavailable());
        }
        Some(role.context)
    } else {
        None
    };
    let status = load_authority_status_for_state(state)?;
    if !names_live_head(&status, expected) {
        return Err(unavailable());
    }
    if state.cluster.is_some() {
        let after = cluster_authority_read_role(state).ok_or_else(unavailable)?;
        if before.as_ref() != Some(&after.context)
            || !matches!(
                after.evidence,
                ClusterAuthorityServingEvidence::ElectedLeader { .. }
            )
        {
            return Err(unavailable());
        }
    }
    Ok(SigningView {
        context: before,
        status,
    })
}

fn capability_generation(status: &TrustAuthorityStatus) -> Option<NonZeroU64> {
    if !status.configured {
        return None;
    }
    NonZeroU64::new(status.generation?)
}

fn capability_signing_view(
    state: &TrustServiceState,
    inner: &dyn CapabilityAuthority,
    key: &PublicKey,
    generation: NonZeroU64,
) -> Result<SigningView, Response> {
    let unavailable = || plain_http_error(StatusCode::SERVICE_UNAVAILABLE, UNRESOLVED_SIGNER);
    let signer = inner.authority_key_id().map_err(|_| unavailable())?;
    if signer != key.id() {
        return Err(unavailable());
    }
    // Read the elected role and live head after the backend identity check.
    // A seed-only status has no authenticated generation and cannot sign here.
    let view = signing_view(state, key)?;
    if capability_generation(&view.status) != Some(generation) {
        return Err(unavailable());
    }
    Ok(view)
}

/// Called inside one issuance batch with the independently installed
/// Capability slot and authenticated head generation. The batch keeps both
/// publication guards alive through response verification and lineage writes.
pub(super) fn admit_capability_authority(
    state: &TrustServiceState,
    inner: Box<dyn CapabilityAuthority>,
    key: &PublicKey,
    generation: NonZeroU64,
) -> Result<Box<dyn CapabilityAuthority>, Response> {
    let view = capability_signing_view(state, inner.as_ref(), key, generation)?;
    Ok(Box::new(AdmittedCapabilityAuthority {
        state: state.clone(),
        inner,
        key: key.clone(),
        generation,
        context: view.context,
    }))
}

struct AdmittedCapabilityAuthority {
    state: TrustServiceState,
    inner: Box<dyn CapabilityAuthority>,
    key: PublicKey,
    generation: NonZeroU64,
    context: Option<super::super::cluster::ClusterAuthorityReadContext>,
}

impl AdmittedCapabilityAuthority {
    fn check(&self) -> Result<TrustAuthorityStatus, chio_kernel::KernelError> {
        let unavailable =
            |_| chio_kernel::KernelError::CapabilityIssuanceDenied(UNRESOLVED_SIGNER.to_string());
        let view =
            capability_signing_view(&self.state, self.inner.as_ref(), &self.key, self.generation)
                .map_err(unavailable)?;
        if view.context != self.context {
            return Err(chio_kernel::KernelError::CapabilityIssuanceDenied(
                "cluster authority context changed before capability return".to_string(),
            ));
        }
        Ok(view.status)
    }

    fn issue(
        &self,
        issue: impl FnOnce(
            &dyn CapabilityAuthority,
        ) -> Result<CapabilityToken, chio_kernel::KernelError>,
    ) -> Result<CapabilityToken, chio_kernel::KernelError> {
        self.check()?;
        let token = issue(self.inner.as_ref())?;
        if token.issuer != self.key.id() || !matches!(token.verify_signature(&self.key), Ok(true)) {
            return Err(chio_kernel::KernelError::CapabilityIssuanceDenied(
                "capability signer differs from admitted live authority head".to_string(),
            ));
        }
        self.check()?;
        Ok(token)
    }
}

fn advertised_key_ids(status: &TrustAuthorityStatus) -> Vec<KeyId> {
    status
        .trusted_public_keys
        .iter()
        .map(|text| PublicKey::from_text(text).map(|key| key.id()))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default()
}

impl CapabilityAuthority for AdmittedCapabilityAuthority {
    fn authority_key_id(&self) -> Result<KeyId, chio_kernel::KernelError> {
        self.check()?;
        Ok(self.key.id())
    }

    fn trusted_key_ids(&self) -> Vec<KeyId> {
        // Metadata only. Neither the signer nor this list can add an issuer
        // to the batch's independently installed Capability policy.
        let Ok(status) = self.check() else {
            return Vec::new();
        };
        advertised_key_ids(&status)
    }

    fn check_issuer_lifecycle(
        &self,
        issuer: &PublicKey,
        issued_at: u64,
        now: u64,
    ) -> Result<(), chio_kernel::KernelError> {
        self.check()?;
        // The outer policy has already resolved the issuer's exact bytes
        // under its lease. A still-live prior issuer can differ from the
        // admitted signing head. This hook can only deny its use.
        self.inner.check_issuer_lifecycle(issuer, issued_at, now)?;
        self.check()?;
        Ok(())
    }

    fn workload_binding(
        &self,
    ) -> Option<chio_kernel::authority::CapabilityAuthorityWorkloadBinding> {
        self.inner.workload_binding()
    }

    fn issue_capability(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, chio_kernel::KernelError> {
        self.issue(|authority| authority.issue_capability(subject, scope, ttl_seconds))
    }

    fn issue_aggregate_family_root(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        max_invocations: u32,
    ) -> Result<CapabilityToken, chio_kernel::KernelError> {
        self.issue(|authority| {
            authority.issue_aggregate_family_root(subject, scope, ttl_seconds, max_invocations)
        })
    }

    fn issue_capability_with_attestation(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        attestation: Option<RuntimeAttestationEvidence>,
    ) -> Result<CapabilityToken, chio_kernel::KernelError> {
        self.issue(|authority| {
            authority.issue_capability_with_attestation(subject, scope, ttl_seconds, attestation)
        })
    }

    fn issue_capability_with_security_context(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        attestation: Option<RuntimeAttestationEvidence>,
        security: &chio_kernel::authority::CapabilityIssuanceContext,
    ) -> Result<CapabilityToken, chio_kernel::KernelError> {
        self.issue(|authority| {
            authority.issue_capability_with_security_context(
                subject,
                scope,
                ttl_seconds,
                attestation,
                security,
            )
        })
    }

    fn sign_capability_export(
        &self,
        schema_id: &str,
        canonical: &chio_core::canonical::CanonicalBytes<
            chio_core::canonical::CanonicalJsonWitness,
        >,
    ) -> Result<chio_core::crypto::SigningOutcome, chio_kernel::KernelError> {
        chio_kernel::ensure_capability_export_schema(schema_id)?;
        self.check()?;
        let outcome = self.inner.sign_capability_export(schema_id, canonical)?;
        if outcome.public_key.as_bytes() != self.key.as_bytes()
            || chio_core::crypto::verify_wrapped_bytes(
                &self.key,
                schema_id,
                canonical,
                &outcome.signature,
            )
            .is_err()
        {
            return Err(chio_kernel::KernelError::CapabilityIssuanceDenied(
                "export signer differs from admitted live authority head".to_string(),
            ));
        }
        self.check()?;
        Ok(outcome)
    }

    fn sign_reputation_credential(
        &self,
        canonical: &chio_core::canonical::CanonicalBytes<
            chio_core::canonical::CanonicalJsonWitness,
        >,
    ) -> Result<chio_core::crypto::SigningOutcome, chio_kernel::KernelError> {
        self.check()?;
        let outcome = self.inner.sign_reputation_credential(canonical)?;
        if outcome.public_key.as_bytes() != self.key.as_bytes()
            || chio_core::crypto::verify_wrapped_bytes(
                &self.key,
                chio_kernel::REPUTATION_CREDENTIAL_SCHEMA,
                canonical,
                &outcome.signature,
            )
            .is_err()
        {
            return Err(chio_kernel::KernelError::CapabilityIssuanceDenied(
                "reputation credential signer differs from admitted live authority head"
                    .to_string(),
            ));
        }
        self.check()?;
        Ok(outcome)
    }
}

#[cfg(test)]
#[path = "authority_admission/enrollment_tests.rs"]
mod enrollment_tests;
