//! Authority convergence and serving evidence are separate from transport,
//! budget witnesses and revocations. Internal exports never require admission.
use super::*;
use crate::issuance::SqliteAuthorityHost;
use chio_security_types::clock::Clock;
use chio_store_sqlite::authority::{AuthorityPeerHistory, SqliteAuthorityInspection};

const UNRESOLVED: &str = "authority replication from the elected leader is unresolved";
const SOURCE_IDENTITY_MISMATCH: &str =
    "authority peer self identity does not match configured source";

fn identity_refused() -> CliError {
    CliError::cli_other_error(SOURCE_IDENTITY_MISMATCH.to_string())
}

/// Clear serving evidence and election preference as soon as authenticated
/// peer metadata identifies a different logical node. Transport and
/// independent replication continue.
pub(super) fn observe_peer_authority_identity(
    state: &TrustServiceState,
    peer_url: &str,
    status: &ClusterStatusResponse,
) {
    let same_node = status.self_url == peer_url;
    update_peer_state(state, peer_url, |peer| {
        peer.signing_custody = same_node && status.signing_custody;
    });
    if state.config.authority_db_path.is_some() && !same_node {
        update_peer_authority_error(state, peer_url, identity_refused().to_string());
    }
}

/// Inspection failure of any kind ranks this node custody-less.
fn inspect_signing_custody(state: &TrustServiceState) -> bool {
    open_inspection(state)
        .ok()
        .and_then(|inspection| inspection.holds_current_signing_custody().ok())
        .unwrap_or(false)
}

fn record_signing_custody(state: &TrustServiceState, signing_custody: bool) {
    if let Some(cluster) = state.cluster.as_ref() {
        cluster
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .signing_custody = signing_custody;
    }
}

/// Re-inspect local custody on a blocking sync worker, outside the cluster lock.
pub(super) fn refresh_signing_custody(state: &TrustServiceState) {
    record_signing_custody(state, inspect_signing_custody(state));
}

/// Re-inspect local custody on the bounded authority inspection lane. A
/// refused permit ranks this node custody-less.
pub(super) async fn refresh_signing_custody_on_lane(state: &TrustServiceState) -> bool {
    let signing_custody =
        run_blocking_authority_task(state, |state| Ok(inspect_signing_custody(state)))
            .await
            .unwrap_or(false);
    record_signing_custody(state, signing_custody);
    signing_custody
}

pub(super) fn authority_sync_context(
    state: &TrustServiceState,
) -> Option<ClusterAuthorityReadContext> {
    let view = cluster_consensus_view(state)?;
    let leader_url = view.leader_url.filter(|_| view.has_quorum)?;
    Some(ClusterAuthorityReadContext {
        self_url: view.self_url,
        leader_url,
        election_term: view.election_term,
    })
}

fn unresolved() -> CliError {
    CliError::cli_other_error(json!({"error": UNRESOLVED}).to_string())
}

fn inspection_error(error: chio_store_sqlite::authority::AuthorityInspectionError) -> CliError {
    match error {
        chio_store_sqlite::authority::AuthorityInspectionError::Store(error) => error.into(),
        chio_store_sqlite::authority::AuthorityInspectionError::Uninitialized => unresolved(),
    }
}

fn require_runtime_clock(
    runtime: &Arc<dyn Clock>,
    enrolled: &Arc<dyn Clock>,
) -> Result<(), CliError> {
    if !Arc::ptr_eq(runtime, enrolled) {
        return Err(unresolved());
    }
    Ok(())
}

fn authority_host(state: &TrustServiceState) -> Result<&SqliteAuthorityHost, CliError> {
    let path = state
        .config
        .authority_db_path
        .as_deref()
        .ok_or_else(unresolved)?;
    let host = state.config.sqlite_authority_for(path)?;
    require_runtime_clock(&state.finding_challenge_clock, &host.clock())?;
    Ok(host.as_ref())
}

fn open_inspection(state: &TrustServiceState) -> Result<SqliteAuthorityInspection, CliError> {
    let host = authority_host(state)?;
    SqliteAuthorityInspection::open_existing_with_clock_and_replication_policy(
        host.path(),
        host.clock(),
        host.policy(),
        host.enrollment(),
    )
    .map_err(inspection_error)
}

fn apply_envelope(
    state: &TrustServiceState,
    snapshot: &AuthoritySnapshotView,
) -> Result<(), CliError> {
    let host = authority_host(state)?;
    // An unavailable issuer never becomes an observer. Even refreshing a
    // same-head envelope would write local replay state.
    if host.is_issuer() {
        return Err(refuse_history(
            "an authority issuer cannot import a peer envelope",
        ));
    }
    host.open_existing()?.apply_signed_snapshot(snapshot)?;
    Ok(())
}

fn refuse_history(reason: &str) -> CliError {
    chio_kernel::AuthorityStoreError::Fence(reason.to_string()).into()
}

/// Accept a peer envelope according to the context sampled before its fetch.
/// Nonleaders never replace a follower's leader-confirmed state/envelope.
pub(super) fn accept_peer_authority_envelope(
    state: &TrustServiceState,
    peer_url: &str,
    snapshot: &AuthoritySnapshotView,
    context: &Option<ClusterAuthorityReadContext>,
) -> Result<Option<AuthorityAgreementConfirmation>, CliError> {
    let evidence = open_inspection(state)?
        .peer_chain_evidence(snapshot)
        .map_err(inspection_error)?;
    // Authenticated newer/fork knowledge survives an import or context refusal.
    // Transport errors and envelopes that fail authentication never get here.
    if matches!(
        evidence.history,
        AuthorityPeerHistory::Newer | AuthorityPeerHistory::Conflicting
    ) {
        update_peer_state(state, peer_url, |peer| {
            if let Some(witness) = peer.authority_refused_history.as_mut() {
                witness.observe(&evidence);
            } else {
                peer.authority_refused_history = Some(AuthorityHistoryWitness::new(&evidence));
            }
        });
    }
    if state.cluster.is_some() && *context != authority_sync_context(state) {
        return Err(unresolved());
    }
    let newer = match evidence.history {
        AuthorityPeerHistory::ConsistentPrefix => false,
        AuthorityPeerHistory::Newer => true,
        AuthorityPeerHistory::Conflicting => {
            return Err(refuse_history(
                "peer authority history conflicts with local authenticated history",
            ));
        }
    };
    let Some(context) = context else {
        if state.cluster.is_none() {
            apply_envelope(state, snapshot)?;
            return Ok(None);
        }
        // No quorum admits trust. A genuine extension can still converge;
        // an old/same-state relay must not replace prior confirmation.
        if newer {
            apply_envelope(state, snapshot)?;
        }
        return Err(unresolved());
    };
    if context.leader_url == peer_url && context.self_url != peer_url {
        apply_envelope(state, snapshot)?;
        return Ok(None);
    }
    if newer {
        if context.leader_url != context.self_url {
            return Err(refuse_history(
                "nonleader peer advertises newer authenticated authority history",
            ));
        }
        // An elected observer may converge but cannot acquire signing custody.
        apply_envelope(state, snapshot)?;
    }
    if context.leader_url == context.self_url {
        // A lagging peer attests only to its authenticated prefix. Serving
        // admission checks that exact commitment against the live local chain.
        Ok(Some(AuthorityAgreementConfirmation {
            leader_url: context.leader_url.clone(),
            election_term: context.election_term,
            chain_commitment: evidence.chain_commitment,
            expires_at: evidence.expires_at,
        }))
    } else {
        Ok(None)
    }
}

fn source_is_stable_leader(
    before: &ClusterStatusResponse,
    after: &ClusterStatusResponse,
    peer_url: &str,
) -> bool {
    before.self_url == peer_url
        && after.self_url == peer_url
        && before.leader_url.as_deref() == Some(peer_url)
        && after.leader_url.as_deref() == Some(peer_url)
        && before.role == "leader"
        && after.role == "leader"
        && before.has_quorum
        && after.has_quorum
        && before.election_term == after.election_term
}

/// Compare the full canonical key text. Key equality alone compares IDs.
/// The status projects the live keys in authenticated lifecycle order.
fn matches_enrolled_keys(
    status: &TrustAuthorityStatus,
    current: &str,
    live: impl ExactSizeIterator<Item = String>,
) -> bool {
    status.public_key.as_deref() == Some(current)
        && status.trusted_public_keys.iter().any(|key| key == current)
        && status.trusted_public_keys.len() == live.len()
        && live
            .zip(&status.trusted_public_keys)
            .all(|(pin, advertised)| pin == *advertised)
}

/// Re-read after the network round trip. This transaction authenticates the
/// exact imported chain and resolves the live Capability keys from the host's
/// enrollment.
fn confirmed_import_digest(
    state: &TrustServiceState,
    status: &TrustAuthorityStatus,
    snapshot: &AuthoritySnapshotView,
) -> Result<String, CliError> {
    let digest = snapshot.envelope_digest()?;
    let view = open_inspection(state)?
        .replicated_verification_status()
        .map_err(inspection_error)?;
    let enrolled = &view.status;
    if view.holds_current_signing_custody
        || !view.matches_imported_envelope(&digest)
        || enrolled.issuer_state != snapshot.snapshot
        || enrolled.public_key.id() != snapshot.snapshot.key_id
        || !status.configured
        || status.backend.as_deref() != Some("sqlite")
        || status.generation != Some(snapshot.snapshot.generation)
        || status.rotated_at != Some(snapshot.snapshot.rotated_at)
        || status.issuer_state.as_ref() != Some(&snapshot.snapshot)
        || !matches_enrolled_keys(
            status,
            &enrolled.public_key.to_text(),
            enrolled.trusted_public_keys.iter().map(PublicKey::to_text),
        )
    {
        return Err(unresolved());
    }
    let now = state
        .finding_challenge_clock
        .unix_millis()
        .map_err(|_| unresolved())?;
    if !view.is_live_at(now) {
        return Err(unresolved());
    }
    Ok(digest)
}

/// A convergence import does not authorize serving. The elected source must
/// itself admit that exact signed state under a stable leader/quorum/term.
pub(super) fn sync_authority_serving_evidence(
    state: &TrustServiceState,
    peer_url: &str,
    client: &TrustControlClient,
    peer_before: &ClusterStatusResponse,
) -> Result<(), CliError> {
    if state.config.authority_db_path.is_none() {
        return Ok(());
    }
    let context = authority_sync_context(state);
    let snapshot = client.authority_snapshot()?;
    let agreement = accept_peer_authority_envelope(state, peer_url, &snapshot, &context)?;
    if peer_before.self_url != peer_url {
        return Err(identity_refused());
    }
    let confirmation = if context
        .as_ref()
        .is_some_and(|context| context.leader_url == peer_url && context.self_url != peer_url)
    {
        // Internal export remains available while this public admission is
        // unresolved, so replicas can seed the leader's signed prefix quorum.
        let admitted = client.peer_authority_status()?;
        let peer_after = client.cluster_status()?;
        observe_peer_authority_identity(state, peer_url, &peer_after);
        if !source_is_stable_leader(peer_before, &peer_after, peer_url) {
            return Err(unresolved());
        }
        let context = context.as_ref().ok_or_else(unresolved)?;
        Some(AuthorityImportConfirmation {
            leader_url: context.leader_url.clone(),
            election_term: context.election_term,
            envelope_digest: confirmed_import_digest(state, &admitted, &snapshot)?,
        })
    } else if agreement.is_some() {
        // Prefix agreement must come from the configured logical peer before
        // and after its envelope. This internal sample never calls public
        // serving admission and cannot create a convergence bootstrap cycle.
        let peer_after = client.cluster_status()?;
        observe_peer_authority_identity(state, peer_url, &peer_after);
        if peer_after.self_url != peer_url {
            return Err(identity_refused());
        }
        None
    } else {
        None
    };
    if state.cluster.is_some() && context != authority_sync_context(state) {
        return Err(unresolved());
    }
    clear_peer_authority_error(state, peer_url, confirmation, agreement);
    Ok(())
}

#[cfg(test)]
#[path = "authority_evidence/tests.rs"]
mod tests;
