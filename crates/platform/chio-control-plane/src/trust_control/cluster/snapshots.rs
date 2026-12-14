use super::deltas::receipt_preflight;
use super::*;

#[path = "snapshots/authority.rs"]
mod authority;
#[path = "snapshots/budget.rs"]
mod budget;

#[derive(Default)]
struct RevocationSnapshotExport {
    records: Vec<RevocationRecordView>,
    stream: Option<RevocationStreamView>,
}

pub(crate) async fn handle_internal_cluster_snapshot(
    State(state): State<TrustServiceState>,
    grant: Option<axum::Extension<RouteGrant>>,
) -> Response {
    if let Err(response) = require_peer_grant(grant.as_ref(), Scope::ClusterOpeningsReplicate) {
        return response;
    }
    if state.cluster.is_none() {
        return plain_http_error(
            StatusCode::NOT_FOUND,
            "cluster replication is not configured",
        );
    }
    // Use the existing bounded full-history export worker. Authority-only
    // inspections have their own lane, so a refused envelope cannot starve
    // revocations, receipts or the other independent streams.
    let Ok(permit) = state.evidence_export_lane.clone().try_acquire_owned() else {
        return plain_http_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "cluster snapshot at capacity",
        );
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        build_cluster_state_snapshot(&state)
    })
    .await
    {
        Ok(Ok(snapshot)) => Json(snapshot).into_response(),
        Ok(Err(_)) => plain_http_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cluster snapshot unavailable",
        ),
        Err(_) => plain_http_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "cluster snapshot did not complete",
        ),
    }
}

/// The authority status this node admits for serving, for a pinned peer
/// confirming that the elected source serves the state it exported.
pub(crate) async fn handle_internal_authority_status(
    State(state): State<TrustServiceState>,
    grant: Option<axum::Extension<RouteGrant>>,
) -> Response {
    if let Err(response) = require_peer_grant(grant.as_ref(), Scope::ClusterReplicate) {
        return response;
    }
    match super::super::report_validation::inspect_authority_state(
        &state,
        super::super::report_validation::load_authority_status_for_state,
    )
    .await
    {
        Ok(status) => Json(status).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn handle_internal_authority_snapshot(
    State(state): State<TrustServiceState>,
    grant: Option<axum::Extension<RouteGrant>>,
) -> Response {
    if let Err(response) = require_peer_grant(grant.as_ref(), Scope::ClusterReplicate) {
        return response;
    }
    if state.config.authority_db_path.is_some() {
        return match run_blocking_authority_task(&state, |state| {
            authority::direct(state).map_err(|_| {
                plain_http_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "cluster authority snapshot unavailable",
                )
            })
        })
        .await
        {
            Ok(snapshot) => Json(snapshot).into_response(),
            Err(response) => response,
        };
    }
    plain_http_error(
        StatusCode::CONFLICT,
        "clustered authority replication requires --authority-db",
    )
}

pub(crate) fn cluster_replication_heads(
    state: &TrustServiceState,
) -> Result<ClusterReplicationHeadsView, CliError> {
    let (tool_seq, child_seq, lineage_seq) = if let Some(store) = state.receipt_store.as_deref() {
        (
            store.max_tool_receipt_seq()?,
            store.max_child_receipt_seq()?,
            store.max_lineage_seq()?,
        )
    } else {
        (0, 0, 0)
    };
    let budget_seq = match state
        .optional_budget_store()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?
    {
        Some(store) => store.budget_snapshot_covered_head()?,
        None => 0,
    };
    let revocation_stream = match state
        .optional_revocation_store()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?
    {
        Some(store) => Some(RevocationStreamView {
            cursor_version: REVOCATION_CURSOR_VERSION,
            stream_id: store.revocation_stream_id()?,
            head: store
                .latest_revocation_stream_head()?
                .map(revocation_head_view),
        }),
        None => None,
    };
    Ok(ClusterReplicationHeadsView {
        tool_seq,
        child_seq,
        lineage_seq,
        budget_seq,
        revocation_stream,
    })
}

/// This node's signed authority envelope for a full snapshot, or `None` when it
/// cannot authenticate one right now. The importer then keeps its own pinned
/// authority and meets the refusal on its authority lane, so the replicated
/// streams in the snapshot never wait on authority.
fn export_signed_authority(
    state: &TrustServiceState,
    election: Option<&authority::Election>,
) -> Option<AuthoritySnapshotView> {
    state.config.authority_db_path.as_ref()?;
    match authority::signed(state, election) {
        Ok(envelope) => Some(envelope),
        Err(_) => {
            warn!("cluster snapshot carries no signed authority envelope");
            None
        }
    }
}

pub(crate) fn build_cluster_state_snapshot(
    state: &TrustServiceState,
) -> Result<ClusterStateSnapshotResponse, CliError> {
    // Both paged streams read through the store's clone of the service
    // trust source. Reject a snapshot crossing a change of publication,
    // even if the same keys are installed again during collection.
    let selection = state
        .receipt_store
        .as_deref()
        .map(|store| receipt_preflight::ReceiptSelection::new(state, store))
        .transpose()?;
    let (consensus, authority_lease) = cluster_consensus_and_authority_lease_view(state)
        .map_or((None, None), |(view, lease)| (Some(view), lease));
    let generated_at = unix_timestamp_now()?;
    let election = consensus
        .as_ref()
        .zip(authority_lease.as_ref())
        .and_then(|(view, lease)| authority::Election::select(view, lease, generated_at).ok());

    let revocation_export = if let Some(store) = state
        .optional_revocation_store()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?
    {
        collect_revocation_views(&store)?
    } else {
        RevocationSnapshotExport::default()
    };
    let RevocationSnapshotExport {
        records: revocations,
        stream: revocation_stream,
    } = revocation_export;

    let (tool_receipts, child_receipts, lineage) =
        if let Some(store) = state.receipt_store.as_deref() {
            let read_context = ReceiptReadContext::admin_service();
            (
                collect_tool_receipt_views(store, &read_context)?,
                collect_child_receipt_views(store, &read_context)?,
                collect_lineage_views(store)?,
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

    if let Some(selection) = &selection {
        selection.current()?;
    }

    let (
        budgets,
        budget_usage_history_anchors,
        anchor_digest,
        budget_mutation_events,
        budget_abandoned_seq_ranges,
        budget_covered_head,
        budget_origin_ack_heads,
    ) = if let Some(store) = state
        .optional_budget_store()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?
    {
        let snapshot = store.export_budget_snapshot()?;
        let anchor_digest = if !snapshot.usage_history_anchors.is_empty()
            && consensus
                .as_ref()
                .is_some_and(|view| view.leader_url.as_deref() == Some(view.self_url.as_str()))
        {
            Some(budget_snapshot_anchor_set_digest(
                &snapshot.usage_history_anchors,
            )?)
        } else {
            None
        };
        (
            snapshot.usages.into_iter().map(budget_usage_view).collect(),
            snapshot
                .usage_history_anchors
                .into_iter()
                .map(budget_usage_view)
                .collect(),
            anchor_digest,
            snapshot
                .mutation_events
                .into_iter()
                .map(budget_mutation_event_view)
                .collect::<Result<Vec<_>, CliError>>()?,
            snapshot
                .abandoned_seq_ranges
                .into_iter()
                .map(|(start, end)| AbandonedSeqRange { start, end })
                .collect(),
            snapshot.covered_head,
            snapshot
                .origin_ack_heads
                .into_iter()
                .map(|(origin_id, event_seq)| BudgetOriginAck {
                    origin_id,
                    event_seq,
                })
                .collect(),
        )
    } else {
        (
            Vec::new(),
            Vec::new(),
            None,
            Vec::new(),
            Vec::new(),
            0,
            Vec::new(),
        )
    };
    // Range-encode the abandoned seqs (inclusive (start, end) runs) so a rollback
    // storm's long contiguous abandoned window stays a few small pairs rather than an
    // unbounded integer list that would push the snapshot body past
    // MAX_PEER_RESPONSE_BYTES and permanently break force-snapshot recovery. Computed
    // in SQL, so the full seq set is never materialized here either.
    let replication = ClusterReplicationHeadsView {
        tool_seq: tool_receipts.last().map(|record| record.seq).unwrap_or(0),
        child_seq: child_receipts.last().map(|record| record.seq).unwrap_or(0),
        lineage_seq: lineage.last().map(|record| record.seq).unwrap_or(0),
        budget_seq: budget_covered_head,
        revocation_stream,
    };

    if let Some(selection) = &selection {
        selection.current()?;
    }
    // Finish fallible stream conversion first. When both signed artifacts
    // are needed, one issuer acquisition covers both and the final readback.
    let (authority, budget_anchor_provenance) = if let Some(digest) = anchor_digest {
        let elected = election
            .as_ref()
            .ok_or_else(|| CliError::cli_other_error("budget snapshot requires a live election"))?;
        let (envelope, provenance) = budget::export(state, &digest, elected)?;
        (envelope, Some(provenance))
    } else {
        (export_signed_authority(state, election.as_ref()), None)
    };
    if let Some(selection) = &selection {
        selection.current()?;
    }
    if budget_anchor_provenance.is_some()
        || (authority.is_some() && state.config.capability_issuance.is_some())
    {
        election
            .as_ref()
            .ok_or_else(|| CliError::cli_other_error("snapshot election unavailable"))?
            .require_current(state)?;
    }
    Ok(ClusterStateSnapshotResponse {
        generated_at,
        election_term: consensus
            .as_ref()
            .map(|view| view.election_term)
            .unwrap_or(0),
        replication,
        authority_lease,
        authority,
        revocations,
        tool_receipts,
        child_receipts,
        lineage,
        budgets,
        budget_usage_history_anchors,
        budget_anchor_provenance,
        budget_mutation_events,
        budget_abandoned_seq_ranges,
        budget_origin_ack_heads,
    })
}

/// The signed-authority half of a snapshot import, reported apart from the
/// replicated streams because they never depend on it.
pub(crate) type SnapshotAuthorityOutcome = Result<(), CliError>;

/// Applies a peer's full snapshot and fails if any part of it, the signed
/// authority envelope included, is refused.
#[cfg(test)]
pub(crate) fn apply_cluster_snapshot(
    state: &TrustServiceState,
    peer_url: &str,
    snapshot: ClusterStateSnapshotResponse,
) -> Result<(), CliError> {
    let context = super::authority_evidence::authority_sync_context(state);
    recover_cluster_snapshot(state, peer_url, snapshot, context)?
}

fn snapshot_receipt_failure(
    state: &TrustServiceState,
    peer_url: &str,
    error: PullError,
) -> CliError {
    if matches!(error, PullError::Protocol(_)) {
        let message = PeerProtocolError::RejectedReceiptPage.to_string();
        update_peer_failure(state, peer_url, message.clone());
        CliError::cli_other_error(message)
    } else {
        let message = "local receipt replication unavailable";
        update_peer_sync_error(state, peer_url, message.to_owned());
        CliError::cli_other_error(message)
    }
}

/// Recovers every replicated stream in a peer's full snapshot: revocations,
/// receipts, lineage, budgets, the cluster fence and the peer cursors. The
/// signed authority envelope is imported after the streams and its outcome is
/// returned on its own, so a refused envelope never withholds a revocation or
/// leaves the peer pending a snapshot.
pub(super) fn recover_cluster_snapshot(
    state: &TrustServiceState,
    peer_url: &str,
    snapshot: ClusterStateSnapshotResponse,
    authority_context: Option<ClusterAuthorityReadContext>,
) -> Result<SnapshotAuthorityOutcome, CliError> {
    let ClusterStateSnapshotResponse {
        generated_at,
        election_term,
        replication,
        authority_lease,
        authority,
        revocations,
        tool_receipts,
        child_receipts,
        lineage,
        budgets,
        budget_usage_history_anchors,
        budget_anchor_provenance,
        budget_mutation_events,
        budget_abandoned_seq_ranges,
        budget_origin_ack_heads,
    } = snapshot;

    normalize_cluster_config_url(peer_url, true)?;
    let validated_revocation_cursor = validate_revocation_snapshot(&revocations, &replication)?;
    let receipt_failure = |error| snapshot_receipt_failure(state, peer_url, error);
    let admitted = receipt_preflight::snapshot(state, &replication, tool_receipts, child_receipts)
        .map_err(receipt_failure)?;

    if let Some(store) = state
        .optional_revocation_store()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?
    {
        for record in &revocations {
            store.upsert_revocation(&RevocationRecord {
                capability_id: record.capability_id.clone(),
                revoked_at: record.revoked_at,
            })?;
        }
    }

    if let Some(receipts) = &admitted {
        receipts
            .append()
            .map_err(|error| receipt_failure(error.into()))?;
    }
    if let Some(store) = state.receipt_store.as_deref() {
        for record in &lineage {
            store
                .upsert_capability_snapshot(&record.snapshot)
                .map_err(|error| CliError::cli_other_error(error.to_string()))?;
        }
    }

    let mut budget_cursor = None;
    if let Some(store) = state
        .optional_budget_store()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?
    {
        let usage_records = budgets
            .iter()
            .map(budget_usage_record_from_view)
            .collect::<Vec<_>>();
        let usage_history_anchors = budget_usage_history_anchors
            .iter()
            .map(budget_usage_record_from_view)
            .collect::<Vec<_>>();
        let mutation_records = budget_mutation_events
            .iter()
            .map(budget_mutation_record_from_view)
            .collect::<Result<Vec<_>, _>>()?;
        let abandoned_ranges = budget_abandoned_seq_ranges
            .iter()
            .map(|range| (range.start, range.end))
            .collect::<Vec<_>>();
        let budget_snapshot = BudgetStoreSnapshot {
            usages: usage_records,
            usage_history_anchors,
            mutation_events: mutation_records,
            abandoned_seq_ranges: abandoned_ranges,
            covered_head: replication.budget_seq,
            origin_ack_heads: budget_origin_ack_heads
                .iter()
                .map(|head| (head.origin_id.clone(), head.event_seq))
                .collect(),
        };
        if let Some(provenance) = budget_anchor_provenance.as_ref() {
            budget::import(
                state,
                peer_url,
                election_term,
                &store,
                &budget_snapshot,
                provenance,
            )?;
        } else {
            store
                .import_budget_snapshot(&budget_snapshot)
                .map_err(|error| CliError::cli_other_error(error.to_string()))?;
        }
        for event in &budget_mutation_events {
            budget_cursor = Some(merge_budget_cursor(
                budget_cursor,
                budget_cursor_from_event(event),
            ));
        }
        budget_cursor = snapshot_budget_cursor(
            budget_cursor,
            replication.budget_seq,
            &budget_usage_history_anchors,
            &budgets,
        );
    }

    let has_envelope = authority.is_some();
    let mut authority = import_snapshot_authority(state, peer_url, authority, &authority_context);
    if state.config.authority_db_path.is_some() {
        if has_envelope && authority.is_ok() {
            authority =
                authority::seed_observer(state, peer_url, election_term, authority_lease.as_ref());
        }
    } else {
        seed_cluster_authority_from_snapshot(state, election_term, authority_lease.as_ref())?;
    }

    if let Some(receipts) = &admitted {
        receipts
            .current()
            .map_err(|error| receipt_failure(error.into()))?;
    }
    update_peer_state(state, peer_url, |peer| {
        peer.tool_seq = replication.tool_seq;
        peer.child_seq = replication.child_seq;
        peer.lineage_seq = replication.lineage_seq;
        peer.revocation_cursor = validated_revocation_cursor.clone();
        peer.budget_cursor = budget_cursor.clone();
        peer.snapshot_applied_count = peer.snapshot_applied_count.saturating_add(1);
        peer.last_snapshot_at = Some(generated_at);
        peer.delta_records_since_snapshot = 0;
        // Clear the peer's cached witness acks ATOMICALLY with clearing
        // `force_snapshot`. `force_snapshot` was the ONLY thing excluding this peer's stale
        // ack head from the witness set (`budget_write_quorum_commit_view`), and this
        // is the single site that clears it WITHOUT going through
        // `finalize_peer_sync_round` (which re-records a validated ack via
        // `update_peer_budget_acks`). If we cleared `force_snapshot` here but left the
        // old (stale-high) ack map in place, ANY early return after this point (a
        // puller error, a transient failure) would skip
        // finalize and leave a Healthy, not-force_snapshot peer WITNESSING at an ack
        // head that this round never validated - an OVER-COUNT / budget double-spend.
        // Snapshot recovery is precisely our admission that our incremental view of
        // this peer was broken, so the peer must start witnessing NOTHING until a
        // completed pull round's finalize re-records a validated ack. Fail-closed and
        // strictly under-count-safe: this can only SHRINK the witness set.
        peer.budget_import_acks.clear();
        peer.force_snapshot = false;
    });

    Ok(authority)
}

fn import_snapshot_authority(
    state: &TrustServiceState,
    peer_url: &str,
    authority: Option<AuthoritySnapshotView>,
    context: &Option<ClusterAuthorityReadContext>,
) -> SnapshotAuthorityOutcome {
    let (Some(_), Some(envelope)) = (state.config.authority_db_path.as_deref(), authority) else {
        return Ok(());
    };
    super::authority_evidence::accept_peer_authority_envelope(state, peer_url, &envelope, context)?;
    Ok(())
}

fn validate_revocation_snapshot(
    records: &[RevocationRecordView],
    replication: &ClusterReplicationHeadsView,
) -> Result<Option<RevocationCursor>, CliError> {
    for pair in records.array_windows::<2>() {
        let previous = (&pair[0].revoked_at, pair[0].capability_id.as_str());
        let current = (&pair[1].revoked_at, pair[1].capability_id.as_str());
        if current <= previous {
            return Err(CliError::cli_other_error(
                "revocation snapshot projection is not strictly tuple ordered".to_string(),
            ));
        }
    }

    let Some(stream) = replication.revocation_stream.as_ref() else {
        if records.is_empty() {
            return Ok(None);
        }
        return Err(CliError::cli_other_error(
            "revocation snapshot carried projection records without a revocation stream"
                .to_string(),
        ));
    };
    ensure_revocation_cursor_version(stream.cursor_version)
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    if stream.stream_id.is_empty() {
        return Err(CliError::cli_other_error(
            "revocation snapshot advertised an empty stream identity".to_string(),
        ));
    }
    let Some(head) = stream.head.as_ref() else {
        if records.is_empty() {
            return Ok(None);
        }
        return Err(CliError::cli_other_error(
            "revocation snapshot carried projection records without a stream head".to_string(),
        ));
    };
    if head.seq == 0 {
        return Err(CliError::cli_other_error(
            "revocation snapshot stream head has no dense sequence".to_string(),
        ));
    }
    if !records.iter().any(|record| {
        record.capability_id == head.capability_id && record.revoked_at == head.revoked_at
    }) {
        return Err(CliError::cli_other_error(
            "revocation snapshot stream head is absent from the current projection".to_string(),
        ));
    }
    Ok(Some(RevocationCursor {
        stream_id: stream.stream_id.clone(),
        seq: head.seq,
        revoked_at: head.revoked_at,
        capability_id: head.capability_id.clone(),
    }))
}

fn seed_cluster_authority_from_snapshot(
    state: &TrustServiceState,
    snapshot_election_term: u64,
    authority_lease: Option<&ClusterAuthorityLeaseView>,
) -> Result<(), CliError> {
    let clock_now = unix_timestamp_now()?;
    let Some(cluster) = state.cluster.as_ref() else {
        return Ok(());
    };

    let snapshot_term = authority_lease
        .map(|lease| lease.term)
        .unwrap_or(snapshot_election_term);
    if snapshot_term == 0 {
        return Ok(());
    }

    let snapshot_leader = authority_lease.map(|lease| lease.leader_url.clone());
    let seed_guard = |guard: &mut ClusterRuntimeState| {
        let conflicting_same_term_self_leader = snapshot_term == guard.election_term
            && guard
                .last_leader_url
                .as_deref()
                .is_some_and(|leader| leader == guard.self_url)
            && snapshot_leader
                .as_deref()
                .is_some_and(|leader| leader != guard.self_url);
        if conflicting_same_term_self_leader {
            let now = clock_now;
            guard.election_term = guard.election_term.saturating_add(1);
            guard.last_leader_url = Some(guard.self_url.clone());
            guard.term_started_at = Some(now);
            guard.lease_expires_at = Some(now.saturating_add(guard.lease_ttl_ms / 1000));
            return;
        }

        if snapshot_term > guard.election_term
            || (snapshot_term == guard.election_term
                && guard.last_leader_url.is_none()
                && snapshot_leader.is_some())
        {
            guard.election_term = snapshot_term;
            guard.last_leader_url = snapshot_leader.clone();
            guard.term_started_at = authority_lease.and_then(|lease| lease.term_started_at);
            guard.lease_expires_at = authority_lease.map(|lease| lease.lease_expires_at);
        }
    };

    match cluster.lock() {
        Ok(mut guard) => {
            seed_guard(&mut guard);
        }
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            seed_guard(&mut guard);
        }
    }
    Ok(())
}

fn collect_revocation_views(
    store: &SqliteRevocationStore,
) -> Result<RevocationSnapshotExport, CliError> {
    let (stream_id, projection, head) = store.export_revocation_snapshot()?;
    let records = projection
        .into_iter()
        .map(|record| RevocationRecordView {
            capability_id: record.capability_id,
            revoked_at: record.revoked_at,
        })
        .collect();
    Ok(RevocationSnapshotExport {
        records,
        stream: Some(RevocationStreamView {
            cursor_version: REVOCATION_CURSOR_VERSION,
            stream_id,
            head: head.map(revocation_head_view),
        }),
    })
}

fn revocation_head_view(
    stored: chio_store_sqlite::revocation_store::StoredRevocation,
) -> RevocationHeadView {
    RevocationHeadView {
        seq: stored.seq,
        revoked_at: stored.record.revoked_at,
        capability_id: stored.record.capability_id,
    }
}

fn collect_tool_receipt_views(
    store: &SqliteReceiptStore,
    read_context: &ReceiptReadContext,
) -> Result<Vec<StoredReceiptView>, CliError> {
    let mut after_seq = 0u64;
    let mut records = Vec::new();
    loop {
        let batch = store.list_tool_receipts_after_seq_with_context(
            read_context,
            after_seq,
            MAX_LIST_LIMIT,
        )?;
        if batch.is_empty() {
            break;
        }
        let mut views = stored_tool_receipt_views(batch)?;
        after_seq = views.last().map(|record| record.seq).unwrap_or(after_seq);
        records.append(&mut views);
    }
    Ok(records)
}

fn collect_child_receipt_views(
    store: &SqliteReceiptStore,
    read_context: &ReceiptReadContext,
) -> Result<Vec<StoredReceiptView>, CliError> {
    let mut after_seq = 0u64;
    let mut records = Vec::new();
    loop {
        let batch = store.list_child_receipts_after_seq_with_context(
            read_context,
            after_seq,
            MAX_LIST_LIMIT,
        )?;
        if batch.is_empty() {
            break;
        }
        let mut views = stored_child_receipt_views(batch)?;
        after_seq = views.last().map(|record| record.seq).unwrap_or(after_seq);
        records.append(&mut views);
    }
    Ok(records)
}

fn collect_lineage_views(store: &SqliteReceiptStore) -> Result<Vec<StoredLineageView>, CliError> {
    let mut after_seq = 0u64;
    let mut records = Vec::new();
    loop {
        let batch = store
            .list_capability_snapshots_after_seq(after_seq, MAX_LIST_LIMIT)
            .map_err(|error| CliError::cli_other_error(error.to_string()))?;
        if batch.is_empty() {
            break;
        }
        after_seq = batch.last().map(|record| record.seq).unwrap_or(after_seq);
        records.extend(stored_lineage_views(batch));
    }
    Ok(records)
}

fn budget_usage_view(usage: chio_kernel::BudgetUsageRecord) -> BudgetUsageView {
    BudgetUsageView {
        capability_id: usage.capability_id,
        grant_index: usage.grant_index,
        invocation_count: usage.invocation_count,
        total_cost_exposed: usage.total_cost_exposed,
        total_cost_realized_spend: usage.total_cost_realized_spend,
        updated_at: usage.updated_at,
        seq: Some(usage.seq),
    }
}

fn snapshot_budget_cursor(
    current: Option<BudgetCursor>,
    covered_head: u64,
    anchors: &[BudgetUsageView],
    usages: &[BudgetUsageView],
) -> Option<BudgetCursor> {
    if covered_head == 0 {
        return None;
    }
    if current
        .as_ref()
        .is_some_and(|cursor| cursor.seq == covered_head)
    {
        return current;
    }
    let projection = usages
        .iter()
        .chain(anchors.iter())
        .max_by_key(|usage| usage.seq.unwrap_or(0));
    Some(BudgetCursor {
        seq: covered_head,
        updated_at: projection.map(|usage| usage.updated_at).unwrap_or(0),
        capability_id: projection
            .map(|usage| usage.capability_id.clone())
            .unwrap_or_default(),
        grant_index: projection.map(|usage| usage.grant_index).unwrap_or(0),
    })
}
