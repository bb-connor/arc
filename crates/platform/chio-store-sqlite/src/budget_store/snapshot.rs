#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))]
use super::*;
use chio_core::canonical::canonical_json_bytes;
use chio_core::crypto::{
    ensure_schema_role, sign_wrapped_for_identity, AuthorityRole, DisjointRoleKeys, KeyId,
    PublicKey, RoleKeyResolver, RoleSigner, Signature, Signer,
};
use chio_core::sha256_hex;
use chio_core::signed_artifact::CHIO_CLUSTER_BUDGET_ANCHOR_V1_SCHEMA;
use chio_kernel::authority::lifecycle::{issuer_is_live, AuthorityKeyLifecycle};
use chio_kernel::authority::replication::validate_enrolled_state;
use chio_kernel::AuthoritySnapshot;
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod key_tests;

const BUDGET_ANCHOR_SCHEMA: &str = "chio.budget-snapshot-anchor-commitment.v1";

const BUDGET_ANCHOR_GENESIS_DIGEST: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BudgetSnapshotAnchorCommitment {
    pub schema: String,
    pub commit_sequence: u64,
    pub previous_chain_digest: String,
    pub chain_digest: String,
    pub anchor_set_digest: String,
    pub leader_url: String,
    pub election_term: u64,
    pub committed_at: u64,
    pub signer: KeyId,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedBudgetSnapshotAnchorCommitment {
    pub body: BudgetSnapshotAnchorCommitment,
    pub signature: Signature,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BudgetSnapshotAnchorProvenance {
    pub schema: String,
    pub chain: Vec<SignedBudgetSnapshotAnchorCommitment>,
    pub cluster_authenticator: String,
}

#[derive(Serialize)]
struct AnchorSetDigestBody<'a> {
    schema: &'static str,
    anchors: Vec<AnchorDigestRecord<'a>>,
}

#[derive(Serialize)]
struct AnchorDigestRecord<'a> {
    capability_id: &'a str,
    grant_index: u32,
    invocation_count: u32,
    updated_at: i64,
    seq: u64,
    total_cost_exposed: u64,
    total_cost_realized_spend: u64,
}

#[derive(Serialize)]
struct AnchorChainDigestBody<'a> {
    schema: &'static str,
    commit_sequence: u64,
    previous_chain_digest: &'a str,
    anchor_set_digest: &'a str,
    leader_url: &'a str,
    election_term: u64,
    committed_at: u64,
    signer: KeyId,
}

#[derive(Serialize)]
struct AnchorAuthenticatorBody<'a> {
    chain: &'a [SignedBudgetSnapshotAnchorCommitment],
}

pub fn budget_snapshot_anchor_set_digest(
    anchors: &[BudgetUsageRecord],
) -> Result<String, BudgetStoreError> {
    let mut canonical_anchors = anchors.to_vec();
    canonical_anchors.sort_by(|left, right| {
        (&left.capability_id, left.grant_index).cmp(&(&right.capability_id, right.grant_index))
    });
    let anchors = canonical_anchors
        .iter()
        .map(|anchor| AnchorDigestRecord {
            capability_id: &anchor.capability_id,
            grant_index: anchor.grant_index,
            invocation_count: anchor.invocation_count,
            updated_at: anchor.updated_at,
            seq: anchor.seq,
            total_cost_exposed: anchor.total_cost_exposed,
            total_cost_realized_spend: anchor.total_cost_realized_spend,
        })
        .collect();
    let bytes = canonical_json_bytes(&AnchorSetDigestBody {
        schema: "chio.budget-snapshot-anchor-set.v1",
        anchors,
    })
    .map_err(|error| BudgetStoreError::Invariant(error.to_string()))?;
    Ok(sha256_hex(&bytes))
}

pub fn budget_snapshot_anchor_chain_digest(
    body: &BudgetSnapshotAnchorCommitment,
) -> Result<String, BudgetStoreError> {
    let bytes = canonical_json_bytes(&AnchorChainDigestBody {
        schema: "chio.budget-snapshot-anchor-chain.v1",
        commit_sequence: body.commit_sequence,
        previous_chain_digest: &body.previous_chain_digest,
        anchor_set_digest: &body.anchor_set_digest,
        leader_url: &body.leader_url,
        election_term: body.election_term,
        committed_at: body.committed_at,
        signer: body.signer,
    })
    .map_err(|error| BudgetStoreError::Invariant(error.to_string()))?;
    Ok(sha256_hex(&bytes))
}

/// A host lease acquired independently of the snapshot and retained through
/// signing or transaction commit. Missing history or an unguarded selection
/// cannot authorize a budget import. Never construct this from the peer's
/// chain, the budget database, or the peer transport credential.
pub trait BudgetAnchorAuthorization {
    /// The pinned role policy and authenticated, current issuer history.
    fn policy(&self) -> &DisjointRoleKeys;
    fn authority(&self) -> &AuthoritySnapshot;

    /// Exact historical approvals in sequence order, including the approved
    /// leader, term, time, body digest and full issuer key for each commitment.
    fn commitments(&self) -> &[(BudgetSnapshotAnchorCommitment, PublicKey)];

    /// Current election and independently pinned cluster Capability key.
    fn elected_leader(&self) -> (&str, u64, &PublicKey);

    /// Return fenced Unix seconds only while this exact selection remains
    /// authorized. Pin the publication and election through use, including
    /// same-key reloads. This check also runs under the budget write lock.
    /// It must be nonblocking and must never reenter the store.
    fn require_current(&self) -> Result<u64, BudgetStoreError>;
}

/// Authenticate the exact signed chain. Only commitment bodies contribute to
/// chain identity, so a fresh signature cannot create another commitment.
pub fn budget_snapshot_anchor_authenticator(
    signer: &RoleSigner,
    chain: &[SignedBudgetSnapshotAnchorCommitment],
    authorization: &dyn BudgetAnchorAuthorization,
) -> Result<String, BudgetStoreError> {
    let mut selection = AnchorSelection::new(authorization)?;
    if signer.role() != AuthorityRole::Capability {
        return Err(anchor_refusal(
            "cluster anchor requires a Capability signer",
        ));
    }
    selection.verify_commitments(chain)?;
    let key = signer
        .public_key()
        .map_err(|_| anchor_refusal("cluster anchor signer unavailable"))?;
    if key.as_bytes() != selection.leader_key.as_bytes() {
        return Err(anchor_refusal(
            "cluster anchor signer does not match the elected key",
        ));
    }
    selection.require_current()?;
    let (outcome, _) = sign_wrapped_for_identity(
        signer,
        selection.leader_key,
        CHIO_CLUSTER_BUDGET_ANCHOR_V1_SCHEMA,
        &AnchorAuthenticatorBody { chain },
    )
    .map_err(|_| anchor_refusal("cluster anchor signing failed"))?;
    if outcome.public_key.as_bytes() != selection.leader_key.as_bytes() {
        return Err(anchor_refusal(
            "cluster anchor signer changed during signing",
        ));
    }
    selection.require_current()?;
    Ok(outcome.signature.to_text())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetStoreSnapshot {
    pub usages: Vec<BudgetUsageRecord>,
    pub usage_history_anchors: Vec<BudgetUsageRecord>,
    pub mutation_events: Vec<BudgetMutationRecord>,
    pub abandoned_seq_ranges: Vec<(u64, u64)>,
    pub covered_head: u64,
    pub origin_ack_heads: Vec<(String, u64)>,
}

struct BudgetImportBatch<'a> {
    usages: &'a [BudgetUsageRecord],
    events: &'a [BudgetMutationRecord],
    anchors: &'a [BudgetUsageRecord],
    abandoned_seq_ranges: &'a [(u64, u64)],
    covered_head: Option<u64>,
    origin_ack_heads: Option<&'a [(String, u64)]>,
    allow_verified_anchor_install: bool,
}

impl SqliteBudgetStore {
    pub fn budget_import_floor(&self, authority_id: &str) -> Result<u64, BudgetStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let floor: i64 = transaction
            .query_row(
                "SELECT floor_seq FROM budget_import_floors WHERE authority_id = ?1",
                rusqlite::params![authority_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        transaction.rollback()?;
        u64::try_from(floor).map_err(|_| {
            BudgetStoreError::Invariant(
                "persisted budget import floor must be nonnegative".to_owned(),
            )
        })
    }

    pub fn record_budget_import_floors(
        &self,
        events: &[BudgetMutationRecord],
    ) -> Result<(), BudgetStoreError> {
        self.require_standalone_mutation("budget import floor")?;
        use std::collections::BTreeMap;
        let mut min_by_origin: BTreeMap<&str, u64> = BTreeMap::new();
        for event in events {
            let Some(authority) = event.authority.as_ref() else {
                continue;
            };
            // Validate the event, not only its derived floor: subtracting one
            // must not make an out-of-range sequence appear representable.
            budget_u64_to_sqlite(event.event_seq, "event_seq")?;
            if event.event_seq == 0 {
                return Err(BudgetStoreError::Invariant(
                    "budget import event sequence must be positive".to_owned(),
                ));
            }
            if authority.authority_id.trim().is_empty() {
                return Err(BudgetStoreError::Invariant(
                    "budget import authority must be nonempty".to_owned(),
                ));
            }
            let entry = min_by_origin
                .entry(authority.authority_id.as_str())
                .or_insert(event.event_seq);
            *entry = (*entry).min(event.event_seq);
        }
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection)?;
        for (origin, min_seq) in min_by_origin {
            let floor = min_seq.checked_sub(1).ok_or_else(|| {
                BudgetStoreError::Invariant("budget import sequence must be positive".into())
            })?;
            transaction.execute(
                "INSERT INTO budget_import_floors (authority_id, floor_seq) VALUES (?1, ?2) \
                 ON CONFLICT(authority_id) DO UPDATE SET floor_seq = MAX(floor_seq, excluded.floor_seq)",
                rusqlite::params![origin, budget_u64_to_sqlite(floor, "floor_seq")?],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn upsert_usage(&self, record: &BudgetUsageRecord) -> Result<(), BudgetStoreError> {
        self.require_standalone_mutation("budget usage upsert")?;
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection)?;
        Self::reconcile_imported_usages(&transaction, std::slice::from_ref(record), &[])?;
        transaction.commit()?;
        Ok(())
    }

    pub fn import_snapshot_records(
        &self,
        usages: &[BudgetUsageRecord],
        events: &[BudgetMutationRecord],
    ) -> Result<(), BudgetStoreError> {
        self.import_records(
            &BudgetImportBatch {
                usages,
                events,
                anchors: &[],
                abandoned_seq_ranges: &[],
                covered_head: None,
                origin_ack_heads: None,
                allow_verified_anchor_install: false,
            },
            "budget snapshot import",
        )
    }

    pub fn import_snapshot_records_with_anchors(
        &self,
        usages: &[BudgetUsageRecord],
        events: &[BudgetMutationRecord],
        anchors: &[BudgetUsageRecord],
        abandoned_seq_ranges: &[(u64, u64)],
        covered_head: u64,
    ) -> Result<(), BudgetStoreError> {
        self.import_records(
            &BudgetImportBatch {
                usages,
                events,
                anchors,
                abandoned_seq_ranges,
                covered_head: Some(covered_head),
                origin_ack_heads: None,
                allow_verified_anchor_install: false,
            },
            "budget snapshot import",
        )
    }

    pub fn import_budget_snapshot(
        &self,
        snapshot: &BudgetStoreSnapshot,
    ) -> Result<(), BudgetStoreError> {
        const OPERATION: &str = "budget snapshot import";
        self.require_standalone_mutation(OPERATION)?;

        let validated = Self::validate_budget_snapshot_in_isolation(snapshot)?;
        let batch = BudgetImportBatch {
            usages: &validated.usages,
            events: &validated.mutation_events,
            anchors: &validated.usage_history_anchors,
            abandoned_seq_ranges: &validated.abandoned_seq_ranges,
            covered_head: Some(validated.covered_head),
            origin_ack_heads: Some(&validated.origin_ack_heads),
            allow_verified_anchor_install: false,
        };
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection)?;
        Self::validate_exact_snapshot_usage_anchors(&transaction, batch.anchors)?;
        Self::validate_local_snapshot_subset(&transaction, &validated)?;
        Self::apply_import_batch(&transaction, &batch)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn import_budget_snapshot_with_anchor_provenance(
        &self,
        snapshot: &BudgetStoreSnapshot,
        provenance: &BudgetSnapshotAnchorProvenance,
        authorization: &dyn BudgetAnchorAuthorization,
    ) -> Result<(), BudgetStoreError> {
        const OPERATION: &str = "verified budget snapshot import";
        self.require_standalone_mutation(OPERATION)?;
        let mut selection = AnchorSelection::new(authorization)?;
        let head = verify_budget_snapshot_anchor_provenance(snapshot, provenance, &mut selection)?;
        let validated = Self::validate_budget_snapshot_in_isolation(snapshot)?;
        let batch = BudgetImportBatch {
            usages: &validated.usages,
            events: &validated.mutation_events,
            anchors: &validated.usage_history_anchors,
            abandoned_seq_ranges: &validated.abandoned_seq_ranges,
            covered_head: Some(validated.covered_head),
            origin_ack_heads: Some(&validated.origin_ack_heads),
            allow_verified_anchor_install: true,
        };
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection)?;
        verify_local_anchor_provenance_continuity(&transaction, provenance)?;
        Self::validate_local_snapshot_subset(&transaction, &validated)?;
        selection.require_current()?;
        Self::apply_import_batch(&transaction, &batch)?;
        let local = Self::snapshot_usage_history_anchors(&transaction)?;
        if local != validated.usage_history_anchors {
            return Err(BudgetStoreError::Invariant(
                "verified budget snapshot history anchor set is not exact".to_string(),
            ));
        }
        transaction.execute(
            r#"
            INSERT INTO budget_snapshot_anchor_provenance (
                leader_url, commit_sequence, chain_digest, anchor_set_digest,
                election_term, signer_key_id, committed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(leader_url) DO UPDATE SET
                commit_sequence = excluded.commit_sequence,
                chain_digest = excluded.chain_digest,
                anchor_set_digest = excluded.anchor_set_digest,
                election_term = excluded.election_term,
                signer_key_id = excluded.signer_key_id,
                committed_at = excluded.committed_at
            "#,
            params![
                &head.leader_url,
                budget_u64_to_sqlite(head.commit_sequence, "anchor_commit_sequence")?,
                &head.chain_digest,
                &head.anchor_set_digest,
                budget_u64_to_sqlite(head.election_term, "anchor_election_term")?,
                head.signer.to_hex(),
                budget_u64_to_sqlite(head.committed_at, "anchor_committed_at")?,
            ],
        )?;
        selection.require_current()?;
        transaction.commit()?;
        Ok(())
    }

    pub fn import_delta_records(
        &self,
        usages: &[BudgetUsageRecord],
        events: &[BudgetMutationRecord],
    ) -> Result<(), BudgetStoreError> {
        self.import_records(
            &BudgetImportBatch {
                usages,
                events,
                anchors: &[],
                abandoned_seq_ranges: &[],
                covered_head: None,
                origin_ack_heads: None,
                allow_verified_anchor_install: false,
            },
            "budget delta import",
        )
    }

    fn import_records(
        &self,
        batch: &BudgetImportBatch<'_>,
        operation: &str,
    ) -> Result<(), BudgetStoreError> {
        self.require_standalone_mutation(operation)?;
        Self::validate_import_batch_order(batch.events)?;
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection)?;
        Self::apply_import_batch(&transaction, batch)?;
        transaction.commit()?;
        Ok(())
    }

    fn apply_import_batch(
        transaction: &rusqlite::Transaction<'_>,
        batch: &BudgetImportBatch<'_>,
    ) -> Result<(), BudgetStoreError> {
        Self::install_snapshot_usage_anchors(
            transaction,
            batch.anchors,
            batch.allow_verified_anchor_install,
        )?;
        for event in batch.events {
            Self::import_mutation_record_in_transaction(transaction, event)?;
        }
        Self::reconcile_imported_usages(transaction, batch.usages, batch.events)?;
        Self::insert_abandoned_event_seq_ranges(transaction, batch.abandoned_seq_ranges)?;
        if let Some(claimed_head) = batch.covered_head {
            let exact_head = Self::contiguous_snapshot_head_from(transaction, 0)?;
            if claimed_head != exact_head {
                return Err(BudgetStoreError::Invariant(format!(
                    "budget snapshot claimed covered head {claimed_head}, but imported records prove {exact_head}"
                )));
            }
            let exact_origin_heads = Self::origin_ack_heads_at(transaction, exact_head)?;
            if let Some(claimed_origin_heads) = batch.origin_ack_heads {
                if claimed_origin_heads != exact_origin_heads {
                    return Err(BudgetStoreError::Invariant(
                        "budget snapshot origin acknowledgement heads are not proved by the retained mutation prefix"
                            .to_string(),
                    ));
                }
            }
            Self::install_snapshot_coverage(transaction, exact_head, &exact_origin_heads)?;
        }
        Ok(())
    }

    fn validate_budget_snapshot_in_isolation(
        snapshot: &BudgetStoreSnapshot,
    ) -> Result<BudgetStoreSnapshot, BudgetStoreError> {
        let validator = Self::open(":memory:")?;
        Self::seed_snapshot_validation_anchors(&validator, &snapshot.usage_history_anchors)?;
        validator.import_records(
            &BudgetImportBatch {
                usages: &snapshot.usages,
                events: &snapshot.mutation_events,
                anchors: &snapshot.usage_history_anchors,
                abandoned_seq_ranges: &snapshot.abandoned_seq_ranges,
                covered_head: Some(snapshot.covered_head),
                origin_ack_heads: Some(&snapshot.origin_ack_heads),
                allow_verified_anchor_install: false,
            },
            "budget snapshot validation",
        )?;
        let validated = validator.export_budget_snapshot()?;
        Self::validate_staged_snapshot_matches_payload(snapshot, &validated)?;
        Ok(validated)
    }

    fn validate_staged_snapshot_matches_payload(
        payload: &BudgetStoreSnapshot,
        staged: &BudgetStoreSnapshot,
    ) -> Result<(), BudgetStoreError> {
        let mut payload_usages = payload.usages.clone();
        payload_usages.sort_by(|left, right| {
            (&left.capability_id, left.grant_index).cmp(&(&right.capability_id, right.grant_index))
        });
        if payload_usages != staged.usages {
            return Err(BudgetStoreError::Invariant(
                "budget snapshot does not carry its complete final usage projection".to_string(),
            ));
        }

        let same_event_history = payload.mutation_events.len() == staged.mutation_events.len()
            && payload
                .mutation_events
                .iter()
                .zip(&staged.mutation_events)
                .all(|(payload, staged)| {
                    payload.event_id == staged.event_id && payload.event_seq == staged.event_seq
                });
        let same_abandoned_history =
            payload.abandoned_seq_ranges.iter().all(|&(start, end)| {
                snapshot_ranges_cover(&staged.abandoned_seq_ranges, start, end)
            }) && staged.abandoned_seq_ranges.iter().all(|&(start, end)| {
                snapshot_ranges_cover(&payload.abandoned_seq_ranges, start, end)
            });
        if !same_event_history || !same_abandoned_history {
            return Err(BudgetStoreError::Invariant(
                "budget snapshot validation changed the supplied durable history".to_string(),
            ));
        }
        Ok(())
    }

    fn seed_snapshot_validation_anchors(
        validator: &Self,
        anchors: &[BudgetUsageRecord],
    ) -> Result<(), BudgetStoreError> {
        let mut connection = validator.connection()?;
        let transaction = validator.begin_write(&mut connection)?;
        transaction.execute(
            "INSERT OR IGNORE INTO budget_usage_anchor_write_gate(singleton) VALUES (1)",
            [],
        )?;
        for anchor in anchors {
            Self::upsert_usage_in_transaction(&transaction, anchor)?;
            transaction.execute(
                r#"
                INSERT INTO budget_usage_history_anchors (
                    capability_id, grant_index, invocation_count, updated_at, seq,
                    total_cost_exposed, total_cost_realized_spend,
                    anchored_schema_version
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)
                "#,
                params![
                    &anchor.capability_id,
                    i64::from(anchor.grant_index),
                    i64::from(anchor.invocation_count),
                    anchor.updated_at,
                    budget_u64_to_sqlite(anchor.seq, "anchor_seq")?,
                    budget_u64_to_sqlite(anchor.total_cost_exposed, "anchor_total_cost_exposed")?,
                    budget_u64_to_sqlite(
                        anchor.total_cost_realized_spend,
                        "anchor_total_cost_realized_spend"
                    )?,
                ],
            )?;
        }
        transaction.execute("DELETE FROM budget_usage_anchor_write_gate", [])?;
        transaction.commit()?;
        Ok(())
    }

    fn validate_exact_snapshot_usage_anchors(
        transaction: &rusqlite::Transaction<'_>,
        anchors: &[BudgetUsageRecord],
    ) -> Result<(), BudgetStoreError> {
        Self::install_snapshot_usage_anchors(transaction, anchors, false)?;
        let local = Self::snapshot_usage_history_anchors(transaction)?;
        let mut incoming = anchors.to_vec();
        incoming.sort_by(|left, right| {
            (&left.capability_id, left.grant_index).cmp(&(&right.capability_id, right.grant_index))
        });
        if local != incoming {
            return Err(BudgetStoreError::Invariant(
                "budget snapshot history anchor set differs from immutable local anchors"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn validate_local_snapshot_subset(
        transaction: &rusqlite::Transaction<'_>,
        snapshot: &BudgetStoreSnapshot,
    ) -> Result<(), BudgetStoreError> {
        let incoming_events = snapshot
            .mutation_events
            .iter()
            .map(|event| (event.event_id.as_str(), event))
            .collect::<std::collections::BTreeMap<_, _>>();
        for local in Self::snapshot_mutation_events(transaction)? {
            if incoming_events.get(local.event_id.as_str()).copied() != Some(&local) {
                return Err(BudgetStoreError::Invariant(format!(
                    "budget snapshot does not retain identical local event `{}`",
                    local.event_id
                )));
            }
        }

        for (start, end) in Self::snapshot_abandoned_seq_ranges(transaction)? {
            if !snapshot_ranges_cover(&snapshot.abandoned_seq_ranges, start, end) {
                return Err(BudgetStoreError::Invariant(format!(
                    "budget snapshot does not retain local abandoned sequence range {start}..={end}"
                )));
            }
        }

        for usage in Self::snapshot_usages(transaction)? {
            if !snapshot_proves_usage(snapshot, &usage) {
                return Err(BudgetStoreError::Invariant(format!(
                    "budget snapshot does not prove local usage `{}` grant {} at sequence {}",
                    usage.capability_id, usage.grant_index, usage.seq
                )));
            }
        }
        Ok(())
    }

    fn install_snapshot_coverage(
        transaction: &rusqlite::Transaction<'_>,
        covered_head: u64,
        origin_ack_heads: &[(String, u64)],
    ) -> Result<(), BudgetStoreError> {
        let covered_head = budget_u64_to_sqlite(covered_head, "covered_head")?;
        transaction.execute(
            "UPDATE budget_snapshot_coverage SET covered_head = ?1 WHERE singleton = 1",
            params![covered_head],
        )?;
        transaction.execute(
            "UPDATE budget_ack_head_watermark SET head_seq = ?1 WHERE singleton = 1",
            params![covered_head],
        )?;
        transaction.execute("DELETE FROM budget_origin_ack_heads", [])?;
        for (authority_id, head_seq) in origin_ack_heads {
            transaction.execute(
                "INSERT INTO budget_origin_ack_heads (authority_id, head_seq) VALUES (?1, ?2)",
                params![
                    authority_id,
                    budget_u64_to_sqlite(*head_seq, "origin_ack_head")?
                ],
            )?;
        }
        raise_budget_replication_seq_floor(
            transaction,
            crate::integer::checked::<_, u64>(covered_head)?,
        )?;
        Ok(())
    }

    fn origin_ack_heads_at(
        connection: &Connection,
        covered_head: u64,
    ) -> Result<Vec<(String, u64)>, BudgetStoreError> {
        let mut statement = connection.prepare(
            r#"
            SELECT authority_id, MAX(event_seq)
            FROM budget_mutation_events
            WHERE authority_id IS NOT NULL AND event_seq <= ?1
            GROUP BY authority_id
            ORDER BY authority_id
            "#,
        )?;
        let rows = statement
            .query_map(
                params![budget_u64_to_sqlite(covered_head, "covered_head")?],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        budget_u64_from_row(row, 1, "origin_ack_head")?,
                    ))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn export_budget_snapshot(&self) -> Result<BudgetStoreSnapshot, BudgetStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let usages = Self::snapshot_usages(&transaction)?;
        let usage_history_anchors = Self::snapshot_usage_history_anchors(&transaction)?;
        let mutation_events = Self::snapshot_mutation_events(&transaction)?;
        let abandoned_seq_ranges = Self::snapshot_abandoned_seq_ranges(&transaction)?;
        let covered_head = Self::contiguous_snapshot_head_in(&transaction)?;
        let origin_ack_heads = Self::origin_ack_heads_at(&transaction, covered_head)?;
        transaction.rollback()?;
        Ok(BudgetStoreSnapshot {
            usages,
            usage_history_anchors,
            mutation_events,
            abandoned_seq_ranges,
            covered_head,
            origin_ack_heads,
        })
    }

    fn snapshot_usages(
        connection: &Connection,
    ) -> Result<Vec<BudgetUsageRecord>, BudgetStoreError> {
        let mut statement = connection.prepare(
            r#"
            SELECT capability_id, grant_index, invocation_count, updated_at, seq,
                   total_cost_exposed, total_cost_realized_spend
            FROM capability_grant_budgets
            ORDER BY capability_id, grant_index
            "#,
        )?;
        let rows = statement
            .query_map([], record_from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn snapshot_usage_history_anchors(
        connection: &Connection,
    ) -> Result<Vec<BudgetUsageRecord>, BudgetStoreError> {
        let mut statement = connection.prepare(
            r#"
            SELECT capability_id, grant_index, invocation_count, updated_at, seq,
                   total_cost_exposed, total_cost_realized_spend
            FROM budget_usage_history_anchors
            ORDER BY capability_id, grant_index
            "#,
        )?;
        let rows = statement
            .query_map([], record_from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn snapshot_mutation_events(
        transaction: &rusqlite::Transaction<'_>,
    ) -> Result<Vec<BudgetMutationRecord>, BudgetStoreError> {
        let event_ids = {
            let mut statement = transaction
                .prepare("SELECT event_id FROM budget_mutation_events ORDER BY event_seq")?;
            let event_ids = statement
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            event_ids
        };
        event_ids
            .iter()
            .map(|event_id| {
                Self::load_projected_mutation_event(transaction, event_id)?.ok_or_else(|| {
                    BudgetStoreError::Invariant(format!(
                        "budget mutation event `{event_id}` disappeared during snapshot export"
                    ))
                })
            })
            .collect()
    }

    fn snapshot_abandoned_seq_ranges(
        connection: &Connection,
    ) -> Result<Vec<(u64, u64)>, BudgetStoreError> {
        let mut statement = connection.prepare(
            r#"
            SELECT MIN(seq), MAX(seq)
            FROM (
                SELECT seq, seq - ROW_NUMBER() OVER (ORDER BY seq) AS island
                FROM budget_abandoned_event_seqs
            )
            GROUP BY island
            ORDER BY MIN(seq)
            "#,
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    budget_u64_from_row(row, 0, "abandoned_range_start")?,
                    budget_u64_from_row(row, 1, "abandoned_range_end")?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn budget_snapshot_covered_head(&self) -> Result<u64, BudgetStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let head = Self::contiguous_snapshot_head_in(&transaction)?;
        transaction.rollback()?;
        Ok(head)
    }

    pub(super) fn contiguous_snapshot_head_in(
        connection: &Connection,
    ) -> Result<u64, BudgetStoreError> {
        Self::contiguous_snapshot_head_from(connection, 0)
    }

    pub(crate) fn rebuild_snapshot_proof_caches(
        connection: &mut Connection,
    ) -> Result<(), BudgetStoreError> {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let covered_head = Self::contiguous_snapshot_head_from(&transaction, 0)?;
        let origin_ack_heads = Self::origin_ack_heads_at(&transaction, covered_head)?;
        Self::install_snapshot_coverage(&transaction, covered_head, &origin_ack_heads)?;
        transaction.commit()?;
        Ok(())
    }

    fn contiguous_snapshot_head_from(
        connection: &Connection,
        floor: u64,
    ) -> Result<u64, BudgetStoreError> {
        let floor_sqlite = budget_u64_to_sqlite(floor, "snapshot_covered_head")?;
        let next_slot = floor_sqlite.checked_add(1).ok_or_else(|| {
            BudgetStoreError::Overflow("budget snapshot head overflowed i64".to_string())
        })?;
        let next_slot_filled: bool = connection.query_row(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM budget_mutation_events WHERE event_seq = ?1
                UNION ALL
                SELECT 1 FROM budget_abandoned_event_seqs WHERE seq = ?1
            )
            "#,
            params![next_slot],
            |row| row.get::<_, i64>(0).map(|value| value != 0),
        )?;
        if !next_slot_filled {
            return Ok(floor);
        }
        let head: i64 = connection.query_row(
            r#"
            WITH filled AS (
                SELECT event_seq AS seq
                FROM budget_mutation_events
                WHERE event_seq IS NOT NULL AND event_seq > ?1
                UNION
                SELECT seq
                FROM budget_abandoned_event_seqs
                WHERE seq > ?1
            ),
            run AS (
                SELECT seq, seq - ROW_NUMBER() OVER (ORDER BY seq) AS island
                FROM filled
            )
            SELECT COALESCE(MAX(seq), ?1)
            FROM run
            WHERE island = ?1
            "#,
            params![floor_sqlite],
            |row| row.get(0),
        )?;
        u64::try_from(head).map_err(|_| {
            BudgetStoreError::Invariant("budget snapshot head has a negative sequence".to_string())
        })
    }

    pub fn list_usage_history_anchors(&self) -> Result<Vec<BudgetUsageRecord>, BudgetStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        let anchors = {
            let mut statement = transaction.prepare(
                r#"
                SELECT capability_id, grant_index, invocation_count, updated_at, seq,
                       total_cost_exposed, total_cost_realized_spend
                FROM budget_usage_history_anchors
                ORDER BY capability_id, grant_index
                "#,
            )?;
            let rows = statement
                .query_map([], record_from_row)?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        transaction.rollback()?;
        Ok(anchors)
    }
}

fn snapshot_ranges_cover(ranges: &[(u64, u64)], start: u64, end: u64) -> bool {
    let mut next = start;
    for &(range_start, range_end) in ranges {
        if range_end < next {
            continue;
        }
        if range_start > next {
            return false;
        }
        if range_end >= end {
            return true;
        }
        let Some(after_range) = range_end.checked_add(1) else {
            return true;
        };
        next = after_range;
    }
    false
}

fn snapshot_proves_usage(snapshot: &BudgetStoreSnapshot, usage: &BudgetUsageRecord) -> bool {
    snapshot
        .usage_history_anchors
        .iter()
        .any(|anchor| anchor == usage)
        || snapshot.mutation_events.iter().any(|event| {
            event.capability_id == usage.capability_id
                && event.grant_index == usage.grant_index
                && event.event_seq == usage.seq
                && event.usage_seq == Some(event.event_seq)
                && event.recorded_at == usage.updated_at
                && event.invocation_count_after == usage.invocation_count
                && event.total_cost_exposed_after == usage.total_cost_exposed
                && event.total_cost_realized_spend_after == usage.total_cost_realized_spend
        })
}

fn anchor_refusal(detail: &str) -> BudgetStoreError {
    BudgetStoreError::Invariant(detail.into())
}

fn require_capability_pin(
    policy: &DisjointRoleKeys,
    key: &PublicKey,
) -> Result<(), BudgetStoreError> {
    if policy
        .resolve(AuthorityRole::Capability, &key.id())
        .is_none_or(|pin| pin.as_bytes() != key.as_bytes())
    {
        return Err(anchor_refusal(
            "budget anchor key is not enrolled for Capability",
        ));
    }
    Ok(())
}

pub(crate) struct AnchorSelection<'a> {
    lease: &'a dyn BudgetAnchorAuthorization,
    policy: &'a DisjointRoleKeys,
    authority: &'a AuthoritySnapshot,
    commitments: &'a [(BudgetSnapshotAnchorCommitment, PublicKey)],
    leader_url: &'a str,
    term: u64,
    leader_key: &'a PublicKey,
    checked_at: u64,
    verify_until: Option<u64>,
}

impl<'a> AnchorSelection<'a> {
    pub(crate) fn new(lease: &'a dyn BudgetAnchorAuthorization) -> Result<Self, BudgetStoreError> {
        let checked_at = lease.require_current()?;
        let policy = lease.policy();
        let authority = lease.authority();
        let commitments = lease.commitments();
        let (leader_url, term, leader_key) = lease.elected_leader();
        for schema in [BUDGET_ANCHOR_SCHEMA, CHIO_CLUSTER_BUDGET_ANCHOR_V1_SCHEMA] {
            ensure_schema_role(schema, AuthorityRole::Capability)
                .map_err(|_| anchor_refusal("budget anchor schema role mismatch"))?;
        }
        validate_enrolled_state(authority, policy)
            .map_err(|_| anchor_refusal("budget anchor issuer history is invalid"))?;
        if authority.rotated_at > checked_at
            || commitments.is_empty()
            || leader_url.is_empty()
            || term == 0
            || authority
                .trusted_keys
                .iter()
                .any(|entry| entry.key_id == leader_key.id())
        {
            return Err(anchor_refusal(
                "budget anchor election or issuer selection is invalid",
            ));
        }
        require_capability_pin(policy, leader_key)?;
        Ok(Self {
            lease,
            policy,
            authority,
            commitments,
            leader_url,
            term,
            leader_key,
            checked_at,
            verify_until: None,
        })
    }

    pub(crate) fn authority(&self) -> &AuthoritySnapshot {
        self.authority
    }

    pub(crate) fn policy(&self) -> &DisjointRoleKeys {
        self.policy
    }

    pub(crate) fn require_current(&mut self) -> Result<(), BudgetStoreError> {
        let (url, term, key) = self.lease.elected_leader();
        if !std::ptr::eq(self.policy, self.lease.policy())
            || !std::ptr::eq(self.authority, self.lease.authority())
            || !std::ptr::eq(self.commitments, self.lease.commitments())
            || url != self.leader_url
            || term != self.term
            || key.as_bytes() != self.leader_key.as_bytes()
        {
            return Err(anchor_refusal("budget anchor selection changed"));
        }
        let now = self.lease.require_current()?;
        if now < self.checked_at || self.verify_until.is_some_and(|end| now >= end) {
            return Err(anchor_refusal(
                "budget anchor authorization expired or time regressed",
            ));
        }
        self.checked_at = now;
        Ok(())
    }

    pub(crate) fn verify_commitments<'chain>(
        &mut self,
        chain: &'chain [SignedBudgetSnapshotAnchorCommitment],
    ) -> Result<&'chain BudgetSnapshotAnchorCommitment, BudgetStoreError> {
        self.verify_chain(chain, None)
    }

    /// Preflight exactly one unsigned successor. The producer must recheck
    /// this lease and verify the complete signed chain before publication.
    pub(crate) fn verify_proposed(
        &mut self,
        existing: &[SignedBudgetSnapshotAnchorCommitment],
        proposal: &BudgetSnapshotAnchorCommitment,
    ) -> Result<(), BudgetStoreError> {
        self.verify_chain(existing, Some(proposal)).map(|_| ())
    }

    fn verify_chain<'chain>(
        &mut self,
        existing: &'chain [SignedBudgetSnapshotAnchorCommitment],
        proposal: Option<&'chain BudgetSnapshotAnchorCommitment>,
    ) -> Result<&'chain BudgetSnapshotAnchorCommitment, BudgetStoreError> {
        self.require_current()?;
        let head = proposal
            .or_else(|| existing.last().map(|signed| &signed.body))
            .ok_or_else(|| anchor_refusal("empty budget anchor history"))?;
        if existing.len().checked_add(usize::from(proposal.is_some()))
            != Some(self.commitments.len())
            || head.leader_url != self.leader_url
            || head.election_term != self.term
            || head.signer != self.authority.key_id
        {
            return Err(anchor_refusal(
                "budget anchor head does not match the current issuer and election",
            ));
        }
        let issuer_indices = self
            .authority
            .trusted_keys
            .iter()
            .enumerate()
            .map(|(index, entry)| (entry.key_id, index))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut previous = None;
        let bodies = existing.iter().map(|signed| &signed.body).chain(proposal);
        for (body, (approved, issuer)) in bodies.zip(self.commitments) {
            verify_anchor_link(body, approved, previous)?;
            if approved.signer != issuer.id() {
                return Err(anchor_refusal(
                    "budget anchor issuer differs from its authorization",
                ));
            }
            require_capability_pin(self.policy, issuer)?;
            let index = *issuer_indices
                .get(&approved.signer)
                .ok_or_else(|| anchor_refusal("budget anchor issuer is absent from history"))?;
            if let Some(end) = issuer_deadline(
                self.authority,
                index,
                approved.committed_at,
                self.checked_at,
            )? {
                self.verify_until = Some(self.verify_until.map_or(end, |prior| prior.min(end)));
            }
            previous = Some(body);
        }

        // The proposal can only follow the signed prefix. Every existing
        // commitment must verify under its own independently approved issuer.
        for (signed, (_, issuer)) in existing.iter().zip(self.commitments) {
            self.policy
                .verify_single_role(
                    AuthorityRole::Capability,
                    issuer,
                    BUDGET_ANCHOR_SCHEMA,
                    &signed.body,
                    &signed.signature,
                )
                .map_err(|_| {
                    anchor_refusal("budget snapshot anchor commitment signature is invalid")
                })?;
        }
        self.require_current()?;
        Ok(head)
    }
}

// Carry the earliest exclusive verification deadline through signing, staging,
// write-lock acquisition and commit, even when the current issuer stays active.
fn issuer_deadline(
    authority: &AuthoritySnapshot,
    index: usize,
    committed_at: u64,
    now: u64,
) -> Result<Option<u64>, BudgetStoreError> {
    let key = authority
        .trusted_keys
        .get(index)
        .ok_or_else(|| anchor_refusal("budget anchor issuer missing"))?;
    if !issuer_is_live(authority, index, Some(committed_at), now)
        .map_err(|_| anchor_refusal("budget anchor issuer lifecycle unavailable"))?
    {
        return Err(anchor_refusal(
            "budget anchor issuer outside its authorized lifetime",
        ));
    }
    match &key.lifecycle {
        AuthorityKeyLifecycle::Active => Ok(None),
        AuthorityKeyLifecycle::VerificationOnly { verify_until, .. } => Ok(Some(*verify_until)),
        _ => Err(anchor_refusal("budget anchor issuer inactive")),
    }
}

fn verify_anchor_link(
    body: &BudgetSnapshotAnchorCommitment,
    approved: &BudgetSnapshotAnchorCommitment,
    previous: Option<&BudgetSnapshotAnchorCommitment>,
) -> Result<(), BudgetStoreError> {
    let next = previous
        .map_or(0, |prior| prior.commit_sequence)
        .checked_add(1)
        .ok_or_else(|| anchor_refusal("budget anchor sequence overflowed"))?;
    if body != approved
        || body.schema != BUDGET_ANCHOR_SCHEMA
        || body.commit_sequence != next
        || body.previous_chain_digest
            != previous.map_or(BUDGET_ANCHOR_GENESIS_DIGEST, |prior| {
                prior.chain_digest.as_str()
            })
        || body.election_term == 0
        || body.leader_url.is_empty()
        || body.anchor_set_digest.len() != 64
        || !body
            .anchor_set_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || previous.is_some_and(|prior| {
            body.committed_at < prior.committed_at
                || body.election_term < prior.election_term
                || (body.election_term == prior.election_term
                    && body.leader_url != prior.leader_url)
        })
        || budget_snapshot_anchor_chain_digest(body)? != body.chain_digest
    {
        return Err(anchor_refusal(
            "budget snapshot anchor provenance chain is invalid",
        ));
    }
    Ok(())
}

fn verify_budget_snapshot_anchor_provenance<'a>(
    snapshot: &BudgetStoreSnapshot,
    provenance: &'a BudgetSnapshotAnchorProvenance,
    selection: &mut AnchorSelection<'_>,
) -> Result<&'a BudgetSnapshotAnchorCommitment, BudgetStoreError> {
    if provenance.schema != "chio.budget-snapshot-anchor-provenance.v1"
        || provenance.chain.len() != selection.commitments.len()
    {
        return Err(anchor_refusal(
            "budget snapshot anchor provenance is incomplete",
        ));
    }
    let signature = Signature::from_text(&provenance.cluster_authenticator)
        .map_err(|_| anchor_refusal("budget snapshot anchor authenticator is invalid"))?;
    selection
        .policy
        .verify_single_role(
            AuthorityRole::Capability,
            selection.leader_key,
            CHIO_CLUSTER_BUDGET_ANCHOR_V1_SCHEMA,
            &AnchorAuthenticatorBody {
                chain: &provenance.chain,
            },
            &signature,
        )
        .map_err(|_| {
            anchor_refusal("budget snapshot anchor provenance cluster authentication failed")
        })?;
    let head = selection.verify_commitments(&provenance.chain)?;
    if head.anchor_set_digest != budget_snapshot_anchor_set_digest(&snapshot.usage_history_anchors)?
    {
        return Err(anchor_refusal(
            "budget snapshot anchor set differs from the authorized head",
        ));
    }
    Ok(head)
}

fn verify_local_anchor_provenance_continuity(
    transaction: &rusqlite::Transaction<'_>,
    provenance: &BudgetSnapshotAnchorProvenance,
) -> Result<(), BudgetStoreError> {
    let head = provenance.chain.last().ok_or_else(|| {
        BudgetStoreError::Invariant("budget snapshot anchor provenance is empty".to_string())
    })?;
    let local = transaction
        .query_row(
            r#"
            SELECT commit_sequence, chain_digest, anchor_set_digest,
                   election_term, signer_key_id, committed_at
            FROM budget_snapshot_anchor_provenance
            WHERE leader_url = ?1
            "#,
            params![&head.body.leader_url],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((local_sequence, local_digest, anchor_digest, term, signer_id, committed_at)) = local
    else {
        return Ok(());
    };
    let local_sequence = u64::try_from(local_sequence)
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            BudgetStoreError::Invariant(
                "persisted budget snapshot anchor provenance sequence is invalid".to_string(),
            )
        })?;
    let predecessor = local_sequence.checked_sub(1).ok_or_else(|| {
        BudgetStoreError::Invariant("budget snapshot sequence must be positive".into())
    })?;
    let index = usize::try_from(predecessor).map_err(|_| {
        BudgetStoreError::Invariant(
            "persisted budget snapshot anchor provenance sequence is invalid".to_string(),
        )
    })?;
    let committed = provenance.chain.get(index).ok_or_else(|| {
        BudgetStoreError::Invariant(
            "budget snapshot anchor provenance rewinds the persisted leader chain".to_string(),
        )
    })?;
    if committed.body.commit_sequence != local_sequence
        || committed.body.chain_digest != local_digest
        || committed.body.leader_url != head.body.leader_url
        || committed.body.anchor_set_digest != anchor_digest
        || u64::try_from(term).ok() != Some(committed.body.election_term)
        || signer_id != committed.body.signer.to_hex()
        || u64::try_from(committed_at).ok() != Some(committed.body.committed_at)
    {
        return Err(BudgetStoreError::Invariant(
            "budget snapshot anchor provenance forks the persisted leader chain".to_string(),
        ));
    }
    Ok(())
}
