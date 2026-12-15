use std::collections::BTreeMap;

use chio_core::merkle::MerkleTree;
use chio_core::receipt::checkpoint::CheckpointPublicationTrustAnchorBinding;
use chio_core::receipt::checkpoint::{
    CheckpointPublication, CheckpointTransparencySummary, KernelCheckpoint, ReceiptInclusionProof,
};
use chio_core::receipt::evidence::CapabilitySnapshot;
use chio_core::receipt::evidence::{
    EvidenceChildReceiptRecord, EvidenceChildReceiptScope, EvidenceExportBundle,
    EvidenceExportQuery, EvidenceRetentionMetadata, EvidenceToolReceiptRecord,
    EvidenceUncheckpointedReceipt,
};
use chio_kernel::evidence_export::{EvidenceExportError, EvidenceExportReceiptQuery};
use chio_kernel::ReceiptStoreError;
use chio_kernel_core::evidence_verify::{
    bind_checkpoint_publication_trust_anchor, build_inclusion_proof,
    validate_checkpoint_transparency,
};
use rusqlite::{params, Connection, OptionalExtension};

use crate::receipt_store::retained_read::RetainedSnapshot;
use crate::receipt_store::SqliteReceiptStore;

#[path = "evidence_export/http_budget.rs"]
pub(crate) mod http_budget;
pub use http_budget::{validate_http_evidence_export_size, HTTP_EVIDENCE_EXPORT_MAX_BYTES};

impl SqliteReceiptStore {
    /// Build a local-only evidence export bundle from the current SQLite store.
    ///
    /// This method never fabricates joins that the runtime does not persist.
    /// Tool receipts can be scoped by capability or agent subject. Child
    /// receipts do not currently have the same attribution fields, so they are
    /// either included by query window or omitted with an explicit scope flag.
    pub fn build_evidence_export_bundle(
        &self,
        query: &EvidenceExportQuery,
    ) -> Result<EvidenceExportBundle, EvidenceExportError> {
        let (bundle, _) = self.collect_evidence_export_bundle(query)?;
        Ok(bundle)
    }

    /// Build a bundle and its transparency summary with one checkpoint
    /// validation pass.
    pub fn build_evidence_export_bundle_with_transparency(
        &self,
        query: &EvidenceExportQuery,
    ) -> Result<(EvidenceExportBundle, CheckpointTransparencySummary), EvidenceExportError> {
        self.collect_evidence_export_bundle(query)
    }

    fn collect_evidence_export_bundle(
        &self,
        query: &EvidenceExportQuery,
    ) -> Result<(EvidenceExportBundle, CheckpointTransparencySummary), EvidenceExportError> {
        query.validate_read_boundary()?;
        let query = query.normalized_for_read_boundary();
        self.with_retained_snapshot(|snapshot| {
            snapshot.reject_legacy_receipt_omission()?;
            let tool_receipts = self.collect_tool_receipts_for_export(snapshot, &query)?;
            let child_receipt_scope = self.resolve_child_receipt_scope(&query);
            let child_receipts =
                self.collect_child_receipts_for_export(snapshot, &query, child_receipt_scope)?;
            let (checkpoints, transparency) =
                self.collect_checkpoints_for_export(snapshot, &tool_receipts)?;
            let capability_lineage = self.collect_lineage_for_export(snapshot, &tool_receipts)?;
            let transparency =
                Self::enrich_transparency_on_connection(snapshot.live, transparency)?;
            let (inclusion_proofs, uncheckpointed_receipts) =
                self.collect_inclusion_proofs_for_export(snapshot, &tool_receipts, &checkpoints)?;
            let tenant = match &query.read_boundary {
                Some(chio_core::receipt::evidence::ReceiptReadBoundary::TenantScoped {
                    tenant,
                }) => Some(tenant.as_str()),
                _ => None,
            };
            let oldest: Option<i64> = snapshot.live.query_row(
            "SELECT MIN(timestamp) FROM chio_tool_receipts WHERE (?1 IS NULL OR tenant_id = ?1)",
            [tenant], |row| row.get(0),
        )?;
            let live_db_size_bytes = if tenant.is_none() {
                let pages: i64 = snapshot
                    .live
                    .query_row("PRAGMA page_count", [], |r| r.get(0))?;
                let size: i64 = snapshot
                    .live
                    .query_row("PRAGMA page_size", [], |r| r.get(0))?;
                Some(
                    crate::receipt_store::sqlite_u64(pages, "page count")?
                        .saturating_mul(crate::receipt_store::sqlite_u64(size, "page size")?),
                )
            } else {
                None
            };
            let retention = EvidenceRetentionMetadata {
                live_db_size_bytes,
                oldest_live_receipt_timestamp: oldest
                    .map(|v| crate::receipt_store::sqlite_u64(v, "oldest receipt timestamp"))
                    .transpose()?,
            };

            Ok((
                EvidenceExportBundle {
                    query: query.clone(),
                    tool_receipts,
                    child_receipts,
                    child_receipt_scope,
                    checkpoints,
                    capability_lineage,
                    inclusion_proofs,
                    uncheckpointed_receipts,
                    retention,
                },
                transparency,
            ))
        })
    }

    pub fn build_evidence_export_transparency_summary(
        &self,
        checkpoints: &[KernelCheckpoint],
    ) -> Result<CheckpointTransparencySummary, EvidenceExportError> {
        let trusted = self.trusted_kernel_keys()?;
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoint_keys = crate::receipt_store::support::CheckpointKeys::from_slot(
            checkpoint_resolver.as_deref(),
            &trusted,
        );
        checkpoint_keys.require_configured()?;
        let summary = validate_checkpoint_transparency(checkpoints, &checkpoint_keys)?;
        self.enrich_evidence_export_transparency_summary(summary)
    }

    fn enrich_evidence_export_transparency_summary(
        &self,
        summary: CheckpointTransparencySummary,
    ) -> Result<CheckpointTransparencySummary, EvidenceExportError> {
        Self::enrich_transparency_on_connection(&*self.connection()?, summary)
    }

    pub(crate) fn enrich_transparency_on_connection(
        connection: &Connection,
        mut summary: CheckpointTransparencySummary,
    ) -> Result<CheckpointTransparencySummary, EvidenceExportError> {
        if summary.publications.is_empty() {
            return Ok(summary);
        }

        for publication in &mut summary.publications {
            let persisted =
                load_checkpoint_publication_core(connection, publication.checkpoint_seq)?
                    .ok_or_else(|| {
                        EvidenceExportError::ReceiptStore(ReceiptStoreError::Conflict(format!(
                            "checkpoint {} is missing persisted publication metadata",
                            publication.checkpoint_seq
                        )))
                    })?;
            if !publication_core_matches(publication, &persisted) {
                return Err(EvidenceExportError::ReceiptStore(
                    ReceiptStoreError::Conflict(format!(
                        "checkpoint {} publication metadata diverges from persisted projection",
                        publication.checkpoint_seq
                    )),
                ));
            }
            if let Some(binding) = load_checkpoint_publication_trust_anchor_binding(
                connection,
                publication.checkpoint_seq,
            )? {
                *publication =
                    bind_checkpoint_publication_trust_anchor(publication.clone(), binding)?;
            }
        }

        Ok(summary)
    }

    fn collect_tool_receipts_for_export(
        &self,
        snapshot: &RetainedSnapshot<'_>,
        query: &EvidenceExportQuery,
    ) -> Result<Vec<EvidenceToolReceiptRecord>, EvidenceExportError> {
        let mut cursor = None;
        let mut records = Vec::new();

        loop {
            let page = snapshot.query_receipts(&query.as_receipt_query(cursor))?;
            if page.receipts.is_empty() {
                break;
            }
            let next_cursor = page.next_cursor;
            let page_records = page
                .receipts
                .into_iter()
                .map(|stored| {
                    let seq = snapshot.claim_seq(&stored.receipt.id)?;
                    Ok(EvidenceToolReceiptRecord {
                        seq,
                        receipt: stored.receipt,
                    })
                })
                .collect::<Result<Vec<_>, EvidenceExportError>>()?;
            records.extend(page_records);
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        Ok(records)
    }

    fn resolve_child_receipt_scope(
        &self,
        query: &EvidenceExportQuery,
    ) -> EvidenceChildReceiptScope {
        query.child_receipt_scope()
    }

    fn collect_child_receipts_for_export(
        &self,
        snapshot: &RetainedSnapshot<'_>,
        query: &EvidenceExportQuery,
        scope: EvidenceChildReceiptScope,
    ) -> Result<Vec<EvidenceChildReceiptRecord>, EvidenceExportError> {
        if matches!(scope, EvidenceChildReceiptScope::OmittedNoJoinPath) {
            return Ok(Vec::new());
        }

        let since = query
            .since
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let until = query
            .until
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let mut records = Vec::new();
        for (connection, upper) in [
            (Some(snapshot.live), i64::MAX.unsigned_abs()),
            (snapshot.archive, snapshot.watermark),
        ] {
            let Some(connection) = connection else {
                continue;
            };
            let mut statement = connection.prepare(
                "SELECT r.seq, r.raw_json FROM chio_child_receipts r
                 JOIN claim_receipt_log_entries e ON e.receipt_kind = 'child_receipt' AND e.source_seq = r.seq AND e.receipt_id = r.receipt_id
                 WHERE (?1 IS NULL OR r.timestamp >= ?1) AND (?2 IS NULL OR r.timestamp <= ?2)
                   AND e.entry_seq <= ?3 ORDER BY r.seq ASC"
            )?;
            let rows = statement.query_map(
                params![since, until, crate::integer::checked::<_, i64>(upper)?],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )?;
            for row in rows {
                let (seq, raw_json) = row?;
                let seq = crate::receipt_store::sqlite_u64(seq, "child receipt seq")?;
                records.push(EvidenceChildReceiptRecord {
                    seq,
                    receipt: crate::receipt_store::decode_verified_child_receipt(
                        &raw_json,
                        "retained child receipt",
                        Some(seq),
                        snapshot.trusted,
                    )?,
                });
            }
        }
        records.sort_by_key(|row| row.seq);
        Ok(records)
    }

    fn collect_checkpoints_for_export(
        &self,
        snapshot: &RetainedSnapshot<'_>,
        tool_receipts: &[EvidenceToolReceiptRecord],
    ) -> Result<(Vec<KernelCheckpoint>, CheckpointTransparencySummary), EvidenceExportError> {
        if tool_receipts.is_empty() {
            return Ok((Vec::new(), CheckpointTransparencySummary::default()));
        }
        let min_seq = tool_receipts
            .iter()
            .map(|record| record.seq)
            .min()
            .unwrap_or(0);
        let max_seq = tool_receipts
            .iter()
            .map(|record| record.seq)
            .max()
            .unwrap_or(0);

        let connection = snapshot.live;
        let mut statement = connection.prepare(
            r#"
            SELECT checkpoint_seq
            FROM kernel_checkpoints
            WHERE checkpoint_seq <= (
                SELECT MAX(checkpoint_seq)
                FROM kernel_checkpoints
                WHERE batch_end_seq >= ?1
                  AND batch_start_seq <= ?2
            )
            ORDER BY checkpoint_seq ASC
            "#,
        )?;
        let rows = statement.query_map(
            params![
                crate::integer::checked::<_, i64>(min_seq)?,
                crate::integer::checked::<_, i64>(max_seq)?
            ],
            |row| row.get::<_, i64>(0),
        )?;

        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoint_keys = crate::receipt_store::support::CheckpointKeys::from_slot(
            checkpoint_resolver.as_deref(),
            snapshot.trusted,
        );
        let mut checkpoints = Vec::new();
        for row in rows {
            let checkpoint_seq = u64::try_from(row?.max(0)).unwrap_or_default();
            if let Some(checkpoint) = crate::receipt_store::support::load_persisted_checkpoint_row(
                connection,
                checkpoint_seq,
            )?
            .map(|row| {
                crate::receipt_store::support::parse_persisted_checkpoint_row(row, &checkpoint_keys)
            })
            .transpose()?
            {
                checkpoints.push(checkpoint);
            }
        }

        let transparency = validate_checkpoint_transparency(&checkpoints, &checkpoint_keys)?;
        Ok((checkpoints, transparency))
    }

    fn collect_lineage_for_export(
        &self,
        snapshot: &RetainedSnapshot<'_>,
        tool_receipts: &[EvidenceToolReceiptRecord],
    ) -> Result<Vec<CapabilitySnapshot>, EvidenceExportError> {
        let mut snapshots = BTreeMap::<String, CapabilitySnapshot>::new();
        let capability_keys = snapshot.capability_keys;
        for record in tool_receipts {
            for snapshot in Self::get_combined_delegation_chain_on_connection(
                snapshot.live,
                &record.receipt.capability_id,
                capability_keys,
            )? {
                snapshot
                    .validate(capability_keys)
                    .map_err(ReceiptStoreError::from)?;
                snapshots
                    .entry(snapshot.capability_id.clone())
                    .or_insert(snapshot);
            }
        }
        Ok(snapshots.into_values().collect())
    }

    fn collect_inclusion_proofs_for_export(
        &self,
        snapshot: &RetainedSnapshot<'_>,
        tool_receipts: &[EvidenceToolReceiptRecord],
        checkpoints: &[KernelCheckpoint],
    ) -> Result<
        (
            Vec<ReceiptInclusionProof>,
            Vec<EvidenceUncheckpointedReceipt>,
        ),
        EvidenceExportError,
    > {
        let exported_by_seq = tool_receipts
            .iter()
            .map(|record| (record.seq, record.receipt.id.as_str()))
            .collect::<BTreeMap<_, _>>();
        let mut proofs = Vec::new();
        let mut covered_seqs = BTreeMap::<u64, ()>::new();

        for checkpoint in checkpoints {
            if exported_by_seq
                .range(checkpoint.body.batch_start_seq..=checkpoint.body.batch_end_seq)
                .next()
                .is_none()
            {
                // Scoped exports retain the complete checkpoint prefix for
                // transparency validation. An earlier checkpoint batch may
                // already have been archived and deleted from the live claim
                // log, but it does not need to be rebuilt when none of its
                // receipts are in this export.
                continue;
            }
            let canonical_bytes = snapshot.canonical_range(
                checkpoint.body.batch_start_seq,
                checkpoint.body.batch_end_seq,
            )?;

            let leaves = canonical_bytes
                .iter()
                .map(|(_, bytes)| bytes.clone())
                .collect::<Vec<_>>();
            let tree = MerkleTree::from_leaves(&leaves)?;
            if tree.root() != checkpoint.body.merkle_root
                || crate::integer::checked::<_, u64>(canonical_bytes.len())?
                    != checkpoint.body.batch_end_seq - checkpoint.body.batch_start_seq + 1
            {
                return Err(ReceiptStoreError::Conflict(
                    "retained checkpoint batch does not reproduce its signed root".into(),
                )
                .into());
            }
            let leaf_index_by_seq = canonical_bytes
                .iter()
                .enumerate()
                .map(|(index, (seq, _))| (*seq, index))
                .collect::<BTreeMap<_, _>>();

            for (seq, _) in exported_by_seq
                .range(checkpoint.body.batch_start_seq..=checkpoint.body.batch_end_seq)
            {
                if let Some(leaf_index) = leaf_index_by_seq.get(seq) {
                    proofs.push(build_inclusion_proof(
                        &tree,
                        *leaf_index,
                        checkpoint.body.checkpoint_seq,
                        *seq,
                    )?);
                    covered_seqs.insert(*seq, ());
                }
            }
        }

        let uncheckpointed_receipts = tool_receipts
            .iter()
            .filter(|record| !covered_seqs.contains_key(&record.seq))
            .map(|record| EvidenceUncheckpointedReceipt {
                seq: record.seq,
                receipt_id: record.receipt.id.clone(),
            })
            .collect();

        Ok((proofs, uncheckpointed_receipts))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PersistedCheckpointPublicationCore {
    publication_schema: String,
    merkle_root: String,
    published_at: u64,
    kernel_key: String,
    log_tree_size: u64,
    entry_start_seq: u64,
    entry_end_seq: u64,
    previous_checkpoint_sha256: Option<String>,
}

fn load_checkpoint_publication_core(
    connection: &Connection,
    checkpoint_seq: u64,
) -> Result<Option<PersistedCheckpointPublicationCore>, EvidenceExportError> {
    let checkpoint_seq = i64::try_from(checkpoint_seq).map_err(|_| {
        EvidenceExportError::ReceiptStore(ReceiptStoreError::Conflict(
            "checkpoint_seq exceeds SQLite INTEGER range".to_string(),
        ))
    })?;
    connection
        .query_row(
            r#"
            SELECT publication_schema, merkle_root, published_at, kernel_key,
                   log_tree_size, entry_start_seq, entry_end_seq, previous_checkpoint_sha256
            FROM checkpoint_publication_metadata
            WHERE checkpoint_seq = ?1
            "#,
            params![checkpoint_seq],
            |row| {
                Ok(PersistedCheckpointPublicationCore {
                    publication_schema: row.get::<_, String>(0)?,
                    merkle_root: row.get::<_, String>(1)?,
                    published_at: u64::try_from(row.get::<_, i64>(2)?.max(0)).unwrap_or_default(),
                    kernel_key: row.get::<_, String>(3)?,
                    log_tree_size: u64::try_from(row.get::<_, i64>(4)?.max(0)).unwrap_or_default(),
                    entry_start_seq: u64::try_from(row.get::<_, i64>(5)?.max(0))
                        .unwrap_or_default(),
                    entry_end_seq: u64::try_from(row.get::<_, i64>(6)?.max(0)).unwrap_or_default(),
                    previous_checkpoint_sha256: row.get::<_, Option<String>>(7)?,
                })
            },
        )
        .optional()
        .map_err(EvidenceExportError::from)
}

fn load_checkpoint_publication_trust_anchor_binding(
    connection: &Connection,
    checkpoint_seq: u64,
) -> Result<Option<CheckpointPublicationTrustAnchorBinding>, EvidenceExportError> {
    let checkpoint_seq = i64::try_from(checkpoint_seq).map_err(|_| {
        EvidenceExportError::ReceiptStore(ReceiptStoreError::Conflict(
            "checkpoint_seq exceeds SQLite INTEGER range".to_string(),
        ))
    })?;
    let binding_json = connection
        .query_row(
            r#"
            SELECT binding_json
            FROM checkpoint_publication_trust_anchor_bindings
            WHERE checkpoint_seq = ?1
            "#,
            params![checkpoint_seq],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    binding_json
        .map(|value| {
            chio_core::canonical::UntrustedJsonText::from_wire(value.as_bytes(), 64 * 1024 * 1024)
                .and_then(|input| input.decode_signed::<CheckpointPublicationTrustAnchorBinding>())
        })
        .transpose()
        .map_err(EvidenceExportError::from)
}

fn publication_core_matches(
    publication: &CheckpointPublication,
    persisted: &PersistedCheckpointPublicationCore,
) -> bool {
    publication.schema == persisted.publication_schema
        && publication.merkle_root.to_hex() == persisted.merkle_root
        && publication.published_at == persisted.published_at
        && publication.signer.to_hex() == persisted.kernel_key
        && publication.log_tree_size == persisted.log_tree_size
        && publication.entry_start_seq == persisted.entry_start_seq
        && publication.entry_end_seq == persisted.entry_end_seq
        && publication.previous_checkpoint_sha256 == persisted.previous_checkpoint_sha256
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
pub(crate) mod tests {

    use std::path::Path;
    use std::sync::{Arc, OnceLock};

    use chio_core::capability::{
        attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    };
    use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeySet, Keypair, RoleSigner};
    use chio_core::receipt::{
        body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
        lineage::ChildRequestReceipt, lineage::ChildRequestReceiptBody,
    };
    use chio_core::session::{OperationKind, OperationTerminalState, RequestId, SessionId};
    use chio_kernel::checkpoint::build_checkpoint_with_previous;
    use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
    use chio_kernel::{build_checkpoint, ReceiptStore};
    use chio_kernel_core::evidence_verify::checkpoint_chain_leaf_hash;
    use chio_kernel_core::evidence_verify::{
        validate_checkpoint_transparency, verify_checkpoint_signature, CheckpointSigner,
    };

    use crate::receipt_store::BackgroundCheckpointSigner;
    use chio_test_support::ctx::TestUnwrap;

    use super::*;

    #[path = "retained_tests.rs"]
    mod retained_tests;

    #[path = "snapshot_tests.rs"]
    mod snapshot_tests;

    use chio_test_support::temp_sqlite_path;

    /// The pinned `Receipt` key every evidence fixture receipt is signed by.
    pub(crate) fn evidence_receipt_keypair() -> Keypair {
        Keypair::from_seed(&[0x42; 32])
    }

    /// The pinned `Checkpoint` key. It is never a `Receipt` key.
    pub(crate) fn evidence_checkpoint_keypair() -> Keypair {
        Keypair::from_seed(&[0x43; 32])
    }

    /// The pinned `Capability` issuer for lineage snapshots.
    pub(crate) fn evidence_issuer_keypair() -> Keypair {
        Keypair::from_seed(&[0x44; 32])
    }

    pub(crate) fn evidence_capability_signer() -> RoleSigner {
        RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(evidence_issuer_keypair()),
        )
    }

    /// Sign checkpoints under the pinned `Checkpoint` key.
    pub(crate) fn evidence_checkpoint_signer() -> CheckpointSigner<'static> {
        static SIGNER: OnceLock<RoleSigner> = OnceLock::new();
        let signer = SIGNER.get_or_init(|| {
            RoleSigner::new(
                AuthorityRole::Checkpoint,
                Arc::new(evidence_checkpoint_keypair()),
            )
        });
        CheckpointSigner::new(signer).test_unwrap("checkpoint role signer")
    }

    /// The background writer's signer under the pinned `Checkpoint` key.
    pub(crate) fn evidence_background_signer(max_batch: u64) -> BackgroundCheckpointSigner {
        BackgroundCheckpointSigner {
            signer: Arc::new(RoleSigner::new(
                AuthorityRole::Checkpoint,
                Arc::new(evidence_checkpoint_keypair()),
            )),
            max_batch,
        }
    }

    pub(crate) fn evidence_receipt_trust() -> ReceiptTrustSource {
        let key = evidence_receipt_keypair().public_key();
        let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, key.clone())])
            .test_unwrap("receipt pins");
        ReceiptTrustSource::fixed(TrustedKernelKeys::new([key], &pins).test_unwrap("receipt trust"))
    }

    pub(crate) fn evidence_checkpoint_keys() -> Arc<DisjointRoleKeys> {
        Arc::new(
            DisjointRoleKeys::from_pins([(
                AuthorityRole::Checkpoint,
                evidence_checkpoint_keypair().public_key(),
            )])
            .test_unwrap("checkpoint pins"),
        )
    }

    pub(crate) fn evidence_issuer_keys() -> Arc<DisjointRoleKeys> {
        Arc::new(
            DisjointRoleKeys::from_pins([(
                AuthorityRole::Capability,
                evidence_issuer_keypair().public_key(),
            )])
            .test_unwrap("issuer pins"),
        )
    }

    /// The fixture receipt trust with its checkpoint pins, for opening a store.
    pub(crate) fn evidence_store_trust() -> crate::ReceiptStoreTrust {
        crate::ReceiptStoreTrust::new(evidence_receipt_trust())
            .with_checkpoint_signer_keys(evidence_checkpoint_keys())
    }

    /// Pin the fixture issuer keys on a store opened under
    /// [`evidence_store_trust`].
    pub(crate) fn with_evidence_keys(store: SqliteReceiptStore) -> SqliteReceiptStore {
        store.with_export_signer_keys(evidence_issuer_keys())
    }

    /// A receipt store under the fixture receipt, checkpoint and issuer pins.
    pub(crate) fn open_evidence_store(path: impl AsRef<Path>) -> SqliteReceiptStore {
        with_evidence_keys(
            SqliteReceiptStore::open(path, evidence_store_trust())
                .test_unwrap("open receipt store"),
        )
    }

    /// A capability for `subject`, signed by the pinned issuer. With a
    /// parent, `subject` delegates to itself under the `Subject` role.
    pub(crate) fn capability_with_id(
        id: &str,
        subject: &Keypair,
        parent_capability_id: Option<&str>,
    ) -> CapabilityToken {
        let scope = ChioScope {
            grants: vec![ToolGrant {
                server_id: "shell".to_string(),
                tool_name: "bash".to_string(),
                // A delegated token's own scope must authorize delegation.
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        };
        let body = |delegation_chain| CapabilityTokenBody {
            id: id.to_string(),
            issuer: evidence_issuer_keypair().public_key().id(),
            subject: subject.public_key().id(),
            scope: scope.clone(),
            issued_at: 100,
            expires_at: 10_000,
            delegation_chain,
            aggregate_invocation_budget: None,
        };
        let Some(parent) = parent_capability_id else {
            return CapabilityToken::sign(body(Vec::new()), &evidence_capability_signer())
                .test_unwrap("sign capability");
        };
        let link = DelegationLink::sign(
            DelegationLinkBody {
                capability_id: parent.to_string(),
                delegator: subject.public_key().id(),
                delegatee: subject.public_key().id(),
                attenuations: Vec::new(),
                timestamp: 100,
                scope_hash: scope_hash(&scope).test_unwrap("scope hash"),
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(subject.clone())),
        )
        .test_unwrap("sign delegation link");
        CapabilityToken::sign_with_keys(
            body(vec![link]),
            KeySet::from_untrusted_keys([subject.public_key()]).test_unwrap("delegator keys"),
            &evidence_capability_signer(),
        )
        .test_unwrap("sign capability")
    }

    fn receipt_with_ts(id: &str, capability_id: &str, timestamp: u64) -> ChioReceipt {
        receipt_with_ts_and_tenant(id, capability_id, timestamp, None)
    }

    pub(crate) fn receipt_with_ts_and_tenant(
        id: &str,
        capability_id: &str,
        timestamp: u64,
        tenant_id: Option<&str>,
    ) -> ChioReceipt {
        let keypair = evidence_receipt_keypair();
        ChioReceipt::sign(
            ChioReceiptBody {
                id: id.to_string(),
                timestamp,
                capability_id: capability_id.to_string(),
                tool_server: "shell".to_string(),
                tool_name: "bash".to_string(),
                action: ToolCallAction::from_parameters(
                    serde_json::json!({"cmd":"echo hi", "receipt": id}),
                )
                .expect("action"),
                decision: Some(Decision::Allow),
                receipt_kind: Default::default(),
                boundary_class: Default::default(),
                observation_outcome: None,
                tool_origin: Default::default(),
                redaction_mode: Default::default(),
                actor_chain: Vec::new(),
                content_hash: format!("content-{id}"),
                policy_hash: "policy-1".to_string(),
                evidence: Vec::new(),
                metadata: None,
                trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                tenant_id: tenant_id.map(ToOwned::to_owned),
                signer: keypair.public_key().id(),
                subject: None,
            },
            &RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair)),
        )
        .expect("sign receipt")
    }

    fn child_receipt_with_ts(id: &str, timestamp: u64) -> ChildRequestReceipt {
        child_receipt_with_ts_and_key(id, timestamp, &evidence_receipt_keypair())
    }

    pub(crate) fn child_receipt_with_ts_and_key(
        id: &str,
        timestamp: u64,
        keypair: &Keypair,
    ) -> ChildRequestReceipt {
        ChildRequestReceipt::sign(
            ChildRequestReceiptBody {
                id: id.to_string(),
                timestamp,
                session_id: SessionId::new("sess-evidence"),
                parent_request_id: RequestId::new("parent-evidence"),
                request_id: RequestId::new(format!("request-{id}")),
                operation_kind: OperationKind::CreateMessage,
                terminal_state: OperationTerminalState::Completed,
                outcome_hash: format!("outcome-{id}"),
                policy_hash: "policy-evidence".to_string(),
                metadata: None,
                kernel_key: keypair.public_key(),
            },
            keypair,
        )
        .expect("sign child receipt")
    }

    #[test]
    fn builds_bundle_with_receipts_lineage_and_proofs() {
        let (_path_dir, path) = temp_sqlite_path("evidence-export");
        let store = open_evidence_store(&path);
        let subject = Keypair::generate();
        let root = capability_with_id("cap-root", &subject, None);
        let child = capability_with_id("cap-child", &subject, Some("cap-root"));

        store.record_capability_snapshot(&root, None).unwrap();
        store
            .record_capability_snapshot(&child, Some("cap-root"))
            .unwrap();

        let seq1 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-1", "cap-child", 100))
            .unwrap();
        let seq2 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-2", "cap-child", 101))
            .unwrap();
        store
            .append_child_receipt(&child_receipt_with_ts("child-1", 100))
            .unwrap();

        let canonical = store.receipts_canonical_bytes_range(seq1, seq2).unwrap();
        let checkpoint = build_checkpoint(
            1,
            seq1,
            seq2,
            &canonical
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect::<Vec<_>>(),
            evidence_checkpoint_signer(),
        )
        .unwrap();
        store.store_checkpoint(&checkpoint).unwrap();

        let bundle = store
            .build_evidence_export_bundle(&EvidenceExportQuery::admin_all())
            .unwrap();

        assert_eq!(bundle.tool_receipts.len(), 2);
        assert_eq!(bundle.child_receipts.len(), 1);
        assert_eq!(
            bundle.child_receipt_scope,
            EvidenceChildReceiptScope::FullQueryWindow
        );
        assert_eq!(bundle.checkpoints.len(), 1);
        assert_eq!(bundle.inclusion_proofs.len(), 2);
        assert!(bundle.uncheckpointed_receipts.is_empty());
        assert_eq!(bundle.capability_lineage.len(), 2);
        assert!(bundle
            .capability_lineage
            .iter()
            .all(|snapshot| snapshot.signed_capability.is_some()));
        assert!(bundle
            .retention
            .live_db_size_bytes
            .is_some_and(|size| size > 0));

        let transparency = validate_checkpoint_transparency(
            &bundle.checkpoints,
            evidence_checkpoint_keys().as_ref(),
        )
        .unwrap();
        assert_eq!(transparency.publications.len(), 1);
        assert!(transparency.witnesses.is_empty());
        assert!(transparency.equivocations.is_empty());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn scoped_export_includes_checkpoint_prefix_to_genesis() {
        let (_path_dir, path) = temp_sqlite_path("evidence-export-checkpoint-prefix");
        let store = open_evidence_store(&path);

        let seq1 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-1", "cap-1", 100))
            .unwrap();
        let seq2 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-2", "cap-1", 101))
            .unwrap();
        let seq3 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-3", "cap-1", 102))
            .unwrap();
        let seq4 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-4", "cap-1", 103))
            .unwrap();

        let first_bytes = store.receipts_canonical_bytes_range(seq1, seq2).unwrap();
        let first = build_checkpoint(
            1,
            seq1,
            seq2,
            &first_bytes
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect::<Vec<_>>(),
            evidence_checkpoint_signer(),
        )
        .unwrap();
        store.store_checkpoint(&first).unwrap();

        let second_bytes = store.receipts_canonical_bytes_range(seq3, seq4).unwrap();
        let second = build_checkpoint_with_previous(
            2,
            seq3,
            seq4,
            &second_bytes
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect::<Vec<_>>(),
            evidence_checkpoint_signer(),
            Some(
                &verify_checkpoint_signature(&first, evidence_checkpoint_keys().as_ref())
                    .test_unwrap("verified predecessor"),
            ),
            &[checkpoint_chain_leaf_hash(&first.body).unwrap()],
        )
        .unwrap();
        store.store_checkpoint(&second).unwrap();

        let mut query = EvidenceExportQuery::admin_all();
        query.since = Some(102);
        let (bundle, transparency) = store
            .build_evidence_export_bundle_with_transparency(&query)
            .unwrap();

        assert_eq!(bundle.tool_receipts.len(), 2);
        assert_eq!(
            bundle
                .checkpoints
                .iter()
                .map(|checkpoint| checkpoint.body.checkpoint_seq)
                .collect::<Vec<_>>(),
            vec![1, 2],
            "a scoped export must carry the predecessor prefix to checkpoint 1"
        );
        assert_eq!(transparency.publications.len(), 2);
        assert_eq!(transparency.witnesses.len(), 1);
        assert!(transparency.equivocations.is_empty());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn scoped_export_skips_archived_checkpoint_batches_without_selected_receipts() {
        let (_path_dir, path) = temp_sqlite_path("evidence-export-archived-prefix");
        let (_archive_dir, archive) = temp_sqlite_path("evidence-export-archived-prefix-archive");
        let store = open_evidence_store(&path);

        let seq1 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-1", "cap-1", 100))
            .unwrap();
        let seq2 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-2", "cap-1", 101))
            .unwrap();
        let seq3 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-3", "cap-1", 102))
            .unwrap();
        let seq4 = store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-4", "cap-1", 103))
            .unwrap();

        let first_bytes = store.receipts_canonical_bytes_range(seq1, seq2).unwrap();
        let first = build_checkpoint(
            1,
            seq1,
            seq2,
            &first_bytes
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect::<Vec<_>>(),
            evidence_checkpoint_signer(),
        )
        .unwrap();
        store.store_checkpoint(&first).unwrap();

        let second_bytes = store.receipts_canonical_bytes_range(seq3, seq4).unwrap();
        let second = build_checkpoint_with_previous(
            2,
            seq3,
            seq4,
            &second_bytes
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect::<Vec<_>>(),
            evidence_checkpoint_signer(),
            Some(
                &verify_checkpoint_signature(&first, evidence_checkpoint_keys().as_ref())
                    .test_unwrap("verified predecessor"),
            ),
            &[checkpoint_chain_leaf_hash(&first.body).unwrap()],
        )
        .unwrap();
        store.store_checkpoint(&second).unwrap();

        let archived = store
            .archive_receipts_before(102, archive.to_str().unwrap())
            .unwrap();
        assert_eq!(archived, 2);

        let mut query = EvidenceExportQuery::admin_all();
        query.since = Some(102);
        let bundle = store.build_evidence_export_bundle(&query).unwrap();

        assert_eq!(bundle.checkpoints.len(), 2);
        assert_eq!(bundle.inclusion_proofs.len(), 2);
        assert!(bundle.uncheckpointed_receipts.is_empty());
        assert!(bundle
            .inclusion_proofs
            .iter()
            .all(|proof| proof.checkpoint_seq == 2));

        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(archive);
    }

    #[test]
    fn evidence_export_requires_explicit_receipt_read_boundary() {
        let (_path_dir, path) = temp_sqlite_path("evidence-export-read-boundary");
        let store = open_evidence_store(&path);
        store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-1", "cap-1", 100))
            .unwrap();

        let error = store
            .build_evidence_export_bundle(&EvidenceExportQuery::default())
            .expect_err("missing read boundary must fail closed");
        assert!(error.to_string().contains("receipt read boundary"));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn tenant_scoped_evidence_export_cannot_see_other_tenants() {
        let (_path_dir, path) = temp_sqlite_path("evidence-export-tenant");
        let store = open_evidence_store(&path);
        store
            .append_chio_receipt_returning_seq(&receipt_with_ts_and_tenant(
                "rcpt-a",
                "cap-a",
                100,
                Some("tenant-a"),
            ))
            .unwrap();
        store
            .append_chio_receipt_returning_seq(&receipt_with_ts_and_tenant(
                "rcpt-b",
                "cap-b",
                100,
                Some("tenant-b"),
            ))
            .unwrap();

        let bundle = store
            .build_evidence_export_bundle(&EvidenceExportQuery::tenant_scoped("tenant-a"))
            .unwrap();

        assert_eq!(bundle.query.tenant.as_deref(), Some("tenant-a"));
        assert_eq!(bundle.tool_receipts.len(), 1);
        assert_eq!(
            bundle.tool_receipts[0].receipt.tenant_id.as_deref(),
            Some("tenant-a")
        );
        assert_eq!(bundle.retention.live_db_size_bytes, None);
        assert_eq!(bundle.retention.oldest_live_receipt_timestamp, Some(100));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn tenant_scoped_evidence_export_omits_child_receipts_without_tenant_join() {
        let (_path_dir, path) = temp_sqlite_path("evidence-export-tenant-child");
        let store = open_evidence_store(&path);
        store
            .append_chio_receipt_returning_seq(&receipt_with_ts_and_tenant(
                "rcpt-a",
                "cap-a",
                100,
                Some("tenant-a"),
            ))
            .unwrap();
        store
            .append_chio_receipt_returning_seq(&receipt_with_ts_and_tenant(
                "rcpt-b",
                "cap-b",
                100,
                Some("tenant-b"),
            ))
            .unwrap();
        store
            .append_child_receipt(&child_receipt_with_ts("child-tenant-unknown", 100))
            .unwrap();

        let bundle = store
            .build_evidence_export_bundle(&EvidenceExportQuery::tenant_scoped("tenant-a"))
            .unwrap();

        assert_eq!(
            bundle.child_receipt_scope,
            EvidenceChildReceiptScope::OmittedNoJoinPath
        );
        assert!(bundle.child_receipts.is_empty());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn omits_child_receipts_for_capability_scoped_export_without_time_window() {
        let (_path_dir, path) = temp_sqlite_path("evidence-export-scope");
        let store = open_evidence_store(&path);
        let subject = Keypair::generate();
        let capability = capability_with_id("cap-scoped", &subject, None);
        store.record_capability_snapshot(&capability, None).unwrap();
        store
            .append_chio_receipt_returning_seq(&receipt_with_ts("rcpt-1", "cap-scoped", 100))
            .unwrap();
        store
            .append_child_receipt(&child_receipt_with_ts("child-1", 100))
            .unwrap();

        let bundle = store
            .build_evidence_export_bundle(&EvidenceExportQuery {
                capability_id: Some("cap-scoped".to_string()),
                ..EvidenceExportQuery::admin_all()
            })
            .unwrap();

        assert_eq!(
            bundle.child_receipt_scope,
            EvidenceChildReceiptScope::OmittedNoJoinPath
        );
        assert!(bundle.child_receipts.is_empty());

        let _ = std::fs::remove_file(path);
    }
    #[test]
    fn evidence_retained_export_includes_archived_receipts_and_their_proofs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("live.db");
        let archive = directory.path().join("archive.db");
        let store = open_evidence_store(&path);
        let receipt = receipt_with_ts("archive-evidence", "cap-1", 100);
        let seq = store.append_chio_receipt_returning_seq(&receipt).unwrap();
        let bytes = store.receipts_canonical_bytes_range(seq, seq).unwrap();
        let checkpoint = build_checkpoint(
            1,
            seq,
            seq,
            &bytes
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect::<Vec<_>>(),
            evidence_checkpoint_signer(),
        )
        .unwrap();
        store.store_checkpoint(&checkpoint).unwrap();
        assert_eq!(
            store
                .archive_receipts_before(101, archive.to_str().unwrap())
                .unwrap(),
            1
        );
        let bundle = store
            .build_evidence_export_bundle(&EvidenceExportQuery::admin_all())
            .unwrap();
        assert_eq!(
            bundle.tool_receipts.len(),
            1,
            "archiving cannot hide evidence from export"
        );
        assert_eq!(bundle.tool_receipts[0].receipt.id, receipt.id);
        assert_eq!(bundle.inclusion_proofs.len(), 1);
        assert!(bundle.uncheckpointed_receipts.is_empty());
        assert_eq!(bundle.checkpoints[0].body.checkpoint_seq, 1);
    }
}
