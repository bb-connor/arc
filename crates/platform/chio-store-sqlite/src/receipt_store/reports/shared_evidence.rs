// Shared evidence reference report query.

use super::*;

// The local kernel enrollment applies only to local receipts. The federated
// reader owns remote share validation. A lookup error cannot prove a local anchor.
fn cached_share(
    connection: &Connection,
    capability_keys: &dyn chio_core::crypto::RoleKeyResolver,
    cache: &mut BTreeMap<String, Option<FederatedEvidenceShareSummary>>,
    capability_id: &str,
) -> Result<Option<FederatedEvidenceShareSummary>, ReceiptStoreError> {
    if let Some(cached) = cache.get(capability_id) {
        return Ok(cached.clone());
    }
    let loaded = SqliteReceiptStore::get_federated_share_for_capability_on_connection(
        connection,
        capability_id,
        capability_keys,
    )?
    .map(|(share, _)| share);
    cache.insert(capability_id.to_owned(), loaded.clone());
    Ok(loaded)
}

impl SqliteReceiptStore {
    pub fn query_shared_evidence_report(
        &self,
        query: &SharedEvidenceQuery,
    ) -> Result<SharedEvidenceReferenceReport, ReceiptStoreError> {
        require_admin_receipt_read_context(query.read_context.as_ref(), "shared evidence report")?;
        let limit = query.limit_or_default();
        let capability_id = query.capability_id.as_deref();
        let tool_server = query.tool_server.as_deref();
        let tool_name = query.tool_name.as_deref();
        let since = query
            .since
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let until = query
            .until
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let agent_subject = query.agent_subject.as_deref();
        let issuer = query.issuer.as_deref();
        let partner = query.partner.as_deref();

        let trusted = self.trusted_kernel_keys()?;
        let capability_keys = self.capability_issuer_keys()?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let mut statement = transaction.prepare(&format!(
            r#"
            SELECT r.seq, r.raw_json, {REPORT_COLUMNS}
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            WHERE r.kernel_key_id IN (SELECT value FROM json_each(?7))
              AND (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
            ORDER BY r.seq ASC
            "#,
        ))?;
        let mut rows = statement.query(params![
            capability_id,
            tool_server,
            tool_name,
            since,
            until,
            agent_subject,
            trusted.id_json_array(),
        ])?;
        let mut share_cache = BTreeMap::<String, Option<FederatedEvidenceShareSummary>>::new();
        let mut references = BTreeMap::<(String, String), SharedEvidenceReferenceRow>::new();
        let mut matched_local_receipts = BTreeSet::<String>::new();

        while let Some(row) = rows.next()? {
            let receipt = verified_report_receipt(row, &trusted)?;
            let timestamp = receipt.timestamp;
            let decision = receipt_decision_kind(&receipt);
            let chain = Self::get_combined_delegation_chain_on_connection(
                &transaction,
                &receipt.capability_id,
                &*capability_keys,
            )?;
            if chain.is_empty() {
                continue;
            }

            let mut matched_this_receipt = false;
            for (index, snapshot) in chain.iter().enumerate() {
                let Some(share) = cached_share(
                    &transaction,
                    &*capability_keys,
                    &mut share_cache,
                    &snapshot.capability_id,
                )?
                else {
                    continue;
                };
                if issuer.is_some_and(|expected| share.issuer != expected) {
                    continue;
                }
                if partner.is_some_and(|expected| share.partner != expected) {
                    continue;
                }

                let mut local_anchor_capability_id = None;
                for candidate in chain.iter().skip(index + 1) {
                    if cached_share(
                        &transaction,
                        &*capability_keys,
                        &mut share_cache,
                        &candidate.capability_id,
                    )?
                    .is_none()
                    {
                        local_anchor_capability_id = Some(candidate.capability_id.clone());
                        break;
                    }
                }

                let key = (share.share_id.clone(), snapshot.capability_id.clone());
                let entry = references
                    .entry(key)
                    .or_insert_with(|| SharedEvidenceReferenceRow {
                        share: share.clone(),
                        capability_id: snapshot.capability_id.clone(),
                        subject_key: snapshot.subject_key.clone(),
                        issuer_key: snapshot.issuer_key.clone(),
                        delegation_depth: snapshot.delegation_depth,
                        parent_capability_id: snapshot.parent_capability_id.clone(),
                        local_anchor_capability_id: local_anchor_capability_id.clone(),
                        matched_local_receipts: 0,
                        allow_count: 0,
                        deny_count: 0,
                        cancelled_count: 0,
                        incomplete_count: 0,
                        first_seen: Some(timestamp),
                        last_seen: Some(timestamp),
                    });

                entry.local_anchor_capability_id = entry
                    .local_anchor_capability_id
                    .clone()
                    .or(local_anchor_capability_id);
                entry.matched_local_receipts =
                    entry.matched_local_receipts.checked_add(1).ok_or_else(|| {
                        ReceiptStoreError::Conflict("shared evidence count overflow".into())
                    })?;
                entry.first_seen = Some(
                    entry
                        .first_seen
                        .map_or(timestamp, |value| value.min(timestamp)),
                );
                entry.last_seen = Some(
                    entry
                        .last_seen
                        .map_or(timestamp, |value| value.max(timestamp)),
                );
                match decision {
                    "allow" => {
                        entry.allow_count = entry.allow_count.checked_add(1).ok_or_else(|| {
                            ReceiptStoreError::Conflict("shared evidence count overflow".into())
                        })?
                    }
                    "deny" => {
                        entry.deny_count = entry.deny_count.checked_add(1).ok_or_else(|| {
                            ReceiptStoreError::Conflict("shared evidence count overflow".into())
                        })?
                    }
                    "cancelled" => {
                        entry.cancelled_count =
                            entry.cancelled_count.checked_add(1).ok_or_else(|| {
                                ReceiptStoreError::Conflict("shared evidence count overflow".into())
                            })?
                    }
                    _ => {
                        entry.incomplete_count =
                            entry.incomplete_count.checked_add(1).ok_or_else(|| {
                                ReceiptStoreError::Conflict("shared evidence count overflow".into())
                            })?
                    }
                }
                matched_this_receipt = true;
            }

            if matched_this_receipt {
                matched_local_receipts.insert(receipt.id);
            }
        }

        drop(rows);
        drop(statement);
        transaction.commit()?;

        let mut returned_references = references.into_values().collect::<Vec<_>>();
        returned_references.sort_by(|left, right| {
            right
                .matched_local_receipts
                .cmp(&left.matched_local_receipts)
                .then_with(|| right.last_seen.cmp(&left.last_seen))
                .then_with(|| right.share.imported_at.cmp(&left.share.imported_at))
                .then_with(|| left.share.share_id.cmp(&right.share.share_id))
                .then_with(|| left.capability_id.cmp(&right.capability_id))
        });

        let mut distinct_shares = BTreeMap::<String, FederatedEvidenceShareSummary>::new();
        let mut distinct_remote_subjects = BTreeSet::<String>::new();
        for reference in &returned_references {
            distinct_shares
                .entry(reference.share.share_id.clone())
                .or_insert_with(|| reference.share.clone());
            distinct_remote_subjects.insert(reference.subject_key.clone());
        }

        let matching_references = crate::integer::count(returned_references.len());
        let truncated = returned_references.len() > limit;
        if truncated {
            returned_references.truncate(limit);
        }

        Ok(SharedEvidenceReferenceReport {
            summary: SharedEvidenceReferenceSummary {
                matching_shares: crate::integer::count(distinct_shares.len()),
                matching_references,
                matching_local_receipts: crate::integer::count(matched_local_receipts.len()),
                remote_tool_receipts: distinct_shares
                    .values()
                    .map(|share| share.tool_receipts)
                    .sum(),
                remote_lineage_records: distinct_shares
                    .values()
                    .map(|share| share.capability_lineage)
                    .sum(),
                distinct_remote_subjects: crate::integer::count(distinct_remote_subjects.len()),
                proof_required_shares: crate::integer::count(
                    distinct_shares
                        .values()
                        .filter(|share| share.require_proofs)
                        .count(),
                ),
                truncated,
            },
            references: returned_references,
        })
    }
}
