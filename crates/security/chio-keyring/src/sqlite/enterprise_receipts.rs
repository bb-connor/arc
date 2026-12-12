use super::*;

pub(super) fn insert_enterprise_receipt(
    connection: &Connection,
    receipt: &SignedKeyEnterpriseReceipt,
) -> Result<()> {
    receipt.body.validate()?;
    connection.execute(
        "INSERT INTO key_enterprise_receipts (receipt_id, transaction_id, event_id, event_sequence, stage, canonical_envelope) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            receipt.body.receipt_id,
            receipt.body.transaction_id,
            receipt.body.event_id.as_str(),
            to_i64(receipt.body.event_sequence)?,
            receipt.body.stage.as_str(),
            receipt.canonical_bytes()?,
        ],
    )?;
    Ok(())
}

pub(super) fn latest_enterprise_receipt_lineage(
    connection: &Connection,
    event_sequence: u64,
) -> Result<Vec<String>> {
    if event_sequence == 0 {
        return Ok(Vec::new());
    }
    let previous_sequence = event_sequence
        .checked_sub(1)
        .ok_or(KeyringError::NumericRange)?;
    let receipt_id = connection
        .query_row(
            "SELECT receipt_id FROM key_enterprise_receipts WHERE event_sequence = ?1 ORDER BY CASE stage WHEN 'active' THEN 1 ELSE 0 END DESC LIMIT 1",
            [to_i64(previous_sequence)?],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .ok_or(KeyringError::StateInvariant(
            "new key event is missing its source receipt lineage",
        ))?;
    Ok(vec![receipt_id])
}

pub(super) fn enterprise_receipt_for_event_stage(
    connection: &Connection,
    event_id: &EventId,
    stage: KeyEnterpriseReceiptStage,
) -> Result<Option<SignedKeyEnterpriseReceipt>> {
    let record = connection
        .query_row(
            "SELECT receipt_id, transaction_id, event_id, event_sequence, stage, CASE WHEN length(canonical_envelope) <= 1048576 THEN canonical_envelope END FROM key_enterprise_receipts WHERE event_id = ?1 AND stage = ?2",
            params![event_id.as_str(), stage.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                ))
            },
        )
        .optional()?;
    record.map(parse_enterprise_receipt_record).transpose()
}

pub(super) fn enterprise_receipt_by_id(
    connection: &Connection,
    receipt_id: &str,
) -> Result<Option<SignedKeyEnterpriseReceipt>> {
    let record = connection
        .query_row(
            "SELECT receipt_id, transaction_id, event_id, event_sequence, stage, CASE WHEN length(canonical_envelope) <= 1048576 THEN canonical_envelope END FROM key_enterprise_receipts WHERE receipt_id = ?1",
            [receipt_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                ))
            },
        )
        .optional()?;
    record.map(parse_enterprise_receipt_record).transpose()
}

pub(super) fn load_enterprise_receipts_from(
    connection: &Connection,
) -> Result<Vec<SignedKeyEnterpriseReceipt>> {
    let mut statement = connection.prepare(
        "SELECT receipt_id, transaction_id, event_id, event_sequence, stage, CASE WHEN length(canonical_envelope) <= 1048576 THEN canonical_envelope END FROM key_enterprise_receipts ORDER BY event_sequence, CASE stage WHEN 'pending' THEN 0 ELSE 1 END",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<Vec<u8>>>(5)?,
        ))
    })?;
    let mut records = Vec::new();
    for row in rows {
        records.push(row?);
    }
    drop(statement);
    records
        .into_iter()
        .map(parse_enterprise_receipt_record)
        .collect()
}

fn parse_enterprise_receipt_record(
    (receipt_id, transaction_id, event_id, event_sequence, stage, canonical): (
        String,
        String,
        String,
        i64,
        String,
        Option<Vec<u8>>,
    ),
) -> Result<SignedKeyEnterpriseReceipt> {
    let canonical = canonical.ok_or(KeyringError::StateInvariant(
        "stored key enterprise receipt exceeds canonical byte limit",
    ))?;
    let receipt = SignedKeyEnterpriseReceipt::from_canonical_bytes(&canonical)?;
    if receipt.body.receipt_id != receipt_id
        || receipt.body.transaction_id != transaction_id
        || receipt.body.event_id.as_str() != event_id
        || to_i64(receipt.body.event_sequence)? != event_sequence
        || receipt.body.stage.as_str() != stage
    {
        return Err(KeyringError::StateInvariant(
            "stored key enterprise receipt metadata is inconsistent",
        ));
    }
    Ok(receipt)
}

pub(super) fn validate_enterprise_receipts(
    policy: &KeyLogPolicy,
    events: &[SignedKeyLogEvent],
    checkpoints: &[StoredCheckpoint],
    activation_commits: &[SignedKeyActivationCommit],
    receipts: &[SignedKeyEnterpriseReceipt],
) -> Result<()> {
    let expected_count = events
        .len()
        .checked_add(activation_commits.len())
        .ok_or(KeyringError::NumericRange)?;
    if checkpoints.len() != events.len() || receipts.len() != expected_count {
        return Err(KeyringError::StateInvariant(
            "key enterprise receipt journal does not cover durable history",
        ));
    }
    for receipt in receipts {
        receipt.verify_operator(&policy.operator_key)?;
    }
    let mut previous_receipt_id: Option<String> = None;
    for (event, stored) in events.iter().zip(checkpoints) {
        let pending = receipts
            .iter()
            .find(|receipt| {
                receipt.body.event_id == event.body.event_id
                    && receipt.body.stage == KeyEnterpriseReceiptStage::Pending
            })
            .ok_or(KeyringError::StateInvariant(
                "key event is missing its pending enterprise receipt",
            ))?;
        let expected_pending_lineage = previous_receipt_id.iter().cloned().collect::<Vec<_>>();
        if pending.body.source_receipt_ids != expected_pending_lineage {
            return Err(KeyringError::StateInvariant(
                "pending key receipt source lineage is inconsistent",
            ));
        }
        pending.verify_against(event, &stored.checkpoint, policy, None)?;
        let activation = activation_commits
            .iter()
            .find(|activation| activation.body.event_id == event.body.event_id);
        if let Some(activation) = activation {
            let active = receipts
                .iter()
                .find(|receipt| {
                    receipt.body.event_id == event.body.event_id
                        && receipt.body.stage == KeyEnterpriseReceiptStage::Active
                })
                .ok_or(KeyringError::StateInvariant(
                    "activated key event is missing its enterprise receipt",
                ))?;
            if active.body.source_receipt_ids != [pending.body.receipt_id.clone()] {
                return Err(KeyringError::StateInvariant(
                    "active key receipt source lineage is inconsistent",
                ));
            }
            active.verify_against(event, &stored.checkpoint, policy, Some(activation))?;
            previous_receipt_id = Some(active.body.receipt_id.clone());
        } else {
            previous_receipt_id = Some(pending.body.receipt_id.clone());
        }
    }
    Ok(())
}
