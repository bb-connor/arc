use super::*;
use chio_core::crypto::{AuthorityRole, PublicKey, RoleKeyResolver};
use chio_kernel::receipt_store::ReceiptTrustError;

fn same_key(left: &PublicKey, right: &PublicKey) -> bool {
    left.id() == right.id() && left.as_bytes() == right.as_bytes()
}

fn unverified(receipt_id: &str) -> ReceiptStoreError {
    ReceiptStoreError::ReceiptTrust(ReceiptTrustError::UnverifiedReceiptInSignedArtifact {
        receipt_id: receipt_id.to_owned(),
    })
}

// A source sequence is present only if the kind, identity and raw bytes
// matched the selected projection in the same statement.
struct ClaimRow<'a> {
    receipt_id: &'a str,
    receipt_kind: &'a str,
    raw_json: &'a str,
    source_seq: i64,
    tool_seq: Option<i64>,
    child_seq: Option<i64>,
    indexed_signer: Option<&'a str>,
}

enum ClaimSource<'a> {
    Tool(&'a str),
    Child,
}

impl<'a> ClaimRow<'a> {
    fn read(row: &'a rusqlite::Row<'_>) -> Result<Self, ReceiptStoreError> {
        // Keep the claim's own ID on every refusal. A non-text ID has no
        // reportable value, and the untrusted body cannot supply a substitute.
        let receipt_id = row.get_ref(1)?.as_str().map_err(|_| unverified(""))?;
        let refused = || unverified(receipt_id);
        Ok(Self {
            receipt_id,
            receipt_kind: row.get_ref(2)?.as_str().map_err(|_| refused())?,
            raw_json: row.get_ref(3)?.as_str().map_err(|_| refused())?,
            source_seq: row.get(4).map_err(|_| refused())?,
            tool_seq: row.get(5).map_err(|_| refused())?,
            child_seq: row.get(6).map_err(|_| refused())?,
            indexed_signer: match row.get_ref(7)? {
                rusqlite::types::ValueRef::Null => None,
                value => Some(value.as_str().map_err(|_| refused())?),
            },
        })
    }

    fn source(&self) -> Result<ClaimSource<'a>, ReceiptStoreError> {
        let refused = || unverified(self.receipt_id);
        if self.source_seq <= 0 || self.receipt_id.trim().is_empty() {
            return Err(refused());
        }
        match (
            self.receipt_kind,
            self.tool_seq,
            self.child_seq,
            self.indexed_signer,
        ) {
            ("tool_receipt", Some(seq), None, Some(index)) if seq == self.source_seq => {
                Ok(ClaimSource::Tool(index))
            }
            ("child_receipt", None, Some(seq), None) if seq == self.source_seq => {
                Ok(ClaimSource::Child)
            }
            _ => Err(refused()),
        }
    }

    fn verified_leaf(
        &self,
        entry_seq: u64,
        trusted: &TrustedKernelKeys,
    ) -> Result<(Vec<u8>, PublicKey), ReceiptStoreError> {
        let refused = || unverified(self.receipt_id);
        match self.source()? {
            ClaimSource::Tool(index) => {
                let receipt = decode_indexed_chio_receipt(
                    self.raw_json,
                    "claim-log tool receipt",
                    Some(entry_seq),
                    self.receipt_id,
                    index,
                    trusted,
                )
                .map_err(|_| refused())?;
                let signer = trusted
                    .resolve(AuthorityRole::Receipt, &receipt.signer)
                    .filter(|key| key.id() == receipt.signer)
                    .ok_or_else(refused)?;
                let bytes =
                    chio_core::canonical::canonical_json_bytes(&receipt).map_err(|_| refused())?;
                Ok((bytes, signer))
            }
            ClaimSource::Child => {
                let receipt = decode_verified_child_receipt(
                    self.raw_json,
                    "claim-log child receipt",
                    Some(entry_seq),
                    trusted,
                )
                .map_err(|_| refused())?;
                // Child rows have no signer index. The decoder verifies both
                // the embedded key bytes and the signature under the Receipt pin.
                if receipt.id != self.receipt_id {
                    return Err(refused());
                }
                let signer = trusted
                    .resolve(AuthorityRole::Receipt, &receipt.kernel_key.id())
                    .filter(|key| same_key(key, &receipt.kernel_key))
                    .ok_or_else(refused)?;
                let bytes =
                    chio_core::canonical::canonical_json_bytes(&receipt).map_err(|_| refused())?;
                Ok((bytes, signer))
            }
        }
    }
}

// A standalone live or retained connection reads its main database. The
// retention writer must instead read only its existing archive attachment,
// inside its current transaction. No schema is supplied by the caller.
enum ClaimLog {
    Main,
    AttachedArchive,
}

impl ClaimLog {
    fn select_sql(self, autocommit: bool) -> Result<&'static str, ReceiptStoreError> {
        match self {
            Self::Main => Ok(MAIN_RANGE),
            Self::AttachedArchive if autocommit => Err(ReceiptStoreError::Conflict(
                "attached checkpoint range requires a retention transaction".into(),
            )),
            Self::AttachedArchive => Ok(ATTACHED_RANGE),
        }
    }
}

const MAIN_RANGE: &str = r#"
        SELECT e.entry_seq, e.receipt_id, e.receipt_kind, e.raw_json, e.source_seq,
               t.seq, c.seq, t.kernel_key_id
        FROM main.claim_receipt_log_entries AS e
        LEFT JOIN main.chio_tool_receipts AS t
          ON e.receipt_kind = 'tool_receipt' AND t.seq = e.source_seq
         AND t.receipt_id = e.receipt_id COLLATE BINARY
         AND t.raw_json = e.raw_json COLLATE BINARY
        LEFT JOIN main.chio_child_receipts AS c
          ON e.receipt_kind = 'child_receipt' AND c.seq = e.source_seq
         AND c.receipt_id = e.receipt_id COLLATE BINARY
         AND c.raw_json = e.raw_json COLLATE BINARY
        WHERE e.entry_seq >= ?1 AND e.entry_seq <= ?2
        ORDER BY e.entry_seq ASC
        "#;

const ATTACHED_RANGE: &str = r#"
        SELECT e.entry_seq, e.receipt_id, e.receipt_kind, e.raw_json, e.source_seq,
               t.seq, c.seq, t.kernel_key_id
        FROM archive.claim_receipt_log_entries AS e
        LEFT JOIN archive.chio_tool_receipts AS t
          ON e.receipt_kind = 'tool_receipt' AND t.seq = e.source_seq
         AND t.receipt_id = e.receipt_id COLLATE BINARY
         AND t.raw_json = e.raw_json COLLATE BINARY
        LEFT JOIN archive.chio_child_receipts AS c
          ON e.receipt_kind = 'child_receipt' AND c.seq = e.source_seq
         AND c.receipt_id = e.receipt_id COLLATE BINARY
         AND c.raw_json = e.raw_json COLLATE BINARY
        WHERE e.entry_seq >= ?1 AND e.entry_seq <= ?2
        ORDER BY e.entry_seq ASC
        "#;

pub(crate) fn load_claim_tree_canonical_bytes_range(
    connection: &Connection,
    start_entry_seq: u64,
    end_entry_seq: u64,
    trusted: &TrustedKernelKeys,
) -> Result<Vec<(u64, Vec<u8>)>, ReceiptStoreError> {
    load_verified_claim_tree_range(
        connection,
        start_entry_seq,
        end_entry_seq,
        trusted,
        ClaimLog::Main,
        "range",
        |_, _, _| Ok(()),
    )
}

/// Bind signer and Merkle bytes to the same verified row. A second SELECT
/// could observe a replacement signed by another kernel after signer checks.
pub(crate) fn load_checkpoint_claim_tree_canonical_bytes_range(
    connection: &Connection,
    checkpoint: &KernelCheckpoint,
    trusted: &TrustedKernelKeys,
) -> Result<Vec<(u64, Vec<u8>)>, ReceiptStoreError> {
    checkpoint_range(connection, checkpoint, trusted, ClaimLog::Main)
}

/// Verify a checkpoint against the fixed archive attachment without reopening
/// a path or observing a different snapshot from the retention writer.
pub(crate) fn load_attached_checkpoint_claim_tree_canonical_bytes_range(
    connection: &Connection,
    checkpoint: &KernelCheckpoint,
    trusted: &TrustedKernelKeys,
) -> Result<Vec<(u64, Vec<u8>)>, ReceiptStoreError> {
    checkpoint_range(connection, checkpoint, trusted, ClaimLog::AttachedArchive)
}

fn checkpoint_range(
    connection: &Connection,
    checkpoint: &KernelCheckpoint,
    trusted: &TrustedKernelKeys,
    log: ClaimLog,
) -> Result<Vec<(u64, Vec<u8>)>, ReceiptStoreError> {
    let mut range_signer: Option<PublicKey> = None;
    let rows = load_verified_claim_tree_range(
        connection,
        checkpoint.body.batch_start_seq,
        checkpoint.body.batch_end_seq,
        trusted,
        log,
        "checkpoint signer binding",
        |receipt_kind, entry_seq, key| {
            if let Some(expected_key) = range_signer.as_ref() {
                if !same_key(expected_key, key) {
                    return Err(ReceiptStoreError::Conflict(format!(
                        "checkpoint {} covers mixed receipt signer range: {receipt_kind} entry {entry_seq} uses kernel key {}, expected {}",
                        checkpoint.body.checkpoint_seq,
                        key.id(),
                        expected_key.id(),
                    )));
                }
            } else {
                range_signer = Some(key.clone());
            }
            Ok(())
        },
    )?;
    // This legacy equality still refuses separate Checkpoint and Receipt keys.
    // Replacing it requires the independently verified S-S4 receipt key log.
    match range_signer {
        Some(key) if same_key(&key, &checkpoint.body.kernel_key) => Ok(rows),
        Some(key) => Err(ReceiptStoreError::Conflict(format!(
            "checkpoint {} kernel key {} does not match receipt signer key {} for claim receipt log range {}..={}",
            checkpoint.body.checkpoint_seq,
            checkpoint.body.kernel_key.id(),
            key.id(),
            checkpoint.body.batch_start_seq,
            checkpoint.body.batch_end_seq,
        ))),
        None => Err(ReceiptStoreError::Conflict(format!(
            "checkpoint {} covers no receipt signer keys in claim receipt log range {}..={}",
            checkpoint.body.checkpoint_seq,
            checkpoint.body.batch_start_seq,
            checkpoint.body.batch_end_seq,
        ))),
    }
}

fn load_verified_claim_tree_range(
    connection: &Connection,
    start_entry_seq: u64,
    end_entry_seq: u64,
    trusted: &TrustedKernelKeys,
    log: ClaimLog,
    context: &str,
    mut verify_signer: impl FnMut(&str, u64, &PublicKey) -> Result<(), ReceiptStoreError>,
) -> Result<Vec<(u64, Vec<u8>)>, ReceiptStoreError> {
    if end_entry_seq < start_entry_seq {
        return Err(ReceiptStoreError::Conflict(format!(
            "claim receipt log {context} end {end_entry_seq} is before start {start_entry_seq}"
        )));
    }
    let gap = || {
        ReceiptStoreError::Conflict(format!(
            "claim receipt log has a gap in {context} {start_entry_seq}..={end_entry_seq}"
        ))
    };
    // A missing or divergent source must remain visible as a refused
    // claim. A signer filter or an inner join could silently omit it.
    let sql = log.select_sql(connection.is_autocommit())?;
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(params![
        sqlite_i64(start_entry_seq, "claim tree start_entry_seq")?,
        sqlite_i64(end_entry_seq, "claim tree end_entry_seq")?,
    ])?;
    // Count and continuity belong to this same SELECT as the verified bytes.
    // A separate count query would leave another snapshot substitution window.
    let mut expected_seq = start_entry_seq;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let entry_seq = sqlite_positive_u64(row.get(0)?, "claim tree entry_seq")?;
        if entry_seq != expected_seq {
            return Err(gap());
        }
        let claim = ClaimRow::read(row)?;
        let (bytes, signer) = claim.verified_leaf(entry_seq, trusted)?;
        verify_signer(claim.receipt_kind, entry_seq, &signer)?;
        result.push((entry_seq, bytes));
        expected_seq += 1;
    }
    // Both bounds were checked against SQLite's signed range before the query.
    if expected_seq != end_entry_seq + 1 {
        return Err(gap());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::{DisjointRoleKeys, PUBLIC_KEY_LEN};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn attached_claims_require_a_transaction_and_only_use_the_archive() -> TestResult {
        assert!(matches!(
            ClaimLog::AttachedArchive.select_sql(true),
            Err(ReceiptStoreError::Conflict(_))
        ));
        let attached = ClaimLog::AttachedArchive.select_sql(false)?;
        let main = ClaimLog::Main.select_sql(true)?;
        assert_eq!(main, ClaimLog::Main.select_sql(false)?);
        assert!(attached.contains("FROM archive.claim_receipt_log_entries AS e"));
        assert!(attached.contains("LEFT JOIN archive.chio_tool_receipts AS t"));
        assert!(attached.contains("LEFT JOIN archive.chio_child_receipts AS c"));
        assert_eq!(attached, main.replace("main.", "archive."));
        Ok(())
    }

    fn tool(index: &str) -> ClaimRow<'_> {
        ClaimRow {
            receipt_id: "claim-row-id",
            receipt_kind: "tool_receipt",
            raw_json: r#"{"id":"other"}"#,
            source_seq: 17,
            tool_seq: Some(17),
            child_seq: None,
            indexed_signer: Some(index),
        }
    }

    fn child() -> ClaimRow<'static> {
        ClaimRow {
            receipt_kind: "child_receipt",
            tool_seq: None,
            child_seq: Some(17),
            indexed_signer: None,
            ..tool("")
        }
    }

    fn assert_refused<T>(result: Result<T, ReceiptStoreError>) {
        assert!(matches!(
            result,
            Err(ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::UnverifiedReceiptInSignedArtifact { receipt_id }
            )) if receipt_id == "claim-row-id"
        ));
    }

    #[test]
    fn source_requires_one_exact_kind_and_sequence_and_tool_index() {
        assert!(matches!(
            tool("index").source(),
            Ok(ClaimSource::Tool("index"))
        ));
        assert!(matches!(child().source(), Ok(ClaimSource::Child)));
        for row in [
            ClaimRow {
                tool_seq: None,
                ..tool("index")
            },
            ClaimRow {
                tool_seq: Some(18),
                ..tool("index")
            },
            ClaimRow {
                child_seq: Some(17),
                ..tool("index")
            },
            ClaimRow {
                indexed_signer: None,
                ..tool("index")
            },
            ClaimRow {
                receipt_kind: "unknown",
                ..tool("index")
            },
            ClaimRow {
                child_seq: None,
                ..child()
            },
            ClaimRow {
                child_seq: Some(18),
                ..child()
            },
            ClaimRow {
                source_seq: 0,
                child_seq: Some(0),
                ..child()
            },
            ClaimRow {
                receipt_kind: "tool_receipt",
                ..child()
            },
            ClaimRow {
                indexed_signer: Some("index"),
                ..child()
            },
        ] {
            assert_refused(row.source());
        }
    }

    #[test]
    fn malformed_tool_and_child_claims_refuse_the_artifact_with_the_stored_id() -> TestResult {
        // Public encodings only. No signer or claimed credential is needed to
        // prove that malformed input fails before the first signature check.
        let pin = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
        let other = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
        assert!(same_key(&pin, &pin.clone()));
        assert!(!same_key(&pin, &other));
        let roles = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin.clone())])?;
        let index = pin.id().to_hex();
        let trusted = TrustedKernelKeys::new([pin], &roles)?;
        let before = receipt_signature_verifications();
        for row in [tool(&index), child()] {
            assert_refused(row.verified_leaf(41, &trusted));
        }
        assert_eq!(receipt_signature_verifications(), before);
        Ok(())
    }
}
