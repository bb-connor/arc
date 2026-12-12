use super::*;

pub(crate) fn unix_timestamp_now_i64(
    clock: &crate::store_clock::StoreClock,
) -> Result<i64, ReceiptStoreError> {
    Ok(clock.now_secs()?)
}

pub(crate) fn sqlite_i64(value: u64, field: &str) -> Result<i64, ReceiptStoreError> {
    i64::try_from(value).map_err(|_| {
        ReceiptStoreError::Conflict(format!(
            "{field} value {value} exceeds SQLite INTEGER range"
        ))
    })
}

pub(crate) fn sqlite_u64(value: i64, field: &str) -> Result<u64, ReceiptStoreError> {
    u64::try_from(value).map_err(|_| {
        ReceiptStoreError::Conflict(format!(
            "{field} value {value} is outside the supported u64 range"
        ))
    })
}

pub(crate) fn sqlite_positive_u64(value: i64, field: &str) -> Result<u64, ReceiptStoreError> {
    let value = sqlite_u64(value, field)?;
    if value == 0 {
        return Err(ReceiptStoreError::Conflict(format!(
            "{field} must be greater than zero"
        )));
    }
    Ok(value)
}

pub(crate) fn sqlite_bool(value: bool) -> i64 {
    if value {
        1
    } else {
        0
    }
}

#[cfg(test)]
thread_local! {
    static RECEIPT_SIGNATURE_VERIFICATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Stored receipt signature verifications performed on this thread.
#[cfg(test)]
pub(crate) fn receipt_signature_verifications() -> u64 {
    RECEIPT_SIGNATURE_VERIFICATIONS.with(std::cell::Cell::get)
}

/// Stored receipt signature verifications performed on any thread, including
/// the writer actor.
#[cfg(test)]
pub(crate) static ALL_THREAD_RECEIPT_SIGNATURE_VERIFICATIONS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
fn count_receipt_signature_verification() {
    RECEIPT_SIGNATURE_VERIFICATIONS.with(|count| count.set(count.get() + 1));
    ALL_THREAD_RECEIPT_SIGNATURE_VERIFICATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn ensure_chio_receipt_verified(receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
    ensure_chio_receipt_verified_with_context(receipt, "tool receipt", None)
}

pub(crate) fn ensure_child_receipt_verified(
    receipt: &ChildRequestReceipt,
) -> Result<(), ReceiptStoreError> {
    ensure_child_receipt_verified_with_context(receipt, "child receipt", None)
}

fn format_receipt_context(
    receipt_kind: &str,
    receipt_id: Option<&str>,
    seq: Option<u64>,
) -> String {
    let mut context = receipt_kind.to_string();
    if let Some(seq) = seq {
        context.push_str(&format!(" seq {seq}"));
    }
    if let Some(receipt_id) = receipt_id {
        context.push_str(&format!(" receipt {receipt_id}"));
    }
    context
}

pub(crate) fn ensure_chio_receipt_verified_with_context(
    receipt: &ChioReceipt,
    receipt_kind: &str,
    seq: Option<u64>,
) -> Result<(), ReceiptStoreError> {
    #[cfg(test)]
    count_receipt_signature_verification();
    let context = format_receipt_context(receipt_kind, Some(receipt.id.as_str()), seq);
    // The standalone SQLite verifier has no policy handle. Keep the
    // compatibility floor explicit: accept classical and hybrid receipts, while policy-bearing callers enforce their configured
    // floor before persistence or export.
    let signature_valid = receipt
        .verify_signature_with_floor(&receipt.kernel_key, ReceiptCryptoFloor::AllowHybrid)
        .map_err(|error| {
            ReceiptStoreError::Conflict(format!("{context} verification failed: {error}"))
        })?;
    if !signature_valid {
        return Err(ReceiptStoreError::Conflict(format!(
            "{context} has invalid signature",
        )));
    }

    let parameter_hash_valid = receipt.action.verify_hash().map_err(|error| {
        ReceiptStoreError::Conflict(format!("{context} verification failed: {error}"))
    })?;
    if !parameter_hash_valid {
        return Err(ReceiptStoreError::Conflict(format!(
            "{context} has mismatched action parameter hash",
        )));
    }

    Ok(())
}

pub(crate) fn ensure_child_receipt_verified_with_context(
    receipt: &ChildRequestReceipt,
    receipt_kind: &str,
    seq: Option<u64>,
) -> Result<(), ReceiptStoreError> {
    #[cfg(test)]
    count_receipt_signature_verification();
    let context = format_receipt_context(receipt_kind, Some(receipt.id.as_str()), seq);
    // The standalone SQLite verifier has no policy handle. Keep the
    // compatibility floor explicit: accept classical and hybrid receipts, while policy-bearing callers enforce their configured
    // floor before persistence or export.
    let signature_valid = receipt
        .verify_signature_with_floor(&receipt.kernel_key, ReceiptCryptoFloor::AllowHybrid)
        .map_err(|error| {
            ReceiptStoreError::Conflict(format!("{context} verification failed: {error}"))
        })?;
    if !signature_valid {
        return Err(ReceiptStoreError::Conflict(format!(
            "{context} has invalid signature",
        )));
    }

    Ok(())
}

/// Decode only. Private: every caller verifies the receipt before returning
/// it, under the embedded key or under the trusted kernel set.
fn decode_stored_receipt<T: serde::de::DeserializeOwned>(
    raw_json: &str,
    receipt_kind: &str,
    seq: Option<u64>,
) -> Result<T, ReceiptStoreError> {
    let value = decode_stored_json(raw_json)?;
    let receipt_id = value
        .get("id")
        .and_then(|field| field.as_str())
        .map(str::to_string);
    serde_json::from_value(value).map_err(|error| {
        ReceiptStoreError::Conflict(format!(
            "{} failed to decode: {error}",
            format_receipt_context(receipt_kind, receipt_id.as_deref(), seq)
        ))
    })
}

pub(crate) fn decode_verified_chio_receipt(
    raw_json: &str,
    receipt_kind: &str,
    seq: Option<u64>,
) -> Result<ChioReceipt, ReceiptStoreError> {
    let receipt: ChioReceipt = decode_stored_receipt(raw_json, receipt_kind, seq)?;
    ensure_chio_receipt_verified_with_context(&receipt, receipt_kind, seq)?;
    Ok(receipt)
}

pub(crate) fn decode_verified_child_receipt(
    raw_json: &str,
    receipt_kind: &str,
    seq: Option<u64>,
) -> Result<ChildRequestReceipt, ReceiptStoreError> {
    let receipt: ChildRequestReceipt = decode_stored_receipt(raw_json, receipt_kind, seq)?;
    ensure_child_receipt_verified_with_context(&receipt, receipt_kind, seq)?;
    Ok(receipt)
}

/// Decode a stored tool receipt and verify it under the trusted kernel set:
/// its kernel key must be enrolled, and its signature and parameter hash must
/// verify under the ENROLLED key. A failure is a
/// [`chio_kernel::ReceiptTrustError`] naming the receipt, never the key.
pub(crate) fn decode_trusted_chio_receipt(
    raw_json: &str,
    receipt_kind: &str,
    seq: Option<u64>,
    trusted: &chio_kernel::TrustedKernelKeys,
) -> Result<ChioReceipt, ReceiptStoreError> {
    let receipt: ChioReceipt = decode_stored_receipt(raw_json, receipt_kind, seq)?;
    trusted.verify_tool_receipt(&receipt)?;
    Ok(receipt)
}

/// Decode a stored child receipt and verify it under the trusted kernel set.
pub(crate) fn decode_trusted_child_receipt(
    raw_json: &str,
    receipt_kind: &str,
    seq: Option<u64>,
    trusted: &chio_kernel::TrustedKernelKeys,
) -> Result<ChildRequestReceipt, ReceiptStoreError> {
    let receipt: ChildRequestReceipt = decode_stored_receipt(raw_json, receipt_kind, seq)?;
    trusted.verify_child_receipt(&receipt)?;
    Ok(receipt)
}

/// SQL predicate admitting only `r` rows whose `kernel_key_id` is in the
/// trusted kernel set bound at `?{param}` as
/// [`chio_kernel::TrustedKernelKeys::id_json_array`].
///
/// The column only makes membership cheap to filter. It is never trusted on
/// its own: every consumer that counts or signs over a row re-verifies the row
/// under the enrolled key.
pub(crate) fn trusted_kernel_key_predicate(param: usize) -> String {
    format!("r.kernel_key_id IN (SELECT value FROM json_each(?{param}))")
}

/// Decode a `chio_tool_receipts` row and verify it under the trusted kernel
/// set. The stored `kernel_key_id` must also be the index identity of the
/// receipt's own kernel key, so a row cannot be filtered in under another id.
pub(crate) fn decode_trusted_indexed_chio_receipt(
    raw_json: &str,
    stored_kernel_key_id: &str,
    receipt_kind: &str,
    seq: Option<u64>,
    trusted: &chio_kernel::TrustedKernelKeys,
) -> Result<ChioReceipt, ReceiptStoreError> {
    let receipt = decode_trusted_chio_receipt(raw_json, receipt_kind, seq, trusted)?;
    if chio_kernel::KernelKeyId::of(&receipt.kernel_key).to_hex() != stored_kernel_key_id {
        return Err(chio_kernel::ReceiptTrustError::InvalidSignature {
            receipt_id: receipt.id,
        }
        .into());
    }
    Ok(receipt)
}

/// A receipt that fails trust verification refuses a signed artifact (the
/// behavioral feed or a checkpoint) as a whole.
pub(crate) fn signed_artifact_refusal(error: ReceiptStoreError) -> ReceiptStoreError {
    match error {
        ReceiptStoreError::ReceiptTrust(error) => {
            ReceiptStoreError::ReceiptTrust(error.in_signed_artifact())
        }
        other => other,
    }
}

/// Re-verify every tool receipt `sql` selects under the trusted kernel set.
///
/// `sql` must select `r.seq, r.kernel_key_id, r.raw_json` in that order. The
/// first receipt that fails refuses the whole read.
pub(crate) fn verify_trusted_tool_rows(
    connection: &Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
    receipt_kind: &str,
    trusted: &chio_kernel::TrustedKernelKeys,
) -> Result<(), ReceiptStoreError> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(params)?;
    while let Some(row) = rows.next()? {
        let seq = sqlite_positive_u64(row.get(0)?, "trusted receipt sequence")?;
        let kernel_key_id: String = row.get(1)?;
        let raw_json: String = row.get(2)?;
        decode_trusted_indexed_chio_receipt(
            &raw_json,
            &kernel_key_id,
            receipt_kind,
            Some(seq),
            trusted,
        )?;
    }
    Ok(())
}

/// Preserve both typed JSON and canonical writer encodings, including
/// full-width u64 amounts, while refusing lossy input before signature checks.
fn decode_stored_json(raw_json: &str) -> Result<serde_json::Value, ReceiptStoreError> {
    chio_core::canonical::UntrustedJsonText::new(raw_json)
        .decode_signed()
        .map_err(ReceiptStoreError::from)
}
