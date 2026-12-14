use super::*;
use chio_core::crypto::KeyId;
use chio_kernel::receipt_store::{ReceiptTrustError, TrustedKernelKeys};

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

pub(crate) fn ensure_chio_receipt_verified(
    receipt: &ChioReceipt,
    trusted: &TrustedKernelKeys,
) -> Result<(), ReceiptStoreError> {
    ensure_chio_receipt_verified_with_context(receipt, "tool receipt", None, trusted)
}

pub(crate) fn ensure_child_receipt_verified(
    receipt: &ChildRequestReceipt,
    trusted: &TrustedKernelKeys,
) -> Result<(), ReceiptStoreError> {
    ensure_child_receipt_verified_with_context(receipt, "child receipt", None, trusted)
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

// The trust verifier checks enrollment and row bindings before it attempts a
// signature. Only the signature and subsequent action check count as an attempt.
fn verification_result(result: Result<(), ReceiptTrustError>) -> Result<(), ReceiptStoreError> {
    #[cfg(test)]
    if matches!(
        result,
        Ok(())
            | Err(ReceiptTrustError::InvalidSignature { .. }
                | ReceiptTrustError::InvalidActionHash { .. })
    ) {
        count_receipt_signature_verification();
    }
    result.map_err(ReceiptStoreError::ReceiptTrust)
}

// Row labels describe decoding failures. After decoding, trust errors retain
// their typed cause and the receipt ID without formatting the cause as text.
pub(crate) fn ensure_chio_receipt_verified_with_context(
    receipt: &ChioReceipt,
    _receipt_kind: &str,
    _seq: Option<u64>,
    trusted: &TrustedKernelKeys,
) -> Result<(), ReceiptStoreError> {
    verification_result(trusted.verify_tool_receipt(receipt))
}

pub(crate) fn ensure_child_receipt_verified_with_context(
    receipt: &ChildRequestReceipt,
    _receipt_kind: &str,
    _seq: Option<u64>,
    trusted: &TrustedKernelKeys,
) -> Result<(), ReceiptStoreError> {
    verification_result(trusted.verify_child_receipt(receipt))
}

fn decode_receipt<T: serde::de::DeserializeOwned>(
    raw_json: &str,
    receipt_kind: &str,
    seq: Option<u64>,
) -> Result<T, ReceiptStoreError> {
    let value = decode_stored_json(raw_json)?;
    if !value.is_object() {
        return Err(ReceiptStoreError::Conflict(format!(
            "{} failed to decode: expected a receipt object",
            format_receipt_context(receipt_kind, None, seq)
        )));
    }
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
    trusted: &TrustedKernelKeys,
) -> Result<ChioReceipt, ReceiptStoreError> {
    let receipt = decode_receipt(raw_json, receipt_kind, seq)?;
    ensure_chio_receipt_verified_with_context(&receipt, receipt_kind, seq, trusted)?;
    Ok(receipt)
}

pub(crate) fn decode_verified_child_receipt(
    raw_json: &str,
    receipt_kind: &str,
    seq: Option<u64>,
    trusted: &TrustedKernelKeys,
) -> Result<ChildRequestReceipt, ReceiptStoreError> {
    let receipt = decode_receipt(raw_json, receipt_kind, seq)?;
    ensure_child_receipt_verified_with_context(&receipt, receipt_kind, seq, trusted)?;
    Ok(receipt)
}

/// Use the ID and signer index read from the selected row. Index membership
/// narrows the query but cannot authorize the signed payload.
pub(crate) fn decode_indexed_chio_receipt(
    raw_json: &str,
    receipt_kind: &str,
    seq: Option<u64>,
    stored_receipt_id: &str,
    indexed_signer: &str,
    trusted: &TrustedKernelKeys,
) -> Result<ChioReceipt, ReceiptStoreError> {
    let receipt: ChioReceipt = decode_receipt(raw_json, receipt_kind, seq)?;
    let signer =
        KeyId::from_hex(indexed_signer).map_err(|_| ReceiptTrustError::IndexedSignerMismatch {
            receipt_id: receipt.id.clone(),
        })?;
    verification_result(trusted.verify_stored_tool_receipt(&receipt, stored_receipt_id, &signer))?;
    Ok(receipt)
}

/// Preserve both typed JSON and canonical writer encodings, including
/// full-width u64 amounts, while refusing lossy input before signature checks.
fn decode_stored_json(raw_json: &str) -> Result<serde_json::Value, ReceiptStoreError> {
    chio_core::canonical::UntrustedJsonText::new(raw_json)
        .decode_signed()
        .map_err(ReceiptStoreError::from)
}

#[cfg(test)]
#[path = "receipt_verify/tests.rs"]
mod tests;
