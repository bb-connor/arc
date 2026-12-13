use chio_core_types::crypto::{canonical_json_bytes, sha256_hex};
use chio_core_types::receipt::lineage::SignedBodyRef;
use chio_core_types::receipt::lineage::SignedExportEnvelope;
use serde::Serialize;

use crate::{FiscalDomain, FiscalError};

pub(super) const MAX_SIGNED_LIFECYCLE_BYTES: usize = 1_048_576;

pub(super) fn all_fiscal_domains() -> [FiscalDomain; 5] {
    [
        FiscalDomain::TierLimits,
        FiscalDomain::MarketplaceDiscountPerHundred,
        FiscalDomain::DecisionPremiumBasisPoints,
        FiscalDomain::InsurancePremiumSchedule,
        FiscalDomain::OpenMarketFeeAndBondSchedule,
    ]
}

pub(super) fn require_text(value: &str, field: &'static str) -> Result<(), FiscalError> {
    if value.trim().is_empty() {
        Err(FiscalError::InvalidField(field))
    } else {
        Ok(())
    }
}

pub(super) fn require_positive(value: u64, field: &'static str) -> Result<(), FiscalError> {
    if value == 0 {
        Err(FiscalError::InvalidField(field))
    } else {
        Ok(())
    }
}

pub(super) fn require_digest(value: &str, field: &'static str) -> Result<(), FiscalError> {
    if is_digest(value) {
        Ok(())
    } else {
        Err(FiscalError::InvalidField(field))
    }
}

pub(super) fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub(super) fn is_iso_currency(value: &str) -> bool {
    value.len() == 3 && value.bytes().all(|byte| byte.is_ascii_uppercase())
}

pub(super) fn lifecycle_digest<T: Serialize>(
    domain: &str,
    value: &T,
) -> Result<String, FiscalError> {
    canonical_json_bytes(&(domain, value))
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|error| FiscalError::Canonicalization(error.to_string()))
}

pub(super) fn canonical_digest<T: Serialize>(value: &T) -> Result<String, FiscalError> {
    canonical_json_bytes(value)
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|error| FiscalError::Canonicalization(error.to_string()))
}

pub(super) fn statement_ref<T: chio_core_types::receipt::lineage::SignedExportPayload + Clone>(
    signed: &SignedExportEnvelope<T>,
) -> Result<SignedBodyRef, FiscalError> {
    signed
        .body_ref()
        .map_err(|e| FiscalError::Canonicalization(e.to_string()))
}

pub(super) fn verify_envelope<T>(
    signed: &SignedExportEnvelope<T>,
    keys: &dyn chio_core_types::crypto::RoleKeyResolver,
) -> Result<SignedBodyRef, FiscalError>
where
    T: chio_core_types::receipt::lineage::SignedExportPayload + Clone,
{
    let verified = signed
        .clone()
        .verify(keys)
        .map_err(crate::fiscal::verification_error)?;
    check_size(signed)?;
    Ok(verified.body_ref())
}

pub(super) fn check_size<T: Serialize>(signed: &T) -> Result<(), FiscalError> {
    let bytes = canonical_json_bytes(signed)
        .map_err(|error| FiscalError::Canonicalization(error.to_string()))?;
    if bytes.is_empty() || bytes.len() > MAX_SIGNED_LIFECYCLE_BYTES {
        return Err(FiscalError::InvalidField("signed_lifecycle.size"));
    }
    Ok(())
}
