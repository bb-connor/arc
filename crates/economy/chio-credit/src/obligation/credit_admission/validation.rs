use super::{
    canonical_json_bytes, sha256_hex, validate_digest, validate_money, validate_text,
    CreditAdmissionError, CreditAuthorityEvidenceV1, MonetaryAmount, Serialize,
    I_JSON_MAX_SAFE_INTEGER,
};

pub(super) fn validate_admission_text(
    field: &'static str,
    value: &str,
) -> Result<(), CreditAdmissionError> {
    validate_text(field, value).map_err(|_| CreditAdmissionError::InvalidField(field))
}

pub(super) fn validate_admission_digest(
    field: &'static str,
    value: &str,
) -> Result<(), CreditAdmissionError> {
    validate_digest(field, value).map_err(|_| CreditAdmissionError::InvalidField(field))
}

pub(super) fn validate_amount(
    amount: &MonetaryAmount,
    field: &'static str,
) -> Result<(), CreditAdmissionError> {
    validate_money(amount).map_err(|_| CreditAdmissionError::InvalidField(field))
}

pub(super) fn validate_authority_evidence(
    evidence: &CreditAuthorityEvidenceV1,
) -> Result<(), CreditAdmissionError> {
    validate_admission_text("authority_id", &evidence.authority_id)?;
    validate_seconds("authority_epoch", evidence.authority_epoch)?;
    validate_admission_text("authority_artifact_id", &evidence.artifact_id)?;
    validate_admission_digest("authority_artifact_digest", &evidence.artifact_digest)?;
    validate_amount(&evidence.ceiling, "authority_ceiling")?;
    validate_seconds(
        "authority_expires_at_unix_seconds",
        evidence.expires_at_unix_seconds,
    )
}

pub(super) fn validate_seconds(
    field: &'static str,
    value: u64,
) -> Result<(), CreditAdmissionError> {
    if value == 0 || value > I_JSON_MAX_SAFE_INTEGER {
        return Err(CreditAdmissionError::InvalidField(field));
    }
    Ok(())
}

pub(super) fn validate_currency(currency: &str) -> Result<(), CreditAdmissionError> {
    if currency.len() != 3 || !currency.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(CreditAdmissionError::InvalidField("currency"));
    }
    Ok(())
}

pub(super) fn admission_domain_digest(
    domain: &[u8],
    value: &impl Serialize,
) -> Result<String, CreditAdmissionError> {
    let canonical = canonical_json_bytes(value)
        .map_err(|error| CreditAdmissionError::Canonicalization(error.to_string()))?;
    let mut preimage = Vec::with_capacity(domain.len() + canonical.len());
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(&canonical);
    Ok(sha256_hex(&preimage))
}
