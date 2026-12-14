use crate::error::ChioRuntimeError;

pub(super) fn validate_acceptance_failure_code(
    accepted: bool,
    failure_code: Option<&str>,
    missing_code: &'static str,
    unexpected_code: &'static str,
) -> Result<(), ChioRuntimeError> {
    if accepted && failure_code.is_some() {
        return Err(ChioRuntimeError::Rejected {
            code: unexpected_code,
            detail: "accepted runtime report cannot carry a failure code".to_string(),
        });
    }
    if !accepted && failure_code.is_none() {
        return Err(ChioRuntimeError::Rejected {
            code: missing_code,
            detail: "rejected runtime report must carry a failure code".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn rejected<T>(code: &'static str, detail: &str) -> Result<T, ChioRuntimeError> {
    Err(ChioRuntimeError::Rejected {
        code,
        detail: detail.to_string(),
    })
}

pub(crate) fn ensure_sha256_hash(hash: &str, code: &'static str) -> Result<(), ChioRuntimeError> {
    if is_sha256_hex(hash) {
        return Ok(());
    }
    Err(ChioRuntimeError::Rejected {
        code,
        detail: format!("runtime evidence hash {hash} is not sha256 hex"),
    })
}

pub(super) fn ensure_optional_sha256(
    hash: Option<&str>,
    code: &'static str,
) -> Result<(), ChioRuntimeError> {
    if let Some(hash) = hash {
        ensure_sha256_hash(hash, code)?;
    }
    Ok(())
}

pub(crate) fn validate_non_empty(value: &str, code: &'static str) -> Result<(), ChioRuntimeError> {
    if value.trim().is_empty() {
        return Err(ChioRuntimeError::Rejected {
            code,
            detail: "runtime orchestration field must not be empty".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn validate_state_label(
    value: &str,
    code: &'static str,
) -> Result<(), ChioRuntimeError> {
    if value.trim().is_empty()
        || value.trim() != value
        || !value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
    {
        return Err(ChioRuntimeError::Rejected {
            code,
            detail: format!("runtime orchestration label {value:?} is invalid"),
        });
    }
    Ok(())
}

pub(crate) fn is_sha256_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.as_bytes().iter().all(u8::is_ascii_hexdigit)
}
