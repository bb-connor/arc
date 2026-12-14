use serde::{Deserialize, Serialize};

use crate::error::ChioPackageError;
use crate::validation::{canonical_sha256, validate_context_field};

pub const VERIFICATION_CONTEXT_SCHEMA: &str = "chio.federation.verification-context.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChioVerificationContext {
    pub schema: String,
    pub audience: String,
    pub challenge: String,
    pub proof_purpose: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

impl ChioVerificationContext {
    pub fn validate(&self) -> Result<(), ChioPackageError> {
        if self.schema != VERIFICATION_CONTEXT_SCHEMA {
            return Err(ChioPackageError::VerificationContext(format!(
                "verification context schema {} is unsupported",
                self.schema
            )));
        }
        validate_context_field(&self.audience, "verificationContext.audience")?;
        validate_context_field(&self.challenge, "verificationContext.challenge")?;
        validate_context_field(&self.proof_purpose, "verificationContext.proofPurpose")?;
        if self.expires_at_unix_ms <= self.issued_at_unix_ms {
            return Err(ChioPackageError::VerificationContext(
                "verification context expiry must be greater than issue time".to_string(),
            ));
        }
        Ok(())
    }
}

pub fn verification_context_from_json(
    json: &str,
) -> Result<ChioVerificationContext, ChioPackageError> {
    let context: ChioVerificationContext =
        crate::input::decode(json.as_bytes()).map_err(ChioPackageError::from)?;
    context.validate()?;
    Ok(context)
}

pub fn verification_context_json(
    context: &ChioVerificationContext,
) -> Result<String, ChioPackageError> {
    serde_json::to_string_pretty(context).map_err(|error| ChioPackageError::Json(error.to_string()))
}

pub fn verification_context_sha256(
    context: &ChioVerificationContext,
) -> Result<String, ChioPackageError> {
    canonical_sha256(context)
}
