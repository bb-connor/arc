//! Operator-configured checks and independent local signing pins.

use super::trust::CertificateTrust;
use crate::CliError;
use chio_acp_proxy::{ComplianceConfig, ComplianceProfile};
use chio_kernel::receipt_store::TrustedKernelKeys;
use std::path::Path;

pub(super) fn load_profile(
    path: Option<&Path>,
    trust: &CertificateTrust,
    budget_override: Option<u64>,
) -> Result<ComplianceConfig, CliError> {
    let mut profile: ComplianceProfile = match path {
        Some(path) => crate::input::text(&crate::input::read_text(path)?)?,
        None => ComplianceProfile::default(),
    };
    if let Some(limit) = budget_override {
        if path.is_some() && profile.budget_limit != limit {
            return Err(CliError::cli_other_error(
                "--budget-limit differs from the explicit compliance profile",
            ));
        }
        profile.budget_limit = limit;
    }
    let trusted = TrustedKernelKeys::new(trust.receipt_keys().iter().cloned(), trust.roles())
        .map_err(|error| CliError::policy_error(error.to_string()))?;
    Ok(profile.into_config(Some(trusted), trust.checkpoint_key_set()?))
}
