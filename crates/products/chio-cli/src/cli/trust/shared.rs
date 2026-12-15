use super::*;

/// The refusal for a signed export requested without `--control-url`. Only a
/// running trust service holds the TrustServiceAttestation and Capability
/// signers, so the CLI never signs an export locally.
pub(crate) fn local_export_requires_trust_service(what: &str) -> CliError {
    CliError::policy_error(format!(
        "{}: {what} is signed only by a running trust service; pass --control-url",
        trust_control::LOCAL_EXPORT_REQUIRES_TRUST_SERVICE
    ))
}

pub(crate) struct QueryBackend<'a> {
    pub(crate) json_output: bool,
    pub(crate) receipt_db_path: Option<&'a Path>,
    pub(crate) control_url: Option<&'a str>,
    pub(crate) control_token: Option<&'a str>,
}

pub(crate) struct BudgetQueryBackend<'a> {
    pub(crate) query: QueryBackend<'a>,
    pub(crate) budget_db_path: Option<&'a Path>,
    pub(crate) certification_registry_file: Option<&'a Path>,
}

pub(crate) struct SignedQueryBackend<'a> {
    pub(crate) query: QueryBackend<'a>,
    pub(crate) budget_db_path: Option<&'a Path>,
    pub(crate) certification_registry_file: Option<&'a Path>,
}

pub(crate) fn load_json_or_yaml<T: DeserializeOwned>(path: &Path) -> Result<T, CliError> {
    crate::input::config::load(path)
}
