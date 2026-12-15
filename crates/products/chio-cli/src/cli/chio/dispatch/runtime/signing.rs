use std::path::Path;

use crate::CliError;

use super::super::{read_utf8_json_file, write_pretty_json};

pub(crate) fn cmd_chio_runtime_sign_trust_input(
    body: &Path,
    signing_seed_file: &Path,
    out: &Path,
) -> Result<(), CliError> {
    let body: chio_runtime::RuntimeVerifierTrustBundle =
        crate::input::text(&read_utf8_json_file(body, "Chio runtime trust input body")?)?;
    // The operator signs its own trust input with an existing role-bound
    // seed file; the role comes from the registry for this schema.
    let signer = crate::load_schema_role_signer(
        signing_seed_file,
        chio_runtime::CHIO_RUNTIME_VERIFIER_TRUST_BUNDLE_SCHEMA,
    )?;
    let signed = chio_core::receipt::lineage::SignedExportEnvelope::sign(body, &signer).map_err(
        |error| CliError::cli_other_error(format!("Chio runtime trust input signing: {error}")),
    )?;
    write_pretty_json(out, &signed, "Chio runtime trust input")
}
