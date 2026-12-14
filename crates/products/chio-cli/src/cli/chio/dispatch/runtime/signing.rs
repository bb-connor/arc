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
    let keypair = crate::load_existing_authority_keypair(signing_seed_file)?;
    let signed = chio_core::receipt::lineage::SignedExportEnvelope::sign(body, &keypair).map_err(
        |error| CliError::cli_other_error(format!("Chio runtime trust input signing: {error}")),
    )?;
    write_pretty_json(out, &signed, "Chio runtime trust input")
}
