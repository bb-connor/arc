use std::path::Path;

use crate::CliError;

use super::super::{read_utf8_json_file, write_json_string, write_pretty_json};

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

pub(crate) fn cmd_chio_runtime_sign_policy(
    body: &Path,
    signing_seed_file: &Path,
    out: &Path,
) -> Result<(), CliError> {
    let body: chio_runtime::RuntimePheromonePolicy = crate::input::text(&read_utf8_json_file(
        body,
        "Chio runtime pheromone policy body",
    )?)?;
    let keypair = crate::load_existing_authority_keypair(signing_seed_file)?;
    let signed = chio_core::receipt::lineage::SignedExportEnvelope::sign(body, &keypair).map_err(
        |error| {
            CliError::cli_other_error(format!("Chio runtime pheromone policy signing: {error}"))
        },
    )?;
    write_pretty_json(out, &signed, "Chio runtime pheromone policy")
}

pub(crate) fn cmd_chio_runtime_sign_bedrock_iam_principals(
    body: &Path,
    signing_seed_file: &Path,
    out: &Path,
) -> Result<(), CliError> {
    let body: chio_tool_call_fabric::bedrock_iam::IamPrincipalsConfig =
        crate::input::text(&read_utf8_json_file(body, "Bedrock IAM principals body")?)?;
    body.validate().map_err(|error| {
        CliError::cli_other_error(format!("Bedrock IAM principals body is invalid: {error}"))
    })?;
    let keypair = crate::load_existing_authority_keypair(signing_seed_file)?;
    let signed =
        chio_tool_call_fabric::bedrock_iam::SignedIamPrincipalsConfig::sign(body, &keypair)
            .map_err(|error| {
                CliError::cli_other_error(format!("Bedrock IAM principals signing: {error}"))
            })?;
    write_pretty_json(out, &signed, "Bedrock IAM principals")
}

pub(crate) fn cmd_chio_runtime_sign_peer_weights(
    body: &Path,
    signing_seed_file: &Path,
    out: &Path,
) -> Result<(), CliError> {
    let body: chio_runtime::RuntimePeerWeights = crate::input::text(&read_utf8_json_file(
        body,
        "Chio runtime peer weights body",
    )?)?;
    let keypair = crate::load_existing_authority_keypair(signing_seed_file)?;
    let signed = chio_core::receipt::lineage::SignedExportEnvelope::sign(body, &keypair).map_err(
        |error| CliError::cli_other_error(format!("Chio runtime peer weights signing: {error}")),
    )?;
    write_pretty_json(out, &signed, "Chio runtime peer weights")
}

pub(crate) fn cmd_chio_runtime_sign_pheromone_query_report(
    body: &Path,
    signing_seed_file: &Path,
    out: &Path,
) -> Result<(), CliError> {
    let body: serde_json::Value = crate::input::text(&read_utf8_json_file(
        body,
        "Chio pheromone query report body",
    )?)?;
    chio_runtime::runtime_pheromone_advisory_from_query_report_json(
        &serde_json::to_string(&body).map_err(|error| {
            CliError::cli_other_error(format!("Chio pheromone query report validation: {error}"))
        })?,
    )
    .map_err(|error| {
        CliError::cli_other_error(format!("Chio pheromone query report validation: {error}"))
    })?;
    let keypair = crate::load_existing_authority_keypair(signing_seed_file)?;
    let signed = chio_core::receipt::lineage::SignedExportEnvelope::sign(
        chio_runtime::RuntimePheromoneQueryReport(body),
        &keypair,
    )
    .map_err(|error| {
        CliError::cli_other_error(format!("Chio pheromone query report signing: {error}"))
    })?;
    write_pretty_json(out, &signed, "Chio pheromone query report")
}

pub(crate) fn cmd_chio_runtime_peer_weights_hash(body: &Path, out: &Path) -> Result<(), CliError> {
    let body: chio_runtime::RuntimePeerWeights = crate::input::text(&read_utf8_json_file(
        body,
        "Chio runtime peer weights body",
    )?)?;
    let hash = chio_runtime::runtime_peer_weights_sha256(&body).map_err(|error| {
        CliError::cli_other_error(format!("Chio runtime peer weights hash: {error}"))
    })?;
    write_json_string(out, &format!("{hash}\n"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::{Path, PathBuf};

    use chio_core::Keypair;
    use chio_tool_call_fabric::bedrock_iam::{IamPrincipalsConfig, SignedIamPrincipalsConfig};

    use super::cmd_chio_runtime_sign_bedrock_iam_principals;

    fn example_body() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../protocol/chio-bedrock-converse-adapter/config/iam_principals.example.json")
    }

    fn write_seed(dir: &tempfile::TempDir, keypair: &Keypair) -> PathBuf {
        let path = dir.path().join("operator.seed");
        std::fs::write(&path, keypair.seed_hex()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn runtime_bedrock_iam_principals_sign_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let keypair = Keypair::from_seed(&[51; 32]);
        let seed = write_seed(&dir, &keypair);
        let out = dir.path().join("iam_principals.json");

        cmd_chio_runtime_sign_bedrock_iam_principals(&example_body(), &seed, &out).unwrap();

        let signed: SignedIamPrincipalsConfig =
            serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let expected: IamPrincipalsConfig =
            serde_json::from_slice(&std::fs::read(example_body()).unwrap()).unwrap();
        assert_eq!(signed.body, expected);
        assert_eq!(signed.signer_key, keypair.public_key());
        assert!(signed.verify_signature(&keypair.public_key()).unwrap());
    }

    #[test]
    fn runtime_bedrock_iam_principals_sign_refuses_invalid_body() {
        let dir = tempfile::tempdir().unwrap();
        let keypair = Keypair::from_seed(&[52; 32]);
        let seed = write_seed(&dir, &keypair);
        let body = dir.path().join("body.json");
        std::fs::write(
            &body,
            r#"{"config_version":1,"default_action":"deny","mapping":[]}"#,
        )
        .unwrap();
        let out = dir.path().join("iam_principals.json");

        let error = cmd_chio_runtime_sign_bedrock_iam_principals(&body, &seed, &out)
            .expect_err("an empty mapping list is refused");

        assert!(
            error.to_string().contains("at least one mapping"),
            "{error}"
        );
        assert!(!out.exists(), "a refused body writes no file");
    }
}
