use std::fs;
use std::path::Path;

use chio_guard_registry::{
    GuardArtifactConfig, GuardCache, GuardModuleExpectation, GuardOciRef, GuardPublishArtifact,
    GuardPublishArtifactInput, GuardPublishRef, GuardPullRequest, GuardRegistryClient,
    GuardRegistryConfig, RegistryCredentials, GUARD_ARTIFACT_MEDIA_TYPE, GUARD_CONFIG_MEDIA_TYPE,
    GUARD_WIT_WORLD,
};
use chio_wasm_guards::blocklist::{GuardDigestBlocklist, E_GUARD_DIGEST_BLOCKLISTED};
use chio_wasm_guards::manifest::{sign_module, GuardManifest};
use sha2::{Digest, Sha256};

use crate::CliError;

use super::{guard_io_error, guard_yaml_error};

pub(crate) struct GuardPublishCommand<'a> {
    pub project_dir: &'a Path,
    pub reference: &'a str,
    pub wit_path: &'a Path,
    pub signing_seed_file: &'a Path,
    pub fuel_limit: u64,
    pub memory_limit_bytes: u64,
    pub epoch_id_seed: &'a str,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub allow_http_registry: Vec<String>,
}

pub(crate) fn cmd_guard_publish(command: GuardPublishCommand<'_>) -> Result<(), CliError> {
    let preflight = guard_publish_preflight(command.project_dir)?;
    let wit_bytes = fs::read(command.wit_path).map_err(|e| {
        guard_io_error(format!(
            "failed to read WIT file {}: {e}",
            command.wit_path.display()
        ))
    })?;

    let signer = crate::guards::sign::load_guard_module_signer(command.signing_seed_file)?;
    let module_signature = sign_module(
        &signer,
        &preflight.wasm_bytes,
        &preflight.manifest.name,
        &preflight.manifest.version,
    )
    .map_err(|e| CliError::guard_error(format!("failed to sign guard module: {e}")))?;
    if module_signature.signer != preflight.manifest.signer {
        return Err(CliError::guard_error(format!(
            "guard publish refused: signing key {} is not the manifest signer {}",
            module_signature.signer.to_hex(),
            preflight.manifest.signer.to_hex()
        )));
    }
    let artifact_config = GuardArtifactConfig::new(
        module_signature,
        command.fuel_limit,
        command.memory_limit_bytes,
        command.epoch_id_seed,
    );
    let artifact = GuardPublishArtifact::build(GuardPublishArtifactInput {
        wit: wit_bytes,
        module: preflight.wasm_bytes,
        manifest: preflight.manifest_content.into_bytes(),
        config: artifact_config,
    })
    .map_err(|e| CliError::guard_error(e.to_string()))?;

    let reference = command
        .reference
        .parse::<GuardPublishRef>()
        .map_err(|e| CliError::guard_error(e.to_string()))?;
    let credentials = registry_credentials(command.username, command.password);
    let client = GuardRegistryClient::try_new(GuardRegistryConfig {
        allow_http_registries: command.allow_http_registry,
        ..GuardRegistryConfig::default()
    })
    .map_err(|e| CliError::guard_error(e.to_string()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::cli_other_error(format!("failed to create publish runtime: {e}")))?;
    let response = runtime
        .block_on(client.publish_guard_artifact(&reference, artifact, &credentials))
        .map_err(|e| CliError::guard_error(e.to_string()))?;

    println!("published guard artifact");
    println!("reference:         {reference}");
    println!("artifact_type:     {GUARD_ARTIFACT_MEDIA_TYPE}");
    println!("config_media_type: {GUARD_CONFIG_MEDIA_TYPE}");
    println!("config_digest:     {}", response.config_digest);
    println!("config_url:        {}", response.config_url);
    println!("manifest_url:      {}", response.manifest_url);

    Ok(())
}

pub(super) struct GuardPublishPreflight {
    pub(super) manifest_content: String,
    pub(super) manifest: GuardManifest,
    pub(super) wasm_bytes: Vec<u8>,
}

pub(super) fn guard_publish_preflight(
    project_dir: &Path,
) -> Result<GuardPublishPreflight, CliError> {
    let manifest_path = project_dir.join("guard-manifest.yaml");
    let manifest_content = fs::read_to_string(&manifest_path)
        .map_err(|e| guard_io_error(format!("failed to read {}: {e}", manifest_path.display())))?;
    let manifest: GuardManifest = yaml_serde::from_str(&manifest_content)
        .map_err(|e| guard_yaml_error(format!("failed to parse guard-manifest.yaml: {e}")))?;

    let wit_world = manifest.wit_world.as_deref().unwrap_or(GUARD_WIT_WORLD);
    if wit_world != GUARD_WIT_WORLD {
        return Err(CliError::guard_error(format!(
            "guard publish requires wit_world {GUARD_WIT_WORLD}, got {wit_world}"
        )));
    }

    validate_publish_wasm_sha256(&manifest.wasm_sha256)?;

    let wasm_path = project_dir.join(Path::new(&manifest.wasm_path));
    let wasm_bytes = fs::read(&wasm_path).map_err(|e| {
        guard_io_error(format!(
            "failed to read wasm file {}: {e}",
            wasm_path.display()
        ))
    })?;
    let actual_sha256 = wasm_sha256_hex(&wasm_bytes);
    if actual_sha256 != manifest.wasm_sha256 {
        return Err(CliError::guard_error(format!(
            "guard publish preflight rejected guard-manifest.yaml: wasm_sha256 mismatch: expected {}, actual {}",
            manifest.wasm_sha256, actual_sha256
        )));
    }

    Ok(GuardPublishPreflight {
        manifest_content,
        manifest,
        wasm_bytes,
    })
}

fn validate_publish_wasm_sha256(value: &str) -> Result<(), CliError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CliError::guard_error(
            "guard publish preflight rejected guard-manifest.yaml: wasm_sha256 must be lowercase hex SHA-256 digest (64 characters)"
                .to_string(),
        ));
    }
    if value.bytes().any(|byte| matches!(byte, b'A'..=b'F')) {
        return Err(CliError::guard_error(
            "guard publish preflight rejected guard-manifest.yaml: wasm_sha256 must be lowercase hex SHA-256 digest (64 characters)"
                .to_string(),
        ));
    }
    Ok(())
}

fn wasm_sha256_hex(wasm_bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(wasm_bytes))
}

pub(crate) struct GuardPullCommand<'a> {
    pub reference: &'a str,
    pub name: &'a str,
    pub version: &'a str,
    pub signer: &'a str,
    pub trusted_keys: &'a [String],
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub allow_http_registry: Vec<String>,
}

pub(crate) fn cmd_guard_pull(command: GuardPullCommand<'_>) -> Result<(), CliError> {
    let reference = command
        .reference
        .parse::<GuardOciRef>()
        .map_err(|e| CliError::guard_error(e.to_string()))?;
    let blocklist = GuardDigestBlocklist::from_environment()
        .map_err(|e| CliError::guard_error(format!("failed to load guard blocklist: {e}")))?;
    if blocklist
        .is_blocklisted(reference.digest().as_str())
        .map_err(|e| CliError::guard_error(format!("failed to check guard blocklist: {e}")))?
    {
        return Err(CliError::guard_error(format!(
            "{E_GUARD_DIGEST_BLOCKLISTED}: guard digest {} is blocklisted",
            reference.digest()
        )));
    }
    let signer = chio_core::crypto::KeyId::from_hex(command.signer)
        .map_err(|e| CliError::guard_error(format!("--signer must be a 64 hex key id: {e}")))?;
    let trusted = crate::guards::sign::trusted_guard_module_keys(command.trusted_keys)?;
    let credentials = registry_credentials(command.username, command.password);
    let cache = GuardCache::from_environment().map_err(|e| CliError::guard_error(e.to_string()))?;
    let client = GuardRegistryClient::try_new(GuardRegistryConfig {
        allow_http_registries: command.allow_http_registry,
        ..GuardRegistryConfig::default()
    })
    .map_err(|e| CliError::guard_error(e.to_string()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::cli_other_error(format!("failed to create pull runtime: {e}")))?;
    let response = runtime
        .block_on(client.pull_guard_to_cache(GuardPullRequest {
            reference: &reference,
            credentials: &credentials,
            cache: &cache,
            expected: GuardModuleExpectation {
                name: command.name,
                version: command.version,
                signer: &signer,
                trusted: &trusted,
            },
        }))
        .map_err(|e| CliError::guard_error(e.to_string()))?;

    println!("pulled guard artifact");
    println!("reference:        {reference}");
    println!("digest:           {}", response.cached.digest);
    println!("manifest_digest:  {}", response.registry_manifest_digest);
    println!(
        "cache_dir:        {}",
        response.cached.layout.directory().display()
    );
    println!(
        "manifest_json:    {}",
        response.cached.layout.manifest_json_path().display()
    );
    println!(
        "config_json:      {}",
        response.cached.layout.config_json_path().display()
    );
    println!(
        "wit_bin:          {}",
        response.cached.layout.wit_bin_path().display()
    );
    println!(
        "module_wasm:      {}",
        response.cached.layout.module_wasm_path().display()
    );
    println!(
        "guard_manifest:   {}",
        response.cached.layout.guard_manifest_json_path().display()
    );

    Ok(())
}

fn registry_credentials(username: Option<&str>, password: Option<&str>) -> RegistryCredentials {
    match (username, password) {
        (Some(username), Some(password)) => RegistryCredentials::Basic {
            username: username.to_owned(),
            password: password.to_owned(),
        },
        _ => RegistryCredentials::Anonymous,
    }
}
