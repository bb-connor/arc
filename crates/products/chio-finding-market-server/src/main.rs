use std::fs::{File, Metadata, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use chio_control_plane::trust_control::finding_hosted_profile::FindingHostedProfile;
use chio_core_types::{canonical_json_bytes_from_str, PublicKey};
use chio_finding_hosted_edge::{
    serve_hosted_market_loopback_with_shutdown, HostedAuthenticator, HostedEdgeMetrics,
    HostedHttpServerConfig, HostedHttpServerState, HostedReleaseIdentity,
    HOSTED_RELEASE_IDENTITY_SCHEMA,
};
use chio_finding_market_store_postgres::{HostedPostgresConfig, PostgresFindingMarketStore};
use clap::Parser;
use nix::libc;
use zeroize::Zeroizing;

const MAX_PROFILE_BYTES: u64 = 4 * 1024 * 1024;
/// In-flight ceiling per edge replica; excess sheds to the proxy's retry.
const MAX_CONCURRENT_REQUESTS: usize = 1_024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const DEPLOYED_CANDIDATE_SHA_ENV: &str = "CHIO_FINDING_DEPLOYED_CANDIDATE_SHA";
const DEPLOYED_ARTIFACT_SHA256_ENV: &str = "CHIO_FINDING_DEPLOYED_ARTIFACT_SHA256";

#[derive(Debug, Parser)]
#[command(name = "chio-finding-market-server")]
#[command(about = "Serve the authenticated PostgreSQL cognition market")]
struct Args {
    #[arg(long)]
    profile: PathBuf,
}

#[derive(Debug, thiserror::Error)]
enum ServerError {
    #[error("hosted server profile is invalid: {0}")]
    Profile(String),
    /// Carries the environment variable name, never its value.
    #[error("hosted server secret is unavailable: {0}")]
    Secret(String),
    #[error("hosted server database is unavailable: {0}")]
    Database(String),
    #[error("hosted server authentication boundary is invalid: {0}")]
    Authentication(String),
    #[error("hosted server listener is unavailable: {0}")]
    Listener(std::io::Error),
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), ServerError> {
    let profile: FindingHostedProfile = read_profile(&args.profile)?;
    profile
        .validate()
        .map_err(|error| ServerError::Profile(error.to_string()))?;
    if !profile.listen.ip().is_loopback() {
        return Err(ServerError::Profile(
            "listen address must be loopback".to_owned(),
        ));
    }
    let trusted_proxy = profile
        .load_trusted_proxy()
        .map_err(|error| ServerError::Authentication(error.to_string()))?
        .ok_or_else(|| ServerError::Authentication("profile names no trusted proxy".to_owned()))?;
    let database_url = Zeroizing::new(
        std::env::var(&profile.database.runtime_url_env)
            .map_err(|_| ServerError::Secret(profile.database.runtime_url_env.clone()))?,
    );
    let max_jobs = i64::try_from(profile.database.max_jobs_per_tenant)
        .map_err(|_| ServerError::Profile("max_jobs_per_tenant exceeds i64".to_owned()))?;
    let database_config = HostedPostgresConfig::new(database_url.to_string())
        .and_then(|config| config.with_ca_certificate(&profile.database.ca_certificate_path))
        .and_then(|config| config.with_max_connections(profile.database.max_connections))
        .and_then(|config| {
            config.with_acquire_timeout(Duration::from_millis(
                profile.database.acquire_timeout_millis,
            ))
        })
        .and_then(|config| config.with_max_jobs_per_tenant(max_jobs))
        .map_err(|error| ServerError::Profile(error.to_string()))?;
    let store = Arc::new(
        PostgresFindingMarketStore::connect(&database_config)
            .await
            .map_err(|error| ServerError::Database(error.to_string()))?,
    );
    let authenticator = Arc::new(
        HostedAuthenticator::new(
            profile
                .authenticator_config()
                .map_err(|error| ServerError::Authentication(error.to_string()))?,
            store.clone(),
            Arc::new(
                profile
                    .load_api_key_pepper()
                    .map_err(|error| ServerError::Authentication(error.to_string()))?,
            ),
        )
        .map_err(|error| ServerError::Authentication(error.to_string()))?,
    );
    let release_identity = deployed_release_identity(&profile)?;
    let kernel_receipt_key = PublicKey::from_text(&profile.kernel_receipt_public_key)
        .map_err(|_| ServerError::Profile("kernelReceiptPublicKey is invalid".to_owned()))?;
    let penalty_authority_key = PublicKey::from_text(&profile.market.market_penalty.public_key)
        .map_err(|_| ServerError::Profile("market penalty publicKey is invalid".to_owned()))?;
    let state = HostedHttpServerState::new(
        HostedHttpServerConfig {
            public_endpoint: profile.public_endpoint.clone(),
            maximum_body_bytes: MAX_HTTP_BODY_BYTES,
            maximum_concurrent_requests: MAX_CONCURRENT_REQUESTS,
            penalty_authority_id: profile.market.market_penalty.authority_id.clone(),
            penalty_authority_key,
            kernel_receipt_key,
            release_identity,
        },
        authenticator,
        store,
        Arc::new(trusted_proxy),
        Arc::new(HostedEdgeMetrics::default()),
    )
    .map_err(|error| ServerError::Authentication(error.to_string()))?;
    let listener = tokio::net::TcpListener::bind(profile.listen)
        .await
        .map_err(ServerError::Listener)?;
    serve_hosted_market_loopback_with_shutdown(listener, state, shutdown_signal())
        .await
        .map_err(ServerError::Listener)
}

fn deployed_release_identity(
    profile: &FindingHostedProfile,
) -> Result<HostedReleaseIdentity, ServerError> {
    let candidate_sha = std::env::var(DEPLOYED_CANDIDATE_SHA_ENV)
        .map_err(|_| ServerError::Secret(DEPLOYED_CANDIDATE_SHA_ENV.to_owned()))?;
    let artifact_sha256 = std::env::var(DEPLOYED_ARTIFACT_SHA256_ENV)
        .map_err(|_| ServerError::Secret(DEPLOYED_ARTIFACT_SHA256_ENV.to_owned()))?;
    validate_deployed_binding(
        &profile.release.candidate_sha,
        &profile.release.artifact_sha256,
        &candidate_sha,
        &artifact_sha256,
    )?;
    Ok(HostedReleaseIdentity {
        schema: HOSTED_RELEASE_IDENTITY_SCHEMA.to_owned(),
        deployment_id: profile.deployment_id.clone(),
        candidate_sha,
        artifact_sha256,
        configuration_revision: profile.release.configuration_revision.clone(),
    })
}

fn validate_deployed_binding(
    expected_candidate_sha: &str,
    expected_artifact_sha256: &str,
    deployed_candidate_sha: &str,
    deployed_artifact_sha256: &str,
) -> Result<(), ServerError> {
    if deployed_candidate_sha != expected_candidate_sha
        || deployed_artifact_sha256 != expected_artifact_sha256
    {
        return Err(ServerError::Profile(
            "deployed candidate or artifact digest differs from the profile release".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
async fn shutdown_signal() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    if result.is_err() {
                        let _ = terminate.recv().await;
                    }
                }
                _ = terminate.recv() => {}
            }
        }
        Err(_) => {
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

fn read_profile<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, ServerError> {
    if !path.is_absolute() {
        return Err(ServerError::Profile(
            "profile path must be absolute".to_owned(),
        ));
    }
    let (mut file, metadata) = open_private_regular(path)?;
    if metadata.len() == 0 || metadata.len() > MAX_PROFILE_BYTES {
        return Err(ServerError::Profile(
            "profile file is empty or exceeds the size bound".to_owned(),
        ));
    }
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| ServerError::Profile("profile bytes failed a read gate".to_owned()))?;
    let mut bytes = Vec::with_capacity(capacity);
    file.by_ref()
        .take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ServerError::Profile("profile bytes failed a read gate".to_owned()))?;
    let bytes_len = u64::try_from(bytes.len())
        .map_err(|_| ServerError::Profile("profile bytes failed a read gate".to_owned()))?;
    if bytes_len != metadata.len() || bytes_len > MAX_PROFILE_BYTES {
        return Err(ServerError::Profile(
            "profile file failed a private-regular-file gate".to_owned(),
        ));
    }
    let raw = std::str::from_utf8(&bytes)
        .map_err(|_| ServerError::Profile("profile bytes failed a read gate".to_owned()))?;
    if canonical_json_bytes_from_str(raw)
        .map_err(|_| ServerError::Profile("profile bytes failed a read gate".to_owned()))?
        != bytes
    {
        return Err(ServerError::Profile(
            "profile file failed a private-regular-file gate".to_owned(),
        ));
    }
    serde_json::from_slice(&bytes).map_err(|error| ServerError::Profile(error.to_string()))
}

fn open_private_regular(path: &Path) -> Result<(File, Metadata), ServerError> {
    let before = std::fs::symlink_metadata(path)
        .map_err(|_| ServerError::Profile("profile bytes failed a read gate".to_owned()))?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.mode() & 0o077 != 0
        || before.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(ServerError::Profile(
            "profile file failed a private-regular-file gate".to_owned(),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ServerError::Profile("profile bytes failed a read gate".to_owned()))?;
    let after = file
        .metadata()
        .map_err(|_| ServerError::Profile("profile bytes failed a read gate".to_owned()))?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.is_file()
        || after.mode() & 0o077 != 0
        || after.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(ServerError::Profile(
            "profile file failed a private-regular-file gate".to_owned(),
        ));
    }
    Ok((file, after))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    use super::*;

    fn private_file(path: &Path, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap_or_else(|error| panic!("test file create failed: {error}"));
        file.write_all(bytes)
            .unwrap_or_else(|error| panic!("test file write failed: {error}"));
    }

    #[test]
    fn profile_reader_rejects_relative_paths_before_io() {
        assert!(matches!(
            read_profile::<serde_json::Value>(Path::new("profile.json")),
            Err(ServerError::Profile(_))
        ));
    }

    #[test]
    fn public_errors_carry_causes_but_never_secret_values() {
        assert_eq!(
            ServerError::Database("pool timed out".to_owned()).to_string(),
            "hosted server database is unavailable: pool timed out"
        );
        let secret = ServerError::Secret("CHIO_TEST_URL_ENV".to_owned()).to_string();
        assert!(secret.contains("CHIO_TEST_URL_ENV"));
    }

    #[test]
    fn deployed_release_binding_rejects_candidate_or_artifact_drift() {
        let candidate = "a".repeat(40);
        let artifact = "b".repeat(64);
        assert!(validate_deployed_binding(&candidate, &artifact, &candidate, &artifact).is_ok());
        assert!(
            validate_deployed_binding(&candidate, &artifact, &"c".repeat(40), &artifact).is_err()
        );
        assert!(
            validate_deployed_binding(&candidate, &artifact, &candidate, &"d".repeat(64)).is_err()
        );
    }

    #[test]
    fn profile_reader_requires_private_canonical_regular_file() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test directory create failed: {error}"));
        let profile = directory.path().join("profile.json");
        private_file(&profile, b"{}");
        assert_eq!(
            read_profile::<serde_json::Value>(&profile)
                .unwrap_or_else(|error| panic!("private profile read failed: {error}")),
            serde_json::json!({})
        );
        std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o640))
            .unwrap_or_else(|error| panic!("test permissions failed: {error}"));
        assert!(matches!(
            read_profile::<serde_json::Value>(&profile),
            Err(ServerError::Profile(_))
        ));
    }

    #[test]
    fn profile_reader_rejects_symlink_and_oversized_input() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test directory create failed: {error}"));
        let target = directory.path().join("target.json");
        private_file(&target, b"{}");
        let link = directory.path().join("profile.json");
        std::os::unix::fs::symlink(&target, &link)
            .unwrap_or_else(|error| panic!("test symlink failed: {error}"));
        assert!(matches!(
            read_profile::<serde_json::Value>(&link),
            Err(ServerError::Profile(_))
        ));

        let oversized = directory.path().join("oversized.json");
        private_file(&oversized, b"{");
        OpenOptions::new()
            .write(true)
            .open(&oversized)
            .and_then(|file| file.set_len(MAX_PROFILE_BYTES + 1))
            .unwrap_or_else(|error| panic!("test sparse file failed: {error}"));
        assert!(matches!(
            read_profile::<serde_json::Value>(&oversized),
            Err(ServerError::Profile(_))
        ));
    }
}
