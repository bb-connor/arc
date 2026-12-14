#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::convert::TryFrom;
use std::fs;
use std::path::Path;
use std::time::Duration;

use chio_guard_registry::{
    load_guard_with_policy, GuardArtifactConfig, GuardCache, GuardLoadEventResult,
    GuardLoadSource, GuardModuleExpectation, GuardNetworkState, GuardOciRef,
    GuardOfflineLoadError, GuardOfflineLoadRequest, GuardPublishArtifact,
    GuardPublishArtifactInput, GuardPublishRef, GuardPullRequest, GuardRegistryClient,
    GuardRegistryConfig, GuardRegistryError, RegistryCredentials, Sha256Digest,
};
use common::{Publisher, NAME, PUBLISHER_SEED, VERSION};
use oci_distribution::client::{Client, ClientConfig, ClientProtocol};
use oci_distribution::secrets::RegistryAuth;
use oci_distribution::Reference;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::GenericImage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, Instant};

type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const ZOT_IMAGE: &str = "ghcr.io/project-zot/zot";
const ZOT_TAG: &str = "v2.1.10";
const ZOT_PORT: u16 = 5000;
const REPOSITORY: &str = "chio/guard-registry/zot-integration";
const TAG: &str = "suite";
const OFFLINE_MISS_DIGEST: &str =
    "sha256:9999999999999999999999999999999999999999999999999999999999999999";
const WIT_BYTES: &[u8] = b"package chio:guard@0.2.0;";
const MODULE_BYTES: &[u8] = b"\0asm\x01\0\0\0zot integration module";

#[ignore = "requires a Docker daemon and pulls ghcr.io/project-zot/zot"]
#[tokio::test]
async fn zot_publish_pull_verify_and_offline_paths() -> TestResult<()> {
    let registry = start_zot_registry().await?;
    let credentials = RegistryCredentials::Anonymous;
    let client = registry.guard_client()?;
    let publish_ref = registry.publish_ref()?;
    let publisher = Publisher::from_seed(PUBLISHER_SEED);
    let artifact = guard_artifact(&publisher)?;

    let publish = client
        .publish_guard_artifact(&publish_ref, artifact, &credentials)
        .await?;
    assert!(publish.config_url.contains(&publish.config_digest));
    assert!(publish.manifest_url.contains(REPOSITORY));

    let digest = registry.manifest_digest().await?;
    let pull_ref = registry.pull_ref(&digest)?;
    let trusted = publisher.trust();
    let expected = GuardModuleExpectation {
        name: NAME,
        version: VERSION,
        signer: &publisher.id,
        trusted: &trusted,
    };

    // An untrusted publisher is refused at pull and nothing is cached.
    let refused_temp = tempfile::tempdir()?;
    let refused_cache = GuardCache::from_cache_home(refused_temp.path());
    let other_trust = Publisher::from_seed(42).trust();
    let refused = client
        .pull_guard_to_cache(GuardPullRequest {
            reference: &pull_ref,
            credentials: &credentials,
            cache: &refused_cache,
            expected: GuardModuleExpectation {
                trusted: &other_trust,
                ..expected
            },
        })
        .await;
    assert!(matches!(
        refused,
        Err(GuardRegistryError::GuardModuleRefused(_))
    ));
    assert!(!refused_cache.root().exists());

    let cache_temp = tempfile::tempdir()?;
    let cache = GuardCache::from_cache_home(cache_temp.path());
    let pull = client
        .pull_guard_to_cache(GuardPullRequest {
            reference: &pull_ref,
            credentials: &credentials,
            cache: &cache,
            expected,
        })
        .await?;

    assert_eq!(pull.registry_manifest_digest, digest);
    assert_eq!(read(&pull.cached.layout.wit_bin_path())?, WIT_BYTES);
    assert_eq!(read(&pull.cached.layout.module_wasm_path())?, MODULE_BYTES);
    assert_eq!(pull.admission.module().bytes(), MODULE_BYTES);
    assert_eq!(pull.admission.signer(), &publisher.id);

    let load = load_guard_with_policy(GuardOfflineLoadRequest {
        cache: &cache,
        digest: pull_ref.digest(),
        network: GuardNetworkState::Offline,
        expected,
    })?;
    assert_eq!(load.event.result, GuardLoadEventResult::Allow);
    assert_eq!(load.event.source, GuardLoadSource::OfflineCache);
    assert_eq!(load.event.reason, None);
    assert_eq!(load.admission.module().bytes(), MODULE_BYTES);

    // Changed cached bytes are refused on the next load.
    let mut tampered = MODULE_BYTES.to_vec();
    tampered.push(b'!');
    fs::write(pull.cached.layout.module_wasm_path(), &tampered)?;
    let reload = load_guard_with_policy(GuardOfflineLoadRequest {
        cache: &cache,
        digest: pull_ref.digest(),
        network: GuardNetworkState::Offline,
        expected,
    });
    assert!(matches!(
        reload,
        Err(GuardOfflineLoadError::CacheIntegrityDenied { .. })
    ));

    let miss_digest = parse_digest(OFFLINE_MISS_DIGEST)?;
    let miss = load_guard_with_policy(GuardOfflineLoadRequest {
        cache: &cache,
        digest: &miss_digest,
        network: GuardNetworkState::Offline,
        expected,
    });
    match miss {
        Err(GuardOfflineLoadError::OfflineCacheMiss { digest, event, .. }) => {
            assert_eq!(digest, OFFLINE_MISS_DIGEST);
            assert_eq!(event.result, GuardLoadEventResult::Deny);
            assert_eq!(event.source, GuardLoadSource::OfflineCache);
            assert_eq!(event.reason.as_deref(), Some("offline-cache-miss"));
        }
        other => panic!("expected offline cache miss, got {other:?}"),
    }

    Ok(())
}

struct ZotRegistry {
    registry: String,
    _container: testcontainers::ContainerAsync<GenericImage>,
}

impl ZotRegistry {
    fn guard_client(&self) -> Result<GuardRegistryClient, GuardRegistryError> {
        GuardRegistryClient::try_new(GuardRegistryConfig {
            allow_http_registries: vec![self.registry.clone()],
            ..GuardRegistryConfig::default()
        })
    }

    fn publish_ref(&self) -> Result<GuardPublishRef, GuardRegistryError> {
        format!("oci://{}/{REPOSITORY}:{TAG}", self.registry).parse::<GuardPublishRef>()
    }

    fn pull_ref(&self, digest: &str) -> Result<GuardOciRef, GuardRegistryError> {
        format!("oci://{}/{REPOSITORY}@{digest}", self.registry).parse::<GuardOciRef>()
    }

    async fn manifest_digest(&self) -> TestResult<String> {
        let reference = format!("{}/{REPOSITORY}:{TAG}", self.registry).parse::<Reference>()?;
        let client = Client::try_from(ClientConfig {
            protocol: ClientProtocol::HttpsExcept(vec![self.registry.clone()]),
            ..ClientConfig::default()
        })?;
        Ok(client
            .fetch_manifest_digest(&reference, &RegistryAuth::Anonymous)
            .await?)
    }
}

async fn start_zot_registry() -> TestResult<ZotRegistry> {
    let image = GenericImage::new(ZOT_IMAGE, ZOT_TAG)
        .with_exposed_port(ZOT_PORT.tcp())
        .with_wait_for(WaitFor::seconds(1));
    let container = image.start().await?;
    let host = container.get_host().await?;
    let host_port = container.get_host_port_ipv4(ZOT_PORT).await?;
    let registry = format!("{host}:{host_port}");
    wait_for_registry(&container, &registry).await?;

    Ok(ZotRegistry {
        registry,
        _container: container,
    })
}

async fn wait_for_registry(
    container: &testcontainers::ContainerAsync<GenericImage>,
    registry: &str,
) -> TestResult<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_error = None;

    while Instant::now() < deadline {
        match registry_api_ready(registry).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                last_error = Some(error);
                sleep(Duration::from_millis(250)).await;
            }
        }
    }

    let stdout = log_text(container.stdout_to_vec().await);
    let stderr = log_text(container.stderr_to_vec().await);
    let message = format!(
        "zot registry did not accept TCP connections at {registry}; last_error={last_error:?}; stdout={stdout}; stderr={stderr}"
    );
    Err(std::io::Error::new(std::io::ErrorKind::TimedOut, message).into())
}

async fn registry_api_ready(registry: &str) -> std::io::Result<()> {
    let mut stream = TcpStream::connect(registry).await?;
    let request = format!("GET /v2/ HTTP/1.1\r\nHost: {registry}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    if response.starts_with(b"HTTP/1.1 200")
        || response.starts_with(b"HTTP/1.1 202")
        || response.starts_with(b"HTTP/1.1 401")
    {
        Ok(())
    } else {
        let status = String::from_utf8_lossy(&response[..response.len().min(32)]);
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("registry API not ready at {registry}: {status}"),
        ))
    }
}

fn log_text(log_result: Result<Vec<u8>, testcontainers::TestcontainersError>) -> String {
    match log_result {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) => format!("failed to read logs: {error}"),
    }
}

fn guard_artifact(publisher: &Publisher) -> Result<GuardPublishArtifact, GuardRegistryError> {
    GuardPublishArtifact::build(GuardPublishArtifactInput {
        wit: WIT_BYTES.to_vec(),
        module: MODULE_BYTES.to_vec(),
        manifest: common::guard_manifest_yaml(MODULE_BYTES, &publisher.id),
        config: GuardArtifactConfig::new(
            publisher.sign(MODULE_BYTES, NAME, VERSION),
            5_000_000,
            16_777_216,
            "01HX0000000000000000000000",
        ),
    })
}

fn parse_digest(input: &str) -> Result<Sha256Digest, GuardRegistryError> {
    input.parse::<Sha256Digest>()
}

fn read(path: &Path) -> std::io::Result<Vec<u8>> {
    fs::read(path)
}
