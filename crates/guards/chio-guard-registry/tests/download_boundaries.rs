//! The production OCI reader must bound the actual HTTP body before retaining it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use chio_guard_registry::{
    GuardArtifactConfig, GuardCache, GuardModuleExpectation, GuardOciRef, GuardPublishArtifact,
    GuardPublishArtifactInput, GuardPullRequest, GuardRegistryClient, GuardRegistryConfig,
    GuardRegistryError, RegistryCredentials,
};
use common::{Publisher, NAME, PUBLISHER_SEED, VERSION};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Registry {
    authority: String,
    server: JoinHandle<()>,
}

impl Registry {
    async fn start(routes: BTreeMap<String, Vec<u8>>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let authority = listener.local_addr()?.to_string();
        let routes = Arc::new(routes);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0; 1024];
                    while request.len() < 32 * 1024
                        && !request.windows(4).any(|bytes| bytes == b"\r\n\r\n")
                    {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(len) => request.extend_from_slice(&buffer[..len]),
                        }
                    }
                    let request = String::from_utf8_lossy(&request);
                    let path = request.split_whitespace().nth(1).unwrap_or("");
                    if let Some(response) = routes.get(path) {
                        let _ = stream.write_all(response).await;
                    } else {
                        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    }
                });
            }
        });
        Ok(Self { authority, server })
    }

    fn client(&self) -> Result<GuardRegistryClient, GuardRegistryError> {
        GuardRegistryClient::try_new(GuardRegistryConfig {
            allow_http_registries: vec![self.authority.clone()],
            ..Default::default()
        })
    }

    fn reference(&self, digest: &str) -> Result<GuardOciRef, GuardRegistryError> {
        format!("oci://{}/guards/test@{digest}", self.authority).parse()
    }

    async fn pull(
        &self,
        digest: &str,
    ) -> Result<chio_guard_registry::PulledGuardArtifact, GuardRegistryError> {
        self.client()?
            .pull_guard_artifact(&self.reference(digest)?, &RegistryCredentials::Anonymous)
            .await
    }

    async fn pull_to_cache(
        &self,
        digest: &str,
        cache: &GuardCache,
        expected: GuardModuleExpectation<'_>,
    ) -> Result<chio_guard_registry::GuardPullResponse, GuardRegistryError> {
        let reference = self.reference(digest)?;
        self.client()?
            .pull_guard_to_cache(GuardPullRequest {
                reference: &reference,
                credentials: &RegistryCredentials::Anonymous,
                cache,
                expected,
            })
            .await
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
fn manifest_path(digest: &str) -> String {
    format!("/v2/guards/test/manifests/{digest}")
}
fn blob_path(digest: &str) -> String {
    format!("/v2/guards/test/blobs/{digest}")
}
fn response(bytes: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    )
    .into_bytes();
    response.extend_from_slice(bytes);
    response
}
const MODULE: &[u8] = b"wasm";

fn publisher() -> Publisher {
    Publisher::from_seed(PUBLISHER_SEED)
}

fn guard_manifest() -> Vec<u8> {
    common::guard_manifest_yaml(MODULE, &publisher().id)
}

fn artifact() -> Result<GuardPublishArtifact, GuardRegistryError> {
    let signed = publisher().sign(MODULE, NAME, VERSION);
    GuardPublishArtifact::build(GuardPublishArtifactInput {
        wit: b"wit".to_vec(),
        module: MODULE.to_vec(),
        manifest: guard_manifest(),
        config: GuardArtifactConfig::new(signed, 1, 65536, "fixture"),
    })
}
fn routes(artifact: &GuardPublishArtifact) -> TestResult<(String, BTreeMap<String, Vec<u8>>)> {
    let manifest = serde_json::to_vec(&artifact.manifest)?;
    let hash = digest(&manifest);
    let mut routes = BTreeMap::from([
        (manifest_path(&hash), response(&manifest)),
        (
            blob_path(&artifact.manifest.config.digest),
            response(&artifact.config.data),
        ),
    ]);
    for layer in &artifact.layers {
        routes.insert(blob_path(&digest(&layer.data)), response(&layer.data));
    }
    Ok((hash, routes))
}

#[tokio::test]
async fn downloads_digest_pinned_artifact_through_bounded_transport() -> TestResult {
    let artifact = artifact()?;
    let (hash, routes) = routes(&artifact)?;
    let registry = Registry::start(routes).await?;
    let pulled = registry.pull(&hash).await?;
    assert_eq!(pulled.module.data, MODULE);
    assert_eq!(pulled.wit.data, b"wit");
    assert_eq!(pulled.manifest.data, guard_manifest());
    Ok(())
}

#[tokio::test]
async fn registry_pull_admits_signed_module_then_offline_cache_reverifies() -> TestResult {
    let artifact = artifact()?;
    let (hash, routes) = routes(&artifact)?;
    let registry = Registry::start(routes).await?;
    let temp = common::tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let publisher = publisher();
    let trusted = publisher.trust();
    let expected = GuardModuleExpectation {
        name: NAME,
        version: VERSION,
        signer: &publisher.id,
        trusted: &trusted,
    };

    let pulled = registry.pull_to_cache(&hash, &cache, expected).await?;
    assert_eq!(pulled.admission.module().bytes(), MODULE);
    assert_eq!(pulled.admission.signer(), &publisher.id);
    assert_eq!(pulled.admission.module_sha256(), common::sha256_hex(MODULE));

    let offline = chio_guard_registry::load_guard_with_policy(
        chio_guard_registry::GuardOfflineLoadRequest {
            cache: &cache,
            digest: &pulled.cached.digest,
            network: chio_guard_registry::GuardNetworkState::Offline,
            expected,
        },
    )?;
    assert_eq!(offline.admission.module().bytes(), MODULE);
    assert_eq!(offline.admission.signer(), &publisher.id);
    Ok(())
}

#[tokio::test]
async fn registry_pull_refuses_untrusted_module_before_cache_write() -> TestResult {
    let artifact = artifact()?;
    let (hash, routes) = routes(&artifact)?;
    let registry = Registry::start(routes).await?;
    let temp = common::tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let publisher = publisher();
    let other_trust = Publisher::from_seed(42).trust();

    let result = registry
        .pull_to_cache(
            &hash,
            &cache,
            GuardModuleExpectation {
                name: NAME,
                version: VERSION,
                signer: &publisher.id,
                trusted: &other_trust,
            },
        )
        .await;
    assert!(
        matches!(result, Err(GuardRegistryError::GuardModuleRefused(_))),
        "an untrusted publisher must be refused at pull, got {result:?}"
    );
    assert!(
        !cache.root().exists(),
        "a refused pull must not write a cache entry"
    );
    Ok(())
}

#[tokio::test]
async fn rejects_manifest_content_length_before_body_retention() -> TestResult {
    let hash = digest(b"oversized");
    let routes = BTreeMap::from([(
        manifest_path(&hash),
        b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\nConnection: close\r\n\r\n".to_vec(),
    )]);
    let registry = Registry::start(routes).await?;
    assert!(matches!(
        registry.pull(&hash).await,
        Err(GuardRegistryError::ReferrersEgress { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn rejects_streaming_blob_over_descriptor_size_without_content_length() -> TestResult {
    let artifact = artifact()?;
    let (hash, mut routes) = routes(&artifact)?;
    // Descriptor permits 3 bytes. A chunked 4-byte body must fail in transport,
    // before the descriptor's post-download size and digest checks.
    routes.insert(blob_path(&artifact.manifest.layers[0].digest),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nwi\r\n2\r\nt!\r\n0\r\n\r\n".to_vec());
    let registry = Registry::start(routes).await?;
    assert!(matches!(
        registry.pull(&hash).await,
        Err(GuardRegistryError::ReferrersEgress { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn rejects_original_manifest_duplicates_even_when_digest_matches() -> TestResult {
    let body = br#"{"unknown":{"private-marker":1,"private-marker":2}}"#;
    let hash = digest(body);
    let registry =
        Registry::start(BTreeMap::from([(manifest_path(&hash), response(body))])).await?;
    match registry.pull(&hash).await {
        Err(GuardRegistryError::Input(error)) => {
            assert!(!format!("{error:?} {error}").contains("private-marker"));
            assert!(std::error::Error::source(&error).is_some());
        }
        other => panic!("duplicate manifest unexpectedly accepted or wrong failure: {other:?}"),
    }
    Ok(())
}

#[tokio::test]
async fn rejects_oversized_descriptor_before_fetching_blobs() -> TestResult {
    let mut artifact = artifact()?;
    artifact.manifest.layers[0].size = 64 * 1024 * 1024 + 1;
    let bytes = serde_json::to_vec(&artifact.manifest)?;
    let hash = digest(&bytes);
    let registry =
        Registry::start(BTreeMap::from([(manifest_path(&hash), response(&bytes))])).await?;
    assert!(matches!(
        registry.pull(&hash).await,
        Err(GuardRegistryError::InvalidClientConfig(
            "guard artifact exceeds aggregate byte limit"
        ))
    ));
    Ok(())
}
