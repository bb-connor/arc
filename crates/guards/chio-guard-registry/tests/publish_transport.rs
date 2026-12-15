//! Publish goes through the chio-egress-contract client: monolithic blob
//! uploads, a tagged manifest PUT and a `pull,push` bearer token. Every
//! unexpected answer fails the publish.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chio_guard_registry::{
    GuardArtifactConfig, GuardCache, GuardModuleExpectation, GuardOciRef, GuardPublishArtifact,
    GuardPublishArtifactInput, GuardPublishRef, GuardPullRequest, GuardRegistryClient,
    GuardRegistryConfig, GuardRegistryError, RegistryCredentials,
};
use common::{Publisher, NAME, PUBLISHER_SEED, VERSION};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const MODULE: &[u8] = b"wasm";
const TOKEN: &str = "test-token";
const REPO_PREFIX: &str = "/v2/guards/test";

#[derive(Default)]
struct State {
    blobs: BTreeMap<String, Vec<u8>>,
    manifests: BTreeMap<String, Vec<u8>>,
    uploads: u32,
    require_bearer: bool,
    fail_manifest_put: bool,
    location_override: Option<String>,
    token_scopes: Vec<String>,
    requests: Vec<String>,
}

struct FakeRegistry {
    authority: String,
    state: Arc<Mutex<State>>,
    server: JoinHandle<()>,
}

impl FakeRegistry {
    async fn start(state: State) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let authority = listener.local_addr()?.to_string();
        let state = Arc::new(Mutex::new(state));
        let shared = Arc::clone(&state);
        let realm = format!("http://{authority}/token");
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let shared = Arc::clone(&shared);
                let realm = realm.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, &shared, &realm).await;
                });
            }
        });
        Ok(Self {
            authority,
            state,
            server,
        })
    }

    fn client(&self) -> GuardRegistryClient {
        GuardRegistryClient::try_new(GuardRegistryConfig {
            allow_http_registries: vec![self.authority.clone()],
        })
        .unwrap()
    }

    fn publish_ref(&self) -> GuardPublishRef {
        format!("oci://{}/guards/test:v1", self.authority)
            .parse()
            .unwrap()
    }

    fn pull_ref(&self, digest: &str) -> GuardOciRef {
        format!("oci://{}/guards/test@{digest}", self.authority)
            .parse()
            .unwrap()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

impl Drop for FakeRegistry {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct Request {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut data = Vec::new();
    let mut buffer = [0; 4096];
    let header_end = loop {
        if let Some(end) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break end + 4;
        }
        if data.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return None,
            Ok(len) => data.extend_from_slice(&buffer[..len]),
        }
    };
    let head = String::from_utf8_lossy(&data[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split_whitespace();
    let method = request_line.next()?.to_owned();
    let target = request_line.next()?.to_owned();
    let headers: BTreeMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut body = data[header_end..].to_vec();
    while body.len() < length {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return None,
            Ok(len) => body.extend_from_slice(&buffer[..len]),
        }
    }
    Some(Request {
        method,
        target,
        headers,
        body,
    })
}

fn reply(status: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (key, value) in headers {
        out.push_str(&format!("{key}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn query_value(target: &str, key: &str) -> Option<String> {
    let (_, query) = target.split_once('?')?;
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| {
            value
                .replace("%3A", ":")
                .replace("%3a", ":")
                .replace("%2C", ",")
                .replace("%2c", ",")
        })
    })
}

fn route(request: &Request, state: &mut State, realm: &str) -> Vec<u8> {
    state
        .requests
        .push(format!("{} {}", request.method, request.target));
    let path = request.target.split('?').next().unwrap_or("");
    if path == "/token" {
        if let Some(scope) = query_value(&request.target, "scope") {
            state.token_scopes.push(scope);
        }
        return reply(
            "200 OK",
            &[],
            format!("{{\"token\":\"{TOKEN}\"}}").as_bytes(),
        );
    }
    if state.require_bearer
        && request.headers.get("authorization").map(String::as_str)
            != Some(&format!("Bearer {TOKEN}"))
    {
        return reply(
            "401 Unauthorized",
            &[(
                "WWW-Authenticate",
                format!("Bearer realm=\"{realm}\",service=\"fake\""),
            )],
            b"",
        );
    }
    let Some(rest) = path.strip_prefix(REPO_PREFIX) else {
        return reply("404 Not Found", &[], b"");
    };
    match (request.method.as_str(), rest) {
        ("POST", "/blobs/uploads/") => {
            state.uploads += 1;
            let location = state.location_override.clone().unwrap_or_else(|| {
                format!("{REPO_PREFIX}/blobs/uploads/{}?_state=s", state.uploads)
            });
            reply("202 Accepted", &[("Location", location)], b"")
        }
        ("PUT", upload) if upload.starts_with("/blobs/uploads/") => {
            let Some(digest) = query_value(&request.target, "digest") else {
                return reply("400 Bad Request", &[], b"");
            };
            if digest != format!("sha256:{:x}", Sha256::digest(&request.body)) {
                return reply("400 Bad Request", &[], b"");
            }
            state.blobs.insert(digest, request.body.clone());
            reply("201 Created", &[], b"")
        }
        ("PUT", manifest) if manifest.starts_with("/manifests/") => {
            if state.fail_manifest_put {
                return reply("500 Internal Server Error", &[], b"");
            }
            let digest = format!("sha256:{:x}", Sha256::digest(&request.body));
            let tag = manifest.trim_start_matches("/manifests/").to_owned();
            state.manifests.insert(tag, request.body.clone());
            state.manifests.insert(digest.clone(), request.body.clone());
            reply("201 Created", &[("Docker-Content-Digest", digest)], b"")
        }
        ("GET", manifest) if manifest.starts_with("/manifests/") => {
            let key = manifest.trim_start_matches("/manifests/");
            match state.manifests.get(key) {
                Some(body) => reply("200 OK", &[], body),
                None => reply("404 Not Found", &[], b""),
            }
        }
        ("GET", blob) if blob.starts_with("/blobs/") => {
            let key = blob.trim_start_matches("/blobs/");
            match state.blobs.get(key) {
                Some(body) => reply("200 OK", &[], body),
                None => reply("404 Not Found", &[], b""),
            }
        }
        _ => reply("404 Not Found", &[], b""),
    }
}

async fn serve(mut stream: TcpStream, state: &Mutex<State>, realm: &str) -> Option<()> {
    let request = read_request(&mut stream).await?;
    let response = {
        let mut state = state.lock().ok()?;
        route(&request, &mut state, realm)
    };
    stream.write_all(&response).await.ok()
}

fn publisher() -> Publisher {
    Publisher::from_seed(PUBLISHER_SEED)
}

fn artifact() -> GuardPublishArtifact {
    let publisher = publisher();
    GuardPublishArtifact::build(GuardPublishArtifactInput {
        wit: b"wit".to_vec(),
        module: MODULE.to_vec(),
        manifest: common::guard_manifest_yaml(MODULE, &publisher.id),
        config: GuardArtifactConfig::new(publisher.sign(MODULE, NAME, VERSION), 1, 65_536, "fx"),
    })
    .unwrap()
}

#[tokio::test]
async fn publish_then_pull_round_trips_through_egress_client() -> TestResult {
    let registry = FakeRegistry::start(State::default()).await?;
    let artifact = artifact();
    let sent_manifest = serde_json::to_vec(&artifact.manifest)?;

    let publish = registry
        .client()
        .publish_guard_artifact(
            &registry.publish_ref(),
            artifact,
            &RegistryCredentials::Anonymous,
        )
        .await?;
    assert_eq!(
        publish.manifest_digest,
        format!("sha256:{:x}", Sha256::digest(&sent_manifest))
    );
    assert!(publish.config_url.ends_with(&publish.config_digest));
    assert!(publish
        .manifest_url
        .ends_with("/v2/guards/test/manifests/v1"));
    assert_eq!(registry.state().blobs.len(), 4);
    assert_eq!(registry.state().manifests.get("v1"), Some(&sent_manifest));

    let temp = common::tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let publisher = publisher();
    let trusted = publisher.trust();
    let reference = registry.pull_ref(&publish.manifest_digest);
    let pulled = registry
        .client()
        .pull_guard_to_cache(GuardPullRequest {
            reference: &reference,
            credentials: &RegistryCredentials::Anonymous,
            cache: &cache,
            expected: GuardModuleExpectation {
                name: NAME,
                version: VERSION,
                signer: &publisher.id,
                trusted: &trusted,
            },
        })
        .await?;
    assert_eq!(pulled.admission.module().bytes(), MODULE);
    Ok(())
}

#[tokio::test]
async fn publish_answers_bearer_challenge_with_pull_push_scope() -> TestResult {
    let registry = FakeRegistry::start(State {
        require_bearer: true,
        ..State::default()
    })
    .await?;

    registry
        .client()
        .publish_guard_artifact(
            &registry.publish_ref(),
            artifact(),
            &RegistryCredentials::Anonymous,
        )
        .await?;

    let state = registry.state();
    assert_eq!(state.token_scopes, vec!["repository:guards/test:pull,push"]);
    assert_eq!(state.blobs.len(), 4);
    assert!(state.manifests.contains_key("v1"));
    Ok(())
}

#[tokio::test]
async fn publish_fails_closed_on_unexpected_manifest_status() -> TestResult {
    let registry = FakeRegistry::start(State {
        fail_manifest_put: true,
        ..State::default()
    })
    .await?;

    let result = registry
        .client()
        .publish_guard_artifact(
            &registry.publish_ref(),
            artifact(),
            &RegistryCredentials::Anonymous,
        )
        .await;

    assert!(
        matches!(result, Err(GuardRegistryError::PublishRejected { .. })),
        "{result:?}"
    );
    assert!(registry.state().manifests.is_empty());
    Ok(())
}

#[tokio::test]
async fn publish_refuses_upload_location_on_another_origin() -> TestResult {
    let registry = FakeRegistry::start(State {
        location_override: Some("http://uploads.example.invalid/session".to_owned()),
        ..State::default()
    })
    .await?;

    let result = registry
        .client()
        .publish_guard_artifact(
            &registry.publish_ref(),
            artifact(),
            &RegistryCredentials::Basic {
                username: "user".to_owned(),
                password: "secret".to_owned(),
            },
        )
        .await;

    assert!(
        matches!(result, Err(GuardRegistryError::PublishRejected { .. })),
        "{result:?}"
    );
    let state = registry.state();
    assert!(state.blobs.is_empty());
    assert!(state.requests.iter().all(|line| !line.starts_with("PUT")));
    Ok(())
}

#[tokio::test]
async fn publish_refuses_descriptors_that_do_not_name_the_blobs() -> TestResult {
    let registry = FakeRegistry::start(State::default()).await?;
    let mut artifact = artifact();
    artifact.layers[1].data = b"other module".to_vec();

    let result = registry
        .client()
        .publish_guard_artifact(
            &registry.publish_ref(),
            artifact,
            &RegistryCredentials::Anonymous,
        )
        .await;

    assert!(
        matches!(result, Err(GuardRegistryError::PublishArtifactMismatch(_))),
        "{result:?}"
    );
    assert!(registry.state().requests.is_empty());
    Ok(())
}
