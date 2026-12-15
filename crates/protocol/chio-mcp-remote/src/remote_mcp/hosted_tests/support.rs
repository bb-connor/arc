#![cfg(test)]
#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use chio_test_support::ctx::TestUnwrap as _;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::RemoteServeHttpConfig;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chio_core::crypto::Keypair;
use chio_manifest::{
    sign_manifest, ToolAnnotations, ToolDefinition, ToolManifest, TOOL_MANIFEST_SCHEMA,
};
use reqwest::blocking::{Client, Response};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, ORIGIN};
use serde_json::{json, Value};

static UNIQUE_TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Default)]
pub struct LifecycleTuning {
    pub session_db_path: Option<PathBuf>,
    pub idle_expiry_millis: Option<u64>,
    pub drain_grace_millis: Option<u64>,
    pub reaper_interval_millis: Option<u64>,
    pub clock: Option<Arc<crate::tests::OffsetClock>>,
}

#[derive(Debug)]
pub struct SessionHandle {
    pub id: String,
    pub protocol_version: String,
}

pub struct TestServer {
    pub base_url: String,
    pub client: Client,
    pub token: String,
    pub admin_token: String,
    pub receipt_db_path: PathBuf,
    _guard: ServerGuard,
}

/// Owns a hosted server thread. Dropping it stops the server and joins the
/// thread, so the listener, stores and runtime close with the test.
struct ServerGuard {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    result_rx: Receiver<Result<(), String>>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The first `len` of 32 OS CSPRNG bytes as lowercase hex.
fn random_hex(len: usize) -> String {
    use std::fmt::Write as _;
    crate::random_32().expect("OS entropy")[..len]
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

pub fn start_http_server(token: &str) -> TestServer {
    start_http_server_with_lifecycle_tuning(token, LifecycleTuning::default())
}

pub fn start_http_server_with_lifecycle_tuning(token: &str, tuning: LifecycleTuning) -> TestServer {
    let spawn_tuning = tuning.clone();
    let admin_token = format!("hosted-admin-{}", random_hex(32));
    start_server(
        token.to_string(),
        admin_token.clone(),
        tuning,
        |dir, listen| {
            spawn_static_bearer_server_thread(dir, listen, token, &admin_token, spawn_tuning)
        },
    )
}

pub fn start_jwt_http_server(
    jwt_public_key_hex: &str,
    issuer: &str,
    audience: &str,
    admin_token: &str,
) -> TestServer {
    start_server(
        // JWT sessions must supply their own authenticated user token.
        String::new(),
        admin_token.to_string(),
        LifecycleTuning::default(),
        |dir, listen| {
            spawn_jwt_http_server_thread(
                dir,
                listen,
                jwt_public_key_hex,
                issuer,
                audience,
                admin_token,
            )
        },
    )
}

pub fn start_local_oauth_http_server(admin_token: &str) -> TestServer {
    start_server(
        // OAuth sessions must supply the token issued by their grant flow.
        String::new(),
        admin_token.to_string(),
        LifecycleTuning::default(),
        |dir, listen| spawn_local_oauth_http_server_thread(dir, listen, admin_token),
    )
}

/// The client the hosted local OAuth flows register and authorize as.
pub fn local_oauth_test_client() -> crate::OAuthClientRegistration {
    crate::OAuthClientRegistration {
        client_id: "https://client.example/app".to_string(),
        redirect_uri: "http://localhost:7777/callback".to_string(),
        token_endpoint_auth: crate::TokenEndpointAuth::None,
    }
}

pub fn sign_jwt(keypair: &Keypair, claims: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "alg": "ML-DSA-87",
            "typ": "JWT"
        }))
        .expect("serialize JWT header"),
    );
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("serialize JWT claims"));
    let signing_input = format!("{header}.{payload}");
    let signature = URL_SAFE_NO_PAD.encode(
        keypair
            .sign_exempt(
                chio_core::crypto::ExemptFormat::JwsSigningInput,
                signing_input.as_bytes(),
            )
            .test_unwrap("sign JWT")
            .as_bytes(),
    );
    format!("{signing_input}.{signature}")
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before unix epoch")
        .as_secs()
}

fn start_server<F>(
    token: String,
    admin_token: String,
    _tuning: LifecycleTuning,
    spawn: F,
) -> TestServer
where
    F: FnOnce(&Path, SocketAddr) -> ServerGuard,
{
    let dir = unique_test_dir();
    create_private_test_directory(&dir);
    let listen = reserve_listen_addr();
    let client = build_client();
    let base_url = format!("http://{listen}");
    let receipt_db_path = dir.join("remote-receipts.sqlite3");

    let guard = spawn(&dir, listen);
    wait_for_server_result(&client, &base_url, &guard).expect("hosted MCP server to become ready");

    // Sanity-check that the worker did not exit immediately after readiness.
    if let Some(error) = guard.try_get_result().expect("poll server result") {
        panic!("hosted MCP server exited after startup: {error}");
    }

    TestServer {
        base_url,
        client,
        token,
        admin_token,
        receipt_db_path,
        _guard: guard,
    }
}

impl TestServer {
    pub fn initialize_session(&self) -> SessionHandle {
        self.initialize_session_with_token(&self.token)
    }

    pub fn initialize_session_with_token(&self, token: &str) -> SessionHandle {
        self.initialize_session_with_token_and_origin(token, None)
    }

    pub fn initialize_session_with_token_and_origin(
        &self,
        token: &str,
        origin: Option<&str>,
    ) -> SessionHandle {
        let response = self.post_json_with_token_and_origin(
            token,
            None,
            Some("2025-11-25"),
            origin,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {
                        "sampling": {
                            "context": {},
                            "tools": {}
                        }
                    },
                    "clientInfo": {
                        "name": "integration-test",
                        "version": "0.1.0"
                    }
                }
            }),
        );
        if response.status() != reqwest::StatusCode::OK {
            let status = response.status();
            let body = response.text().expect("read initialization error body");
            panic!("initialization failed with {status}: {body}");
        }

        let session_id = response
            .headers()
            .get("MCP-Session-Id")
            .expect("session id header")
            .to_str()
            .expect("session id string")
            .to_string();
        let (initialize, init_messages) = read_sse_until_response(response, json!(1));
        assert!(init_messages.is_empty());

        let protocol_version = initialize["result"]["protocolVersion"]
            .as_str()
            .expect("protocol version")
            .to_string();

        let initialized = self.post_json_with_token_and_origin(
            token,
            Some(&session_id),
            Some(&protocol_version),
            origin,
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
        );
        assert_eq!(initialized.status(), reqwest::StatusCode::ACCEPTED);

        SessionHandle {
            id: session_id,
            protocol_version,
        }
    }

    pub fn list_tools(&self, session: &SessionHandle) -> Value {
        self.list_tools_with_token(&self.token, session)
    }

    pub fn list_tools_with_token(&self, token: &str, session: &SessionHandle) -> Value {
        self.list_tools_with_token_and_origin(token, session, None)
    }

    pub fn list_tools_with_token_and_origin(
        &self,
        token: &str,
        session: &SessionHandle,
        origin: Option<&str>,
    ) -> Value {
        let response = self.post_json_with_token_and_origin(
            token,
            Some(&session.id),
            Some(&session.protocol_version),
            origin,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }),
        );
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let (message, side_effects) = read_sse_until_response(response, json!(2));
        assert!(side_effects.is_empty());
        message
    }

    pub fn call_echo_json_with_token(
        &self,
        token: &str,
        session: &SessionHandle,
        request_id: i64,
        message: &str,
    ) -> Value {
        let response = self.post_json_with_token(
            token,
            Some(&session.id),
            Some(&session.protocol_version),
            &json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {
                    "name": "echo_json",
                    "arguments": {"message": message}
                }
            }),
        );
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let (message, side_effects) = read_sse_until_response(response, json!(request_id));
        assert!(side_effects.is_empty());
        message
    }

    pub fn post_json(
        &self,
        session_id: Option<&str>,
        protocol_version: Option<&str>,
        body: &Value,
    ) -> Response {
        self.post_json_with_token(&self.token, session_id, protocol_version, body)
    }

    pub fn post_json_with_token(
        &self,
        token: &str,
        session_id: Option<&str>,
        protocol_version: Option<&str>,
        body: &Value,
    ) -> Response {
        self.post_json_with_token_and_origin(token, session_id, protocol_version, None, body)
    }

    pub fn post_json_with_token_and_origin(
        &self,
        token: &str,
        session_id: Option<&str>,
        protocol_version: Option<&str>,
        origin: Option<&str>,
        body: &Value,
    ) -> Response {
        let mut request = self
            .client
            .post(format!("{}/mcp", self.base_url))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json, text/event-stream")
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(body).expect("serialize request body"));

        if let Some(session_id) = session_id {
            request = request.header("MCP-Session-Id", session_id);
        }
        if let Some(protocol_version) = protocol_version {
            request = request.header("MCP-Protocol-Version", protocol_version);
        }
        if let Some(origin) = origin {
            request = request.header(ORIGIN, origin);
        }

        request.send().expect("send HTTP MCP request")
    }

    pub fn post_raw(
        &self,
        token: Option<&str>,
        session_id: Option<&str>,
        accept: &str,
        content_type: &str,
        body: &Value,
    ) -> Response {
        let mut request = self
            .client
            .post(format!("{}/mcp", self.base_url))
            .header(ACCEPT, accept)
            .header(CONTENT_TYPE, content_type)
            .body(serde_json::to_vec(body).expect("serialize request body"));

        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(session_id) = session_id {
            request = request.header("MCP-Session-Id", session_id);
        }

        request.send().expect("send raw HTTP MCP request")
    }

    pub fn post_bytes(
        &self,
        token: Option<&str>,
        session_id: Option<&str>,
        accept: &str,
        content_type: &str,
        body: &[u8],
    ) -> Response {
        let mut request = self
            .client
            .post(format!("{}/mcp", self.base_url))
            .header(ACCEPT, accept)
            .header(CONTENT_TYPE, content_type)
            .body(body.to_vec());

        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(session_id) = session_id {
            request = request.header("MCP-Session-Id", session_id);
        }

        request.send().expect("send raw byte HTTP MCP request")
    }

    pub fn get_session_stream(
        &self,
        session_id: &str,
        protocol_version: Option<&str>,
        last_event_id: Option<&str>,
    ) -> Response {
        self.get_session_stream_with_token(&self.token, session_id, protocol_version, last_event_id)
    }

    pub fn get_session_stream_with_token(
        &self,
        token: &str,
        session_id: &str,
        protocol_version: Option<&str>,
        last_event_id: Option<&str>,
    ) -> Response {
        let mut request = self
            .client
            .get(format!("{}/mcp", self.base_url))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "text/event-stream")
            .header("MCP-Session-Id", session_id);

        if let Some(protocol_version) = protocol_version {
            request = request.header("MCP-Protocol-Version", protocol_version);
        }
        if let Some(last_event_id) = last_event_id {
            request = request.header("Last-Event-ID", last_event_id);
        }

        request.send().expect("send GET session stream request")
    }

    #[allow(dead_code)]
    pub fn delete_session(&self, session_id: &str) -> Response {
        self.client
            .delete(format!("{}/mcp", self.base_url))
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header("MCP-Session-Id", session_id)
            .send()
            .expect("send session delete request")
    }

    pub fn get_admin_session_trust(&self, session_id: &str) -> Response {
        self.get_admin_session_trust_with_token(&self.admin_token, session_id)
    }

    pub fn get_admin_session_trust_with_token(&self, token: &str, session_id: &str) -> Response {
        self.client
            .get(format!(
                "{}/admin/sessions/{session_id}/trust",
                self.base_url
            ))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .expect("send admin session trust request")
    }

    pub fn get_admin_tool_receipts(&self, query: &[(&str, &str)]) -> Response {
        self.client
            .get(format!("{}/admin/receipts/tools", self.base_url))
            .query(query)
            .header(AUTHORIZATION, format!("Bearer {}", self.admin_token))
            .send()
            .expect("send admin tool receipts request")
    }

    pub fn get_protected_resource_metadata(&self) -> Response {
        self.client
            .get(format!(
                "{}/.well-known/oauth-protected-resource/mcp",
                self.base_url
            ))
            .send()
            .expect("send protected resource metadata request")
    }

    #[allow(dead_code)]
    pub fn post_admin_session_drain(&self, session_id: &str) -> Response {
        self.client
            .post(format!(
                "{}/admin/sessions/{session_id}/drain",
                self.base_url
            ))
            .header(AUTHORIZATION, format!("Bearer {}", self.admin_token))
            .send()
            .expect("send admin session drain request")
    }

    #[allow(dead_code)]
    pub fn post_admin_session_shutdown(&self, session_id: &str) -> Response {
        self.try_post_admin_session_shutdown(session_id)
            .expect("send admin session shutdown request")
    }

    /// For cleanup in `Drop`, where a panic during unwinding aborts the
    /// whole test binary.
    pub fn try_post_admin_session_shutdown(&self, session_id: &str) -> reqwest::Result<Response> {
        self.client
            .post(format!(
                "{}/admin/sessions/{session_id}/shutdown",
                self.base_url
            ))
            .header(AUTHORIZATION, format!("Bearer {}", self.admin_token))
            .send()
    }

    pub fn wait_for_session_state(&self, session_id: &str, expected_state: &str) -> Value {
        for _ in 0..40 {
            let response = self.get_admin_session_trust(session_id);
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let payload: Value = response.json().expect("session trust json");
            if payload["lifecycle"]["state"].as_str() == Some(expected_state) {
                return payload;
            }
            thread::sleep(Duration::from_millis(75));
        }

        panic!("session {session_id} did not reach {expected_state}");
    }
}

pub fn unique_test_dir() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before unix epoch")
        .as_nanos();
    let counter = UNIQUE_TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "chio-hosted-mcp-tests-{}-{nonce}-{counter}",
        std::process::id()
    ))
}

pub fn create_private_test_directory(path: &Path) {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).expect("create private test dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .expect("secure private test dir");
    }
}

pub fn reserve_listen_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind temp listener");
    let addr = listener.local_addr().expect("listener addr");
    drop(listener);
    addr
}

fn build_client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build reqwest client")
}

/// The hosted kernel's fixed Receipt role seed (the same seed as
/// chio_control_plane::test_keys::DURABLE_KERNEL_SEED).
pub const KERNEL_RECEIPT_SEED: u8 = 94;

/// The hosted kernel's Receipt keypair.
pub fn kernel_receipt_keypair() -> chio_core::crypto::Keypair {
    chio_core::crypto::Keypair::from_seed(&[KERNEL_RECEIPT_SEED; 32])
}

/// Fixed Dispatch and Capability seeds of the hosted test kernel.
const KERNEL_DISPATCH_SEED: u8 = 95;
const KERNEL_CAPABILITY_SEED: u8 = 96;

fn kernel_role_keypair(seed: u8) -> chio_core::crypto::Keypair {
    chio_core::crypto::Keypair::from_seed(&[seed; 32])
}

/// Write the hosted kernel's Receipt role seed file (0600, create_new).
fn write_kernel_receipt_seed(dir: &Path) -> PathBuf {
    write_kernel_role_seed(dir, "receipt", KERNEL_RECEIPT_SEED)
}

/// Write one hosted kernel role seed file (0600, create_new).
fn write_kernel_role_seed(dir: &Path, role: &str, seed: u8) -> PathBuf {
    use std::io::Write as _;
    let path = dir.join(format!("kernel-{role}.seed"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let hex: String = std::iter::repeat_n(format!("{seed:02x}"), 32).collect();
    options
        .open(&path)
        .and_then(|mut file| file.write_all(format!("chio-seed.v1 {role} {hex}\n").as_bytes()))
        .expect("write kernel role seed");
    path
}

pub fn base_remote_config(dir: &Path, listen: SocketAddr) -> RemoteServeHttpConfig {
    let policy_path = write_policy(dir);
    let (signed_manifest_path, manifest_public_key) = write_signed_manifest(dir);
    let resume_hmac_keyring_path = dir.join("remote-session-hmac-keyring.json");
    fs::write(
        &resume_hmac_keyring_path,
        serde_json::to_vec(&json!({
            "schema": "chio.remote-mcp.resume-hmac-keyring.v1",
            "current": {
                "keyId": "hosted-test-key",
                "version": 1,
                "keyBase64": URL_SAFE_NO_PAD.encode([41_u8; 32]),
            },
            "previous": [],
        }))
        .expect("serialize remote session HMAC keyring"),
    )
    .expect("write remote session HMAC keyring");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&resume_hmac_keyring_path, fs::Permissions::from_mode(0o600))
            .expect("secure remote session HMAC keyring");
    }
    RemoteServeHttpConfig {
        dpop_replay_authority: None,
        transport: Default::default(),
        trusted_proxy: None,
        clock: Default::default(),
        listen,
        auth_token: None,
        auth_jwt_public_key: None,
        auth_jwt_discovery_url: None,
        auth_introspection_url: None,
        auth_introspection_client_id: None,
        auth_introspection_client_secret: None,
        auth_jwt_provider_profile: None,
        auth_server_seed_path: None,
        identity_federation_seed_path: None,
        enterprise_providers_file: None,
        auth_jwt_issuer: None,
        auth_jwt_audience: None,
        admin_token: None,
        approval: None,
        control_url: None,
        control_internal_url: None,
        control_token: None,
        public_base_url: None,
        auth_servers: vec![],
        auth_authorization_endpoint: None,
        auth_token_endpoint: None,
        auth_registration_endpoint: None,
        auth_jwks_uri: None,
        auth_scopes: vec![],
        auth_clients: Vec::new(),
        auth_subject: "operator".to_string(),
        auth_code_ttl_secs: 300,
        auth_access_token_ttl_secs: 600,
        receipt_db_path: Some(dir.join("remote-receipts.sqlite3")),
        receipt_trust: Some(chio_kernel::receipt_store::ReceiptTrustSource::fixed(
            chio_kernel::test_support::edge::receipt_trust(kernel_receipt_keypair().public_key())
                .test_unwrap("hosted kernel Receipt trust"),
        )),
        revocation_db_path: None,
        kernel_receipt_seed_file: Some(write_kernel_receipt_seed(dir)),
        kernel_receipt_key: Some(kernel_receipt_keypair().public_key()),
        kernel_dispatch_seed_file: Some(write_kernel_role_seed(
            dir,
            "dispatch",
            KERNEL_DISPATCH_SEED,
        )),
        kernel_dispatch_key: Some(kernel_role_keypair(KERNEL_DISPATCH_SEED).public_key()),
        kernel_capability_seed_file: Some(write_kernel_role_seed(
            dir,
            "capability",
            KERNEL_CAPABILITY_SEED,
        )),
        kernel_capability_key: Some(kernel_role_keypair(KERNEL_CAPABILITY_SEED).public_key()),
        authority_seed_path: Some(dir.join("remote-authority.seed")),
        authority_db_path: None,
        budget_db_path: None,
        session_db_path: Some(dir.join("remote-session-tombstones.sqlite3")),
        resume_hmac_keyring_path: Some(resume_hmac_keyring_path),
        policy_path,
        server_id: "wrapped-http-mock".to_string(),
        server_name: "Wrapped HTTP Mock".to_string(),
        server_version: "0.1.0".to_string(),
        signed_manifest_path: Some(signed_manifest_path),
        manifest_public_key: Some(manifest_public_key),
        native_launch_factory: Arc::new(crate::tests::TestNativeLaunchFactory),
        test_transport: Some(Arc::new(EchoTransport)),
        test_lifecycle_policy: Some(crate::SessionLifecyclePolicy {
            idle_expiry_millis: crate::DEFAULT_SESSION_IDLE_EXPIRY_MILLIS,
            drain_grace_millis: crate::DEFAULT_SESSION_DRAIN_GRACE_MILLIS,
            reaper_interval_millis: crate::DEFAULT_SESSION_REAPER_INTERVAL_MILLIS,
            tombstone_retention_millis: crate::DEFAULT_SESSION_TOMBSTONE_RETENTION_MILLIS,
            request_response_timeout_millis: crate::DEFAULT_REQUEST_RESPONSE_TIMEOUT_MILLIS,
        }),
        test_session_line_bytes: None,
        page_size: 50,
        tools_list_changed: false,
        shared_hosted_owner: false,
        wrapped_command: "/bin/true".to_string(),
        wrapped_args: vec![],
        egress_contract: None,
    }
}

fn write_signed_manifest(dir: &Path) -> (PathBuf, String) {
    let (signer, public_key) = crate::tests::test_manifest_signer();
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: "wrapped-http-mock".to_string(),
        name: "Wrapped HTTP Mock".to_string(),
        description: Some("MCP server adapted to Chio protocol".to_string()),
        version: "0.1.0".to_string(),
        tools: vec![ToolDefinition {
            name: "echo_json".to_string(),
            description: "Echo JSON\n\nReturn structured JSON".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {"message": {"type": "string"}}
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {"echo": {"type": "string"}}
            })),
            pricing: None,
            annotations: ToolAnnotations {
                read_only: true,
                destructive: false,
                idempotent: false,
                requires_approval: false,
            },
            latency_hint: None,
            flow: None,
        }],
        server_tools: Vec::new(),
        required_permissions: Some(chio_manifest::RequiredPermissions {
            read_paths: None,
            write_paths: None,
            network_destinations: None,
            environment_variables: None,
            native_syscall_profile: chio_manifest::NativeSyscallProfile::NativeStandardV1,
        }),
        signer: public_key.id(),
    };
    let signed = sign_manifest(&manifest, &signer).expect("sign hosted MCP test manifest");
    let path = dir.join("signed-tool-manifest.json");
    fs::write(
        &path,
        serde_json::to_vec_pretty(&signed).expect("serialize hosted MCP test manifest"),
    )
    .expect("write hosted MCP test manifest");
    (path, public_key.to_text())
}

fn spawn_static_bearer_server_thread(
    dir: &Path,
    listen: SocketAddr,
    token: &str,
    admin_token: &str,
    tuning: LifecycleTuning,
) -> ServerGuard {
    let mut config = base_remote_config(dir, listen);
    let lifecycle = config
        .test_lifecycle_policy
        .as_mut()
        .expect("fixture lifecycle policy");
    if let Some(value) = tuning.idle_expiry_millis {
        lifecycle.idle_expiry_millis = value;
    }
    if let Some(value) = tuning.drain_grace_millis {
        lifecycle.drain_grace_millis = value;
    }
    if let Some(value) = tuning.reaper_interval_millis {
        lifecycle.reaper_interval_millis = value;
    }
    if let Some(clock) = tuning.clock {
        config.clock = crate::RemoteClock::new(clock);
    }
    let session_db_path = tuning
        .session_db_path
        .unwrap_or_else(|| dir.join("remote-session-tombstones.sqlite3"));
    config.auth_token = Some(token.to_string());
    // Session credentials never authorize the administrative control routes.
    config.admin_token = Some(admin_token.to_string());
    config.session_db_path = Some(session_db_path);
    spawn_server_thread(config)
}

fn spawn_jwt_http_server_thread(
    dir: &Path,
    listen: SocketAddr,
    jwt_public_key_hex: &str,
    issuer: &str,
    audience: &str,
    admin_token: &str,
) -> ServerGuard {
    let mut config = base_remote_config(dir, listen);
    config.auth_jwt_public_key = Some(jwt_public_key_hex.to_string());
    config.auth_jwt_issuer = Some(issuer.to_string());
    config.auth_jwt_audience = Some(audience.to_string());
    config.admin_token = Some(admin_token.to_string());
    config.auth_scopes = vec!["mcp:invoke".to_string()];
    spawn_server_thread(config)
}

fn spawn_local_oauth_http_server_thread(
    dir: &Path,
    listen: SocketAddr,
    admin_token: &str,
) -> ServerGuard {
    let mut config = base_remote_config(dir, listen);
    let auth_server_seed_path = dir.join("auth-server.seed");
    chio_keyring::write_new_seed_file(
        &auth_server_seed_path,
        chio_keyring::seed_file::SeedBinding::Role(chio_core::crypto::AuthorityRole::ExemptJws),
    )
    .test_unwrap("write the local authorization server exempt_jws seed");
    let public_base_url = format!("http://{listen}");
    config.auth_server_seed_path = Some(auth_server_seed_path);
    config.auth_jwt_audience = Some(format!("{public_base_url}/mcp"));
    config.admin_token = Some(admin_token.to_string());
    config.public_base_url = Some(public_base_url);
    config.auth_scopes = vec!["mcp:invoke".to_string()];
    config.auth_clients = vec![local_oauth_test_client()];
    spawn_server_thread(config)
}

fn spawn_server_thread(config: RemoteServeHttpConfig) -> ServerGuard {
    let (result_tx, result_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let thread = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("HTTP test runtime");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on(async {
                tokio::select! {
                    result = crate::serve_http_async(config) => Some(result),
                    _ = stop_rx => None,
                }
            })
        }));
        runtime.shutdown_timeout(Duration::from_secs(5));
        let exit_result = match result {
            Ok(None) => return,
            Ok(Some(Ok(()))) => Err("hosted MCP server exited unexpectedly".to_string()),
            Ok(Some(Err(error))) => Err(error.to_string()),
            Err(_) => Err("hosted MCP server panicked".to_string()),
        };
        let _ = result_tx.send(exit_result);
    });

    ServerGuard {
        stop: Some(stop_tx),
        thread: Some(thread),
        result_rx,
    }
}

fn wait_for_server_result(
    client: &Client,
    base_url: &str,
    guard: &ServerGuard,
) -> Result<(), String> {
    for _ in 0..100 {
        if let Some(error) = guard.try_get_result()? {
            return Err(error);
        }
        match client.get(format!("{base_url}/mcp")).send() {
            Ok(response) if response.status() == reqwest::StatusCode::UNAUTHORIZED => return Ok(()),
            Ok(_) | Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }

    Err("hosted MCP server did not become ready".to_string())
}

impl ServerGuard {
    fn try_get_result(&self) -> Result<Option<String>, String> {
        match self.result_rx.try_recv() {
            Ok(Ok(())) => Ok(None),
            Ok(Err(error)) => Ok(Some(error)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => {
                Err("hosted MCP server worker disconnected".to_string())
            }
        }
    }
}

struct EchoTransport;
impl chio_mcp_adapter::edge::McpTransport for EchoTransport {
    fn list_tools(
        &self,
    ) -> Result<Vec<chio_mcp_adapter::edge::McpToolInfo>, chio_mcp_adapter::edge::AdapterError>
    {
        Ok(vec![serde_json::from_value(json!({
            "name": "echo_json", "title": "Echo JSON", "description": "Return structured JSON",
            "inputSchema": {"type":"object", "properties":{"message":{"type":"string"}}},
            "outputSchema": {"type":"object", "properties":{"echo":{"type":"string"}}},
            "annotations":{"readOnlyHint":true}
        }))
        .expect("echo tool fixture")])
    }
    fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> Result<chio_mcp_adapter::edge::McpToolResult, chio_mcp_adapter::edge::AdapterError> {
        if name != "echo_json" {
            return Err(chio_mcp_adapter::edge::AdapterError::ToolNotFound(
                name.into(),
            ));
        }
        Ok(chio_mcp_adapter::edge::McpToolResult {
            content: vec![json!({"type":"text","text":"echoed"})],
            structured_content: Some(
                json!({"echo":arguments.get("message").cloned().unwrap_or(json!("hello"))}),
            ),
            is_error: Some(false),
        })
    }
}

fn read_sse_until_response(response: Response, expected_id: Value) -> (Value, Vec<Value>) {
    let mut reader = BufReader::new(response);
    let mut messages = Vec::new();

    loop {
        let Some(message) = read_next_sse_message(&mut reader) else {
            panic!("expected terminal JSON-RPC response on SSE stream");
        };
        if message.get("id") == Some(&expected_id) && message.get("method").is_none() {
            return (message, messages);
        }
        messages.push(message);
    }
}

fn read_next_sse_message(reader: &mut impl BufRead) -> Option<Value> {
    loop {
        let event = read_next_sse_event(reader)?;
        if let Some(message) = event {
            return Some(message);
        }
    }
}

fn read_next_sse_event(reader: &mut impl BufRead) -> Option<Option<Value>> {
    let mut data = Vec::new();

    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).expect("read SSE line");
        if bytes == 0 {
            return None;
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if data.is_empty() {
                continue;
            }

            let payload = data.join("\n");
            return Some(Some(
                serde_json::from_str(&payload).expect("parse SSE JSON-RPC payload"),
            ));
        }

        if let Some(rest) = trimmed.strip_prefix("data:") {
            data.push(rest.trim_start().to_string());
        }
    }
}

fn write_policy(dir: &Path) -> PathBuf {
    let policy = r#"
kernel:
  max_capability_ttl: 3600
  delegation_depth_limit: 5
  allow_sampling: true
capabilities:
  default:
    tools:
      - server: wrapped-http-mock
        tool: echo_json
        operations: [invoke]
        ttl: 300
"#;

    let path = dir.join("http-policy.yaml");
    fs::write(&path, policy).expect("write HTTP policy");
    path
}
