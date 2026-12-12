use super::*;
use axum::body::to_bytes;
use chio_openapi::PolicyDecision;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use chio_test_support::prelude::*;

/// Proxy state with no execution nonce store installed, which is the only
/// configuration a release build of this crate has.
fn nonce_test_state_with_upstream(
    routes: Vec<RouteEntry>,
    upstream: String,
) -> (Arc<ProxyState>, Keypair) {
    let keypair = Keypair::generate();
    let approval_store: Arc<dyn ApprovalStore> = Arc::new(InMemoryApprovalStore::new());
    let signer_public_key = keypair.public_key();
    let trusted_capability_issuers = vec![signer_public_key.clone()];
    let trusted_receipt_signers = vec![signer_public_key];
    let evaluator = RequestEvaluator::new_ephemeral_with_approval_store(
        routes,
        keypair.clone(),
        "test-policy".to_string(),
        Arc::clone(&approval_store),
    )
    .with_anonymous_reads(true);
    let egress_contract = default_upstream_egress_contract(&upstream).test_unwrap();
    let http_client = client_builder_with_contract(&egress_contract)
        .build()
        .test_unwrap();

    let state = Arc::new(ProxyState {
        clock: clock::ProxyClock::default(),
        stop: evaluator.stop_control().clone(),
        evaluator,
        signer_keypair: keypair.clone(),
        upstream,
        http_client,
        egress_contract,
        approval_admin: ApprovalAdmin::new(approval_store),
        approval_config: None,
        receipt_log: Mutex::new(ReceiptLog {
            receipts: Vec::new(),
        }),
        tool_receipt_log: Mutex::new(ToolReceiptLog {
            receipts: Vec::new(),
        }),
        receipt_store: None,
        revocation_store: None,
        revoked_capability_ids: Mutex::new(HashSet::new()),
        trusted_capability_issuers,
        trusted_receipt_signers,
        sidecar_control_token: None,
        budget_store: None,
        mediation_hold_capable: false,
        mediation_kernel: None,
        minted_request_ids: Mutex::new(MintedRequestIdWindow::new(
            chio_kernel::DEFAULT_EXECUTION_NONCE_TTL_SECS,
        )),
        allow_advisory: false,
        receipt_backend: "ephemeral",
        revocation_backend: "ephemeral",
    });
    (state, keypair)
}

struct DeferredUpstream {
    base_url: String,
    listener: TcpListener,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
}

impl DeferredUpstream {
    fn bind() -> Option<Self> {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => listener,
            Err(error) => match error.kind() {
                std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::AddrNotAvailable
                | std::io::ErrorKind::Unsupported => {
                    eprintln!(
                        "skipping proxy nonce test because loopback bind is unavailable: {error}"
                    );
                    return None;
                }
                _ => panic!("bind nonce upstream listener: {error}"),
            },
        };
        let address = listener.local_addr().test_unwrap();
        Some(Self {
            base_url: format!("http://{}", address),
            listener,
            requests: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
    }

    fn base_url(&self) -> String {
        self.base_url.clone()
    }

    /// True when something connected to the upstream listener. Never blocks.
    fn received_connection(&self) -> bool {
        self.listener.set_nonblocking(true).test_unwrap();
        match self.listener.accept() {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(error) => panic!("poll nonce upstream listener: {error}"),
        }
    }

    fn start(self) -> RunningUpstream {
        let requests = Arc::clone(&self.requests);
        let request_log = Arc::clone(&self.requests);
        let handle = thread::spawn(move || {
            let (mut stream, _) = self.listener.accept().test_unwrap();
            let request = read_http_request(&mut stream);
            request_log.lock().test_unwrap().push(request);
            write_http_response(&mut stream, 200, "application/json", "{\"ok\":true}");
        });
        RunningUpstream { requests, handle }
    }
}

struct RunningUpstream {
    requests: Arc<std::sync::Mutex<Vec<String>>>,
    handle: thread::JoinHandle<()>,
}

impl RunningUpstream {
    fn join(self) -> Vec<String> {
        self.handle.join().test_unwrap();
        self.requests.lock().test_unwrap().clone()
    }
}

fn read_http_request<R: Read>(stream: &mut R) -> String {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 1024];
    let mut header_end = None;
    let mut content_length = 0_usize;

    loop {
        let read = stream.read(&mut chunk).test_unwrap();
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
        if header_end.is_none() {
            header_end = find_header_end(&request);
            if let Some(end) = header_end {
                content_length = parse_content_length(&request[..end]);
            }
        }
        if let Some(end) = header_end {
            if request.len() >= end + content_length {
                break;
            }
        }
    }

    String::from_utf8(request).test_unwrap()
}

fn find_header_end(request: &[u8]) -> Option<usize> {
    request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn parse_content_length(headers: &[u8]) -> usize {
    String::from_utf8_lossy(headers)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

fn write_http_response<W: Write>(stream: &mut W, status: u16, content_type: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    stream.write_all(response.as_bytes()).test_unwrap();
}

fn pets_routes() -> Vec<RouteEntry> {
    vec![RouteEntry {
        pattern: "/pets".to_string(),
        method: HttpMethod::Post,
        operation_id: Some("createPet".to_string()),
        policy: PolicyDecision::SessionAllow,
    }]
}

fn nonce_test_state() -> (Arc<ProxyState>, Keypair) {
    nonce_test_state_with_upstream(pets_routes(), "http://127.0.0.1:1".to_string())
}

fn pets_request_with_header(name: &str, value: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/pets")
        .header("content-type", "text/plain")
        .header(name, value)
        .body(Body::from("abc"))
        .test_unwrap()
}

async fn assert_execution_nonce_header_refusal(response: Response) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    assert!(response.headers().get("X-Chio-Receipt-Id").is_none());
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).test_unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "error": "chio_execution_nonce_header_not_supported",
            "message": "the execution nonce is not accepted in a request header",
        })
    );
}

fn sidecar_pets_request(request_id: &str) -> ChioHttpRequest {
    let mut body = ChioHttpRequest::new(
        request_id.to_string(),
        HttpMethod::Post,
        "/pets".to_string(),
        "/pets".to_string(),
        chio_http_core::CallerIdentity::anonymous(),
    );
    body.body_hash = Some("abc".to_string());
    body.body_length = 3;
    body
}

fn sidecar_evaluate_request(body: &ChioHttpRequest) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/chio/evaluate")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).test_unwrap()))
        .test_unwrap()
}

/// A fresh nonce signed by the proxy's own kernel key, bound to the HTTP
/// authority tool and to the request id it is presented with.
fn signed_body_nonce(keypair: &Keypair, request_id: &str) -> chio_kernel::SignedExecutionNonce {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .test_unwrap()
        .as_secs();
    let binding = chio_kernel::NonceBinding {
        subject_id: keypair.public_key().to_hex(),
        request_id: request_id.to_string(),
        capability_id: "cap-body-nonce".to_string(),
        tool_server: chio_http_core::HTTP_AUTHORITY_SERVER_ID.to_string(),
        tool_name: chio_http_core::HTTP_AUTHORITY_TOOL_NAME.to_string(),
        parameter_hash: chio_core_types::sha256_hex(b"body-nonce"),
    };
    chio_kernel::mint_execution_nonce(
        &chio_core_types::crypto::Ed25519Backend::new(keypair.clone()),
        binding,
        &chio_kernel::ExecutionNonceConfig::default(),
        i64::try_from(now).test_unwrap(),
    )
    .test_unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_refuses_request_carrying_execution_nonce_header_with_400() {
    let (state, keypair) = nonce_test_state();
    let nonce = signed_body_nonce(&keypair, "req-header-nonce");
    let request = pets_request_with_header(
        CHIO_EXECUTION_NONCE_HEADER,
        &serde_json::to_string(&nonce).test_unwrap(),
    );

    let response = proxy_handler(State(Arc::clone(&state)), request).await;
    assert_execution_nonce_header_refusal(response).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_refuses_execution_nonce_header_in_any_letter_case() {
    let (state, _keypair) = nonce_test_state();
    for name in [
        "x-chio-execution-nonce",
        "X-Chio-Execution-Nonce",
        "X-CHIO-EXECUTION-NONCE",
        "x-ChIo-ExEcUtIoN-nOnCe",
    ] {
        let request = pets_request_with_header(name, "{\"not\":\"parsed\"}");
        let response = proxy_handler(State(Arc::clone(&state)), request).await;
        assert_execution_nonce_header_refusal(response).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_refuses_execution_nonce_header_with_empty_value() {
    let (state, _keypair) = nonce_test_state();
    let request = pets_request_with_header(CHIO_EXECUTION_NONCE_HEADER, "");

    let response = proxy_handler(State(Arc::clone(&state)), request).await;
    assert_execution_nonce_header_refusal(response).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_refusal_for_execution_nonce_header_makes_no_upstream_call_and_signs_no_receipt() {
    let upstream = match DeferredUpstream::bind() {
        Some(upstream) => upstream,
        None => return,
    };
    let (state, _keypair) = nonce_test_state_with_upstream(pets_routes(), upstream.base_url());
    let request = pets_request_with_header(CHIO_EXECUTION_NONCE_HEADER, "garbage");

    let response = proxy_handler(State(Arc::clone(&state)), request).await;
    assert_execution_nonce_header_refusal(response).await;
    assert!(!upstream.received_connection());
    assert!(state.receipt_log.lock().await.receipts.is_empty());
    assert!(state.tool_receipt_log.lock().await.receipts.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_request_without_the_header_is_evaluated_as_before() {
    let upstream = match DeferredUpstream::bind() {
        Some(upstream) => upstream,
        None => return,
    };
    let (state, _keypair) = nonce_test_state_with_upstream(pets_routes(), upstream.base_url());
    let running_upstream = upstream.start();
    let request = Request::builder()
        .method("POST")
        .uri("/pets")
        .header("content-type", "text/plain")
        .body(Body::from("abc"))
        .test_unwrap();

    let response = proxy_handler(State(Arc::clone(&state)), request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("X-Chio-Receipt-Id").is_some());
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    assert_eq!(body.as_ref(), br#"{"ok":true}"#);
    let requests = running_upstream.join();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("POST /pets HTTP/1.1"));
    let receipts = state.receipt_log.lock().await;
    assert_eq!(receipts.receipts.len(), 1);
    assert!(receipts.receipts[0].is_allowed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sidecar_evaluate_refuses_body_nonce_when_no_nonce_store_is_installed() {
    let (state, keypair) = nonce_test_state();
    let request_id = "req-sidecar-body-nonce";
    let mut body = sidecar_pets_request(request_id);
    body.execution_nonce = Some(signed_body_nonce(&keypair, request_id));

    let response =
        sidecar_evaluate_handler(State(Arc::clone(&state)), sidecar_evaluate_request(&body)).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).test_unwrap();
    assert!(
        value.get("execution_nonce").is_none(),
        "no nonce may be returned without a store: {value}"
    );
    match serde_json::from_slice::<EvaluateResponse>(&bytes) {
        Ok(answer) => {
            assert!(
                !answer.verdict.is_allowed(),
                "presented nonce without a store must not be allowed: {value}"
            );
            assert!(!answer.receipt.is_allowed());
            assert!(answer.execution_nonce.is_none());
        }
        Err(_) => assert!(
            !status.is_success(),
            "a refusal that is not an evaluation answer must not be a success: {status} {value}"
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sidecar_evaluate_mints_no_nonce_when_no_nonce_store_is_installed() {
    let (state, _keypair) = nonce_test_state();
    let body = sidecar_pets_request("req-sidecar-no-store");

    let response =
        sidecar_evaluate_handler(State(Arc::clone(&state)), sidecar_evaluate_request(&body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    let answer: EvaluateResponse = serde_json::from_slice(&bytes).test_unwrap();
    assert!(answer.verdict.is_allowed());
    assert!(answer.receipt.is_allowed());
    assert!(answer.execution_nonce.is_none());
}
