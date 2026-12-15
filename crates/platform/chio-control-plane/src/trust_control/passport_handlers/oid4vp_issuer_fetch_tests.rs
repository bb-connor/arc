//! The public OID4VP direct-post route must not fetch an untrusted issuer's
//! keys. An unauthenticated holder who presents a self-issued credential whose
//! issuer is neither the local advertised issuer nor in the signed request's
//! allowlist is refused before any outbound request, and a locally issued
//! credential is still accepted without any fetch. Every direct post carries
//! the CR-1 holder key binding and its holder key side table.
use super::*;

use axum::body::to_bytes;
use axum::extract::{Form, State};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeySet, RoleSigner};
use chio_credentials::{
    build_agent_passport, issue_chio_passport_sd_jwt_vc, issue_reputation_credential,
    passport_artifact_id, respond_to_oid4vp_request, sign_holder_key_binding, AttestationWindow,
    ChioCredentialEvidence, PortableHolder, SignedHolderKeyBinding,
};
use chio_security_types::clock::{
    Clock, ClockError, ClockReading, FixedClock, MonotonicInstant, UnixMillis,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use chio_test_support::prelude::*;

/// A fixed point in the trusted-clock range used as every request's `iat`
/// anchor so the tests never read wall-clock time.
pub(super) const BASE_UNIX_SECS: u64 = 2_000_000_000;

/// An injected clock that reports `base_secs` for its first `steps_before_jump`
/// reads and `jumped_secs` for every read after. It models trusted time
/// advancing during the handler's remote waits without any wall-clock sleep.
struct SteppingClock {
    base_secs: u64,
    jumped_secs: u64,
    steps_before_jump: usize,
    reads: AtomicUsize,
}

impl Clock for SteppingClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        let nth = self.reads.fetch_add(1, Ordering::SeqCst);
        let secs = if nth < self.steps_before_jump {
            self.base_secs
        } else {
            self.jumped_secs
        };
        Ok(ClockReading::new(
            UnixMillis::from_secs(secs)?,
            MonotonicInstant::from_nanos(nth as u64),
        ))
    }
}

/// A loopback listener that would answer a JWKS fetch, recording whether the
/// direct-post handler ever reached out to it.
struct IssuerServer {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl IssuerServer {
    fn start(body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").test_unwrap();
        let addr = listener.local_addr().test_unwrap();
        listener.set_nonblocking(true).test_unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let served = Arc::clone(&connections);
        let halt = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !halt.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        served.fetch_add(1, Ordering::SeqCst);
                        answer(&mut stream, &body);
                    }
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            }
        });
        Self {
            addr,
            connections,
            stop,
            handle: Some(handle),
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for IssuerServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn answer(stream: &mut TcpStream, body: &str) {
    let mut buffer = [0u8; 1024];
    let _ = stream.read(&mut buffer);
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    if stream.write_all(response.as_bytes()).is_ok() {
        let _ = stream.flush();
    }
}

pub(super) fn state_with(config: TrustServiceConfig, clock: Arc<dyn Clock>) -> TrustServiceState {
    TrustServiceState {
        finding_challenge_clock: clock,
        config,
        authority_keyring: None,
        authority_keyring_seed_path: None,
        stop: TrustStop::process_local(),
        joint_authority_store: None,
        fiscal_runtime: None,
        budget_store: None,
        revocation_store: None,
        passport_revocation_oracle: None,
        partner_revocation_door: Arc::new(crate::trust_control::PartnerRevocationDoor::strict()),
        trusted_partner_issuer_keys: Default::default(),
        runtime_attestation_import_keys: None,
        trust_service_attestation: None,
        trusted_passport_verifier_policy_keys: None,
        trusted_certifier_keys: None,
        receipt_store: None,
        receipt_query_snapshots: None,
        receipt_query_lane: Arc::new(tokio::sync::Semaphore::new(4)),
        evidence_export_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        federation_admission_rate_limiter: Arc::new(Mutex::new(
            FederationAdmissionRateLimiter::default(),
        )),
        cluster: None,
        peer_nonces: None,
        cluster_progress: None,
        leader_forward_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        authority_health_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        authority_inspection_lane: Arc::new(tokio::sync::Semaphore::new(8)),
        operator_registry_write_lane: BlockingLane::new("operator_registry_write", 2),
        public_passport_issuance_lane: BlockingLane::new("public_passport_issuance", 2),
        wallet_entitlement_lane: crate::trust_control::ingress_lanes::wallet_entitlement_lane(),
        public_passport_challenge_lane: Arc::new(tokio::sync::Semaphore::new(
            crate::trust_control::report_rendering::PUBLIC_PASSPORT_CHALLENGE_PERMITS,
        )),
        finding_rail: None,
        finding_purchase_executor: None,
        finding_purchase_execution_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_proof_egress_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_seller_submission_executor: None,
        finding_seller_submission_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_challenge_submission_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_authority_status_resolver: None,
        finding_challenge_executor: None,
    }
}

pub(super) fn config_with(
    advertise_url: &str,
    seed_path: &std::path::Path,
    db_path: &std::path::Path,
) -> TrustServiceConfig {
    TrustServiceConfig {
        transport: Default::default(),
        listen: "127.0.0.1:0".parse().test_unwrap(),
        access: crate::trust_control::caller_credentials::tests::test_access("token"),
        receipt_trust: TrustServiceConfig::test_receipt_trust(),
        capability_issuance: None,
        sqlite_authority: None,
        receipt_db_path: None,
        receipt_query_snapshot_quota_bytes: 2_147_483_648,
        revocation_db_path: None,
        authority_seed_path: Some(seed_path.to_path_buf()),
        authority_db_path: None,
        authority_keyring_config_path: None,
        authority_keyring_receipt_anchor_root: None,
        budget_db_path: None,
        cluster_peer_replay_db_path: None,
        joint_authority_db_path: None,
        fiscal_runtime: None,
        enterprise_providers_file: None,
        federation_policies_file: None,
        federation_identity: None,
        scim_lifecycle_file: None,
        verifier_policies_file: None,
        verifier_challenge_db_path: Some(db_path.to_path_buf()),
        passport_statuses_file: None,
        revocation_partners_file: None,
        trusted_partner_issuers_file: None,
        trusted_passport_verifier_policy_keys_file: None,
        trusted_certifier_keys_file: None,
        passport_issuance_offers_file: None,
        certification_registry_file: None,
        certification_discovery_file: None,
        issuance_policy: None,
        runtime_assurance_policy: None,
        advertise_url: Some(advertise_url.to_string()),
        allow_local_peer_urls: true,
        certification_public_metadata_ttl_seconds: 300,
        cluster_sync_interval: Duration::from_millis(200),
        authority_replication_max_future_skew_seconds: 0,
        roster_policy: None,
        capital_authority: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        finding_market: None,
    }
}

fn build_passport(subject: &Keypair, now: u64) -> chio_credentials::AgentPassport {
    build_passport_until(subject, now, now.saturating_add(86_400))
}

fn build_passport_until(
    subject: &Keypair,
    now: u64,
    valid_until: u64,
) -> chio_credentials::AgentPassport {
    let subject_key = subject.public_key();
    let subject_did = chio_did::DidChio::for_public_key(&subject_key).to_string();
    let credential = issue_reputation_credential(
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(Keypair::generate())),
        chio_reputation::compute_local_scorecard(
            &subject_key.id().to_hex(),
            now.saturating_sub(120),
            &chio_reputation::LocalReputationCorpus::default(),
            &chio_reputation::ReputationConfig::default(),
        ),
        ChioCredentialEvidence {
            query: AttestationWindow {
                since: None,
                until: now.saturating_sub(120),
            },
            receipt_count: 0,
            receipt_ids: Vec::new(),
            checkpoint_roots: Vec::new(),
            receipt_log_urls: Vec::new(),
            lineage_records: 0,
            uncheckpointed_receipts: 0,
            runtime_attestation: None,
        },
        now.saturating_sub(120),
        valid_until,
    )
    .test_unwrap();
    build_agent_passport(&subject_did, vec![credential]).test_unwrap()
}

/// A holder's portable key material: the subject signs a CR-1 binding for a
/// distinct JWS key, pinned with the subject key as Subject and ExemptJws.
pub(super) struct PortableHolderKeys {
    pub(super) subject: Keypair,
    pub(super) jws: Keypair,
    pub(super) binding: SignedHolderKeyBinding,
    pub(super) pins: DisjointRoleKeys,
}

pub(super) fn portable_holder_keys(
    subject: &Keypair,
    passport: &chio_credentials::AgentPassport,
    credential_issuer: &str,
    now: u64,
) -> PortableHolderKeys {
    let jws = Keypair::generate();
    let binding = sign_holder_key_binding(
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(subject.clone())),
        &jws.public_key(),
        &passport_artifact_id(passport).test_unwrap(),
        credential_issuer,
        now.saturating_sub(120),
        now.saturating_add(86_400),
    )
    .test_unwrap();
    let pins = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, subject.public_key()),
        (AuthorityRole::ExemptJws, jws.public_key()),
    ])
    .test_unwrap();
    PortableHolderKeys {
        subject: subject.clone(),
        jws,
        binding,
        pins,
    }
}

/// Issues `passport` as an SD-JWT VC under `issuer` (ExemptJws) to `holder`
/// and answers `request` with it.
pub(super) fn portable_response(
    passport: &chio_credentials::AgentPassport,
    credential_issuer: &str,
    issuer: &Keypair,
    holder: &PortableHolderKeys,
    request: &Oid4vpRequestObject,
    now: u64,
) -> String {
    let holder_key = holder.jws.public_key();
    let portable = issue_chio_passport_sd_jwt_vc(
        passport,
        credential_issuer,
        &RoleSigner::new(AuthorityRole::ExemptJws, Arc::new(issuer.clone())),
        PortableHolder {
            key: &holder_key,
            binding: &holder.binding,
        },
        &holder.pins,
        now,
        None,
    )
    .test_unwrap();
    respond_to_oid4vp_request(
        &RoleSigner::new(AuthorityRole::ExemptJws, Arc::new(holder.jws.clone())),
        &portable.compact,
        request,
        &holder.binding,
        &KeySet::from_untrusted_keys([issuer.public_key()]).test_unwrap(),
        &holder.pins,
        now,
    )
    .test_unwrap()
}

/// The direct-post form for `response`, carrying the holder's binding and
/// its subject and holder keys.
pub(super) fn direct_post_form(
    response: String,
    holder: &PortableHolderKeys,
) -> Oid4vpDirectPostForm {
    let holder_keys =
        KeySet::from_untrusted_keys([holder.subject.public_key(), holder.jws.public_key()])
            .test_unwrap();
    Oid4vpDirectPostForm {
        response,
        holder_key_binding: Some(serde_json::to_string(&holder.binding).test_unwrap()),
        holder_keys: Some(serde_json::to_string(&holder_keys).test_unwrap()),
    }
}

pub(super) fn register_request(
    config: &TrustServiceConfig,
    issuer_allowlist: Vec<String>,
    now: u64,
) -> Oid4vpRequestObject {
    let payload = CreateOid4vpRequest {
        disclosure_claims: Vec::new(),
        issuer_allowlist,
        ttl_seconds: Some(300),
        identity_assertion: None,
    };
    let request = build_oid4vp_request_for_service(config, &payload, now).test_unwrap();
    let signing_key = resolve_oid4vp_verifier_signing_key(config).test_unwrap();
    let transport =
        chio_credentials::build_oid4vp_request_transport(&request, &signing_key).test_unwrap();
    let db_path = configured_verifier_challenge_db_path(config).test_unwrap();
    let store = Oid4vpVerifierTransactionStore::open(db_path).test_unwrap();
    store
        .register(&request, &transport.request_jwt)
        .test_unwrap();
    request
}

pub(super) async fn response_parts(response: Response) -> (StatusCode, String) {
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .test_unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn public_direct_post_refuses_untrusted_issuer_before_any_fetch() {
    let now = BASE_UNIX_SECS;
    let dir = tempfile::tempdir().test_unwrap();
    let config = config_with(
        "https://verifier.example",
        &dir.path().join("authority.seed"),
        &dir.path().join("verifier.sqlite3"),
    );

    // An attacker-controlled issuer JWKS endpoint on loopback. If the handler
    // trusted the credential's own issuer, it would fetch here (SSRF).
    let attacker = Keypair::generate();
    let subject = Keypair::generate();
    let passport = build_passport(&subject, now);
    let jwks =
        chio_credentials::build_portable_jwks("http://issuer.invalid", &[attacker.public_key()])
            .test_unwrap();
    let server = IssuerServer::start(serde_json::to_string(&jwks).test_unwrap());
    let issuer_url = format!("http://{}", server.addr);
    let holder = portable_holder_keys(&subject, &passport, &issuer_url, now);

    // The verifier request carries an EMPTY issuer allowlist.
    let request = register_request(&config, Vec::new(), now);
    let response_jwt = portable_response(&passport, &issuer_url, &attacker, &holder, &request, now);

    let response = handle_public_submit_oid4vp_response(
        State(state_with(config, Arc::new(FixedClock::new(now)))),
        Form(direct_post_form(response_jwt, &holder)),
    )
    .await;
    let (status, body) = response_parts(response).await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "untrusted issuer must be refused, body: {body}"
    );
    assert_eq!(
        server.connections(),
        0,
        "the handler must not fetch an untrusted issuer's JWKS"
    );
}

#[tokio::test]
async fn oid4vp_request_creation_is_refused_without_an_exempt_jws_signer() {
    let dir = tempfile::tempdir().test_unwrap();
    let config = config_with(
        "https://verifier.example",
        &dir.path().join("authority.seed"),
        &dir.path().join("verifier.sqlite3"),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        axum::http::HeaderValue::from_static("Bearer token"),
    );
    let response = handle_create_oid4vp_request(
        State(state_with(
            config,
            Arc::new(FixedClock::new(BASE_UNIX_SECS)),
        )),
        headers,
        axum::Json(CreateOid4vpRequest {
            disclosure_claims: Vec::new(),
            issuer_allowlist: Vec::new(),
            ttl_seconds: Some(300),
            identity_assertion: None,
        }),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains(OID4VP_REQUEST_SIGNER_UNAVAILABLE), "{body}");
}

#[tokio::test]
async fn public_direct_post_accepts_locally_issued_credential_without_fetch() {
    let now = BASE_UNIX_SECS;
    let advertise_url = "https://verifier.example";
    let dir = tempfile::tempdir().test_unwrap();
    let config = config_with(
        advertise_url,
        &dir.path().join("authority.seed"),
        &dir.path().join("verifier.sqlite3"),
    );

    // The verifier's own authority key signs the credential, so the credential
    // issuer equals the advertised issuer and local trust applies with no fetch.
    let authority = resolve_oid4vp_verifier_signing_key(&config).test_unwrap();
    let subject = Keypair::generate();
    let passport = build_passport(&subject, now);
    let holder = portable_holder_keys(&subject, &passport, advertise_url, now);

    let request = register_request(&config, Vec::new(), now);
    let response_jwt =
        portable_response(&passport, advertise_url, &authority, &holder, &request, now);

    let response = handle_public_submit_oid4vp_response(
        State(state_with(config, Arc::new(FixedClock::new(now)))),
        Form(direct_post_form(response_jwt, &holder)),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "local issuance must verify, body: {body}"
    );
}

/// A locally issued direct post, with its holder material, against a fresh
/// verifier, for the refusal tests that strip one holder input.
async fn local_direct_post_without(strip: fn(&mut Oid4vpDirectPostForm)) -> (StatusCode, String) {
    let now = BASE_UNIX_SECS;
    let advertise_url = "https://verifier.example";
    let dir = tempfile::tempdir().test_unwrap();
    let config = config_with(
        advertise_url,
        &dir.path().join("authority.seed"),
        &dir.path().join("verifier.sqlite3"),
    );
    let authority = resolve_oid4vp_verifier_signing_key(&config).test_unwrap();
    let subject = Keypair::generate();
    let passport = build_passport(&subject, now);
    let holder = portable_holder_keys(&subject, &passport, advertise_url, now);
    let request = register_request(&config, Vec::new(), now);
    let response_jwt =
        portable_response(&passport, advertise_url, &authority, &holder, &request, now);
    let mut form = direct_post_form(response_jwt, &holder);
    strip(&mut form);
    let response = handle_public_submit_oid4vp_response(
        State(state_with(config, Arc::new(FixedClock::new(now)))),
        Form(form),
    )
    .await;
    response_parts(response).await
}

#[tokio::test]
async fn public_direct_post_refuses_a_missing_holder_key_binding() {
    let (status, body) = local_direct_post_without(|form| form.holder_key_binding = None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).test_unwrap(),
        serde_json::json!({ "error": DIRECT_POST_MISSING_BINDING })
    );
}

#[tokio::test]
async fn public_direct_post_refuses_missing_holder_keys() {
    let (status, body) = local_direct_post_without(|form| form.holder_keys = None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).test_unwrap(),
        serde_json::json!({ "error": DIRECT_POST_MISSING_HOLDER_KEYS })
    );
}

#[tokio::test]
async fn public_direct_post_refuses_acceptance_past_request_expiry() {
    // The request window is base..base+300. Trusted time reads `base` for the
    // entry lookup and credential verification, then jumps past the request
    // expiry for the post-wait acceptance read, so the atomic consume refuses
    // and records no consumption.
    let base = BASE_UNIX_SECS;
    let jumped = base + 600;
    let advertise_url = "https://verifier.example";
    let dir = tempfile::tempdir().test_unwrap();
    let config = config_with(
        advertise_url,
        &dir.path().join("authority.seed"),
        &dir.path().join("verifier.sqlite3"),
    );

    let authority = resolve_oid4vp_verifier_signing_key(&config).test_unwrap();
    let subject = Keypair::generate();
    let passport = build_passport(&subject, base);
    let holder = portable_holder_keys(&subject, &passport, advertise_url, base);
    let request = register_request(&config, Vec::new(), base);
    let response_jwt = portable_response(
        &passport,
        advertise_url,
        &authority,
        &holder,
        &request,
        base,
    );

    let clock = Arc::new(SteppingClock {
        base_secs: base,
        jumped_secs: jumped,
        steps_before_jump: 2,
        reads: AtomicUsize::new(0),
    });
    let state = state_with(config, clock);

    let response = handle_public_submit_oid4vp_response(
        State(state.clone()),
        Form(direct_post_form(response_jwt, &holder)),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "acceptance past request expiry must be refused, body: {body}"
    );
    assert!(body.contains("expired"), "refusal must cite expiry: {body}");

    let store = Oid4vpVerifierTransactionStore::open(
        configured_verifier_challenge_db_path(&state.config).test_unwrap(),
    )
    .test_unwrap();
    let snapshot = store.snapshot(&request.jti, base).test_unwrap();
    assert_ne!(
        snapshot.transaction.status.label(),
        "consumed",
        "an expired acceptance must not consume the request"
    );
}

#[tokio::test]
async fn public_direct_post_refuses_credential_expired_during_the_wait() {
    // The credential expires at base+100, before the request expiry at base+300.
    // Trusted time reads base for the entry lookup and first verification, then
    // jumps to base+200 for the post-wait acceptance read: the request is still
    // live but the credential has expired, so the final revalidation refuses and
    // the request stays unconsumed.
    let base = BASE_UNIX_SECS;
    let credential_valid_until = base + 100;
    let jumped = base + 200;
    let advertise_url = "https://verifier.example";
    let dir = tempfile::tempdir().test_unwrap();
    let config = config_with(
        advertise_url,
        &dir.path().join("authority.seed"),
        &dir.path().join("verifier.sqlite3"),
    );

    let authority = resolve_oid4vp_verifier_signing_key(&config).test_unwrap();
    let subject = Keypair::generate();
    let passport = build_passport_until(&subject, base, credential_valid_until);
    let holder = portable_holder_keys(&subject, &passport, advertise_url, base);
    let request = register_request(&config, Vec::new(), base);
    let response_jwt = portable_response(
        &passport,
        advertise_url,
        &authority,
        &holder,
        &request,
        base,
    );

    let clock = Arc::new(SteppingClock {
        base_secs: base,
        jumped_secs: jumped,
        steps_before_jump: 2,
        reads: AtomicUsize::new(0),
    });
    let state = state_with(config, clock);

    let response = handle_public_submit_oid4vp_response(
        State(state.clone()),
        Form(direct_post_form(response_jwt, &holder)),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a credential that expired during the wait must be refused, body: {body}"
    );

    let store = Oid4vpVerifierTransactionStore::open(
        configured_verifier_challenge_db_path(&state.config).test_unwrap(),
    )
    .test_unwrap();
    let snapshot = store.snapshot(&request.jti, base).test_unwrap();
    assert_ne!(
        snapshot.transaction.status.label(),
        "consumed",
        "a credential expired during the wait must not consume the request"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn public_direct_post_reads_the_local_authority_database_without_writing() {
    let now = BASE_UNIX_SECS;
    let advertise_url = "https://verifier.example";
    let dir = chio_test_support::private_tempdir().test_unwrap();
    let authority_db = dir.path().join("authority.sqlite3");
    let authority = chio_store_sqlite::SqliteCapabilityAuthority::open_with_clock(
        &authority_db,
        chio_test_support::clock::clock(),
    )
    .test_unwrap()
    .local_keypair()
    .test_unwrap();
    let mut config = config_with(
        advertise_url,
        &dir.path().join("unused.seed"),
        &dir.path().join("verifier.sqlite3"),
    );
    config.authority_seed_path = None;
    config.authority_db_path = Some(authority_db.clone());

    let subject = Keypair::generate();
    let passport = build_passport(&subject, now);
    let holder = portable_holder_keys(&subject, &passport, advertise_url, now);
    let request = register_request(&config, Vec::new(), now);
    let response_jwt =
        portable_response(&passport, advertise_url, &authority, &holder, &request, now);

    let witness = rusqlite::Connection::open_with_flags(
        &authority_db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .test_unwrap();
    let data_version = |witness: &rusqlite::Connection| -> i64 {
        witness
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .test_unwrap()
    };
    let observed_ms = |witness: &rusqlite::Connection| -> i64 {
        witness
            .query_row(
                "SELECT observed_ms FROM authority_state WHERE singleton_id = 1",
                [],
                |row| row.get(0),
            )
            .test_unwrap()
    };
    let version = data_version(&witness);
    let floor = observed_ms(&witness);

    let response = handle_public_submit_oid4vp_response(
        State(state_with(config, Arc::new(FixedClock::new(now)))),
        Form(direct_post_form(response_jwt, &holder)),
    )
    .await;
    let (status, body) = response_parts(response).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "local issuance must verify, body: {body}"
    );
    assert_eq!(
        data_version(&witness),
        version,
        "the public direct post committed an authority write"
    );
    assert_eq!(
        observed_ms(&witness),
        floor,
        "the public direct post advanced the authority clock floor"
    );
}

/// A direct post's holder inputs go through the bounded original-byte reader:
/// a member given twice is refused even when its last value is valid, and an
/// input over its bound is refused before parsing.
#[test]
fn direct_post_holder_inputs_refuse_duplicate_members_and_oversized_inputs() {
    let now = BASE_UNIX_SECS;
    let subject = Keypair::generate();
    let passport = build_passport(&subject, now);
    let holder = portable_holder_keys(&subject, &passport, "https://verifier.example", now);
    let form = direct_post_form(String::new(), &holder);
    assert!(direct_post_holder_inputs(&form).is_ok());

    let duplicated = |text: &str| -> String {
        let value: serde_json::Value = serde_json::from_str(text).test_unwrap();
        let (name, member) = value.as_object().test_unwrap().iter().next().test_unwrap();
        format!(
            "{{{}:{},{}",
            serde_json::to_string(name).test_unwrap(),
            member,
            &text[1..]
        )
    };
    let padded = |text: &str, bound: usize| format!("{text}{}", " ".repeat(bound));
    let binding = form.holder_key_binding.clone().test_unwrap();
    let keys = form.holder_keys.clone().test_unwrap();
    let cases = [
        (
            "binding duplicate member",
            Some(duplicated(&binding)),
            None,
            "OID4VP holder_key_binding is not valid: urn:chio:error:attest:signed-json-invalid-input",
        ),
        (
            "binding oversized",
            Some(padded(&binding, DIRECT_POST_BINDING_MAX_BYTES)),
            None,
            "OID4VP holder_key_binding is not valid: urn:chio:error:attest:signed-json-too-large",
        ),
        (
            "holder keys duplicate member",
            None,
            Some(duplicated(&keys)),
            "OID4VP holder_keys is not valid: urn:chio:error:attest:signed-json-invalid-input",
        ),
        (
            "holder keys oversized",
            None,
            Some(padded(&keys, DIRECT_POST_HOLDER_KEYS_MAX_BYTES)),
            "OID4VP holder_keys is not valid: urn:chio:error:attest:signed-json-too-large",
        ),
    ];
    for (case, binding, keys, expected) in cases {
        let mut bad = direct_post_form(String::new(), &holder);
        if let Some(binding) = binding {
            bad.holder_key_binding = Some(binding);
        }
        if let Some(keys) = keys {
            bad.holder_keys = Some(keys);
        }
        assert_eq!(
            direct_post_holder_inputs(&bad).err().as_deref(),
            Some(expected),
            "{case}"
        );
    }
}
