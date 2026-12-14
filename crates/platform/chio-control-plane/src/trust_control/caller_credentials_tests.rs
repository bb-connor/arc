use super::*;
use base64::Engine as _;
use chio_test_support::prelude::*;

#[path = "caller_credentials_tests/peer_bindings.rs"]
mod peer_bindings;

pub(crate) const DEPLOYMENT: &str = "dep-a";

pub(crate) fn digest(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

pub(crate) fn credential(
    id: &str,
    kind: &str,
    secret: &str,
    scopes: &[&str],
    tenant: Option<&str>,
) -> String {
    let scopes = scopes
        .iter()
        .map(|scope| format!("\"{scope}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let tenant_authority = match tenant {
        None => "\"deployment\"".to_string(),
        Some(tenant) => format!("{{ tenant = \"{tenant}\" }}"),
    };
    format!(
        "[[credentials]]\nid = \"{id}\"\nkind = \"{kind}\"\nsecret_sha256 = \"{}\"\nscopes = [{scopes}]\ndeployment = \"{DEPLOYMENT}\"\ntenant_authority = {tenant_authority}\n",
        digest(secret)
    )
}

pub(crate) fn peer(node_id: &str, keypair: &Keypair, scopes: &[&str]) -> String {
    let scopes = scopes
        .iter()
        .map(|scope| format!("\"{scope}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[[cluster.peers]]\nnode_id = \"{node_id}\"\ninternal_url = \"{node_id}\"\npublic_key = \"{}\"\nscopes = [{scopes}]\n",
        keypair.public_key().to_text()
    )
}

pub(crate) const SELF_NODE: &str = "https://node-a.example:9101";

/// The scopes every pinned replica needs: the delta lanes and the initial
/// cluster snapshot.
pub(crate) const REPLICA_SCOPES: &[&str] = &["cluster:replicate", "cluster-openings:replicate"];

/// Remove `scope` from a loaded peer pin. Load refuses such a peer set, so this
/// is how route and handler tests reach their per-route scope refusals.
pub(crate) fn withhold_peer_scope(pins: &mut ClusterPeerPins, node_id: &str, scope: Scope) {
    let removed = pins
        .peers
        .get_mut(node_id)
        .is_some_and(|peer| peer.scopes.remove(&scope));
    assert!(removed, "peer {node_id} holds no {scope} to withhold");
}

fn cluster_identity(node_id: &str, key_file: &str) -> String {
    let pin = test_node_keypair(node_id).public_key().to_text();
    format!(
        "[cluster]\nnode_id = \"{node_id}\"\nnode_key_file = \"{key_file}\"\nnode_public_key = \"{pin}\"\n"
    )
}

pub(crate) fn config(body: &str) -> String {
    let cluster = if body.contains("[[cluster.peers]]") {
        cluster_identity(SELF_NODE, "/nonexistent/node-a.seed")
    } else {
        String::new()
    };
    format!("deployment = \"{DEPLOYMENT}\"\ninternal_listen = \"127.0.0.1:9101\"\n{cluster}{body}")
}

fn reader() -> String {
    credential(
        "reader",
        "caller",
        "reader-secret",
        &["receipts:read"],
        None,
    )
}

fn refusal(text: &str) -> TrustAccessError {
    TrustAccessConfig::from_toml_str(text).test_unwrap_err()
}

fn bearer(secret: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {secret}")).test_unwrap(),
    );
    headers
}

#[test]
fn closed_scope_set_round_trips_every_name() {
    assert_eq!(Scope::ALL.len(), 41);
    assert_eq!(
        Scope::parse("root-exchange:sign"),
        Some(Scope::RootExchangeSign)
    );
    assert!(!Scope::RootExchangeSign.is_cluster());
    for scope in Scope::ALL {
        assert_eq!(Scope::parse(scope.as_str()), Some(*scope));
    }
    assert_eq!(Scope::parse("receipts:write"), None);
    assert_eq!(Scope::parse("RECEIPTS:READ"), None);
}

#[test]
fn old_config_keys_refuse_at_startup() {
    let service_token = refusal(&config(&format!("service_token = \"t\"\n{}", reader())));
    assert_eq!(service_token, TrustAccessError::RemovedKey("service_token"));
    assert_eq!(
        service_token.to_string(),
        "trust-control configuration key \"service_token\" is removed; declare [[credentials]] entries with scopes and tenant authority instead"
    );
    let tenant_tokens = refusal(&config(&format!(
        "tenant_read_tokens = {{ tenant-a = \"t\" }}\n{}",
        reader()
    )));
    assert_eq!(
        tenant_tokens,
        TrustAccessError::RemovedKey("tenant_read_tokens")
    );
    assert_eq!(
        tenant_tokens.to_string(),
        "trust-control configuration key \"tenant_read_tokens\" is removed; declare [[credentials]] entries with scopes and tenant authority instead"
    );
}

#[test]
fn credential_with_unknown_scope_refuses_at_startup() {
    let error = refusal(&config(&credential(
        "reader",
        "caller",
        "s",
        &["receipts:read", "receipts:everything"],
        None,
    )));
    assert_eq!(
        error,
        TrustAccessError::UnknownScope {
            credential: "reader".to_string(),
            scope: "receipts:everything".to_string(),
        }
    );
}

#[test]
fn credential_naming_another_deployment_refuses_at_startup() {
    let text = config(&reader().replace("deployment = \"dep-a\"", "deployment = \"dep-b\""));
    assert_eq!(
        refusal(&text),
        TrustAccessError::ForeignDeployment {
            credential: "reader".to_string(),
            credential_deployment: "dep-b".to_string(),
            deployment: DEPLOYMENT.to_string(),
        }
    );
}

#[test]
fn credential_shape_refusals_name_their_rule() {
    assert_eq!(refusal(&config("")), TrustAccessError::NoCredentials);
    let duplicate = format!(
        "{}{}",
        reader(),
        credential("reader", "caller", "other", &["reports:read"], None)
    );
    assert_eq!(
        refusal(&config(&duplicate)),
        TrustAccessError::DuplicateCredentialId("reader".to_string())
    );
    let shared_secret = format!(
        "{}{}",
        reader(),
        credential("second", "caller", "reader-secret", &["reports:read"], None)
    );
    assert_eq!(
        refusal(&config(&shared_secret)),
        TrustAccessError::DuplicateSecret("reader".to_string(), "second".to_string())
    );
    let upper = reader().replace(
        &digest("reader-secret"),
        &digest("reader-secret").to_uppercase(),
    );
    assert_eq!(
        refusal(&config(&upper)),
        TrustAccessError::InvalidSecretDigest("reader".to_string())
    );
    assert_eq!(
        refusal(&config(&credential("reader", "caller", "s", &[], None))),
        TrustAccessError::NoScopes("reader".to_string())
    );
    assert_eq!(
        refusal(&config(&credential(
            "reader",
            "caller",
            "s",
            &["receipts:read", "receipts:read"],
            None
        ))),
        TrustAccessError::DuplicateScope {
            credential: "reader".to_string(),
            scope: Scope::ReceiptsRead,
        }
    );
    assert_eq!(
        refusal(&config(&credential(
            "reader",
            "deployment",
            "s",
            &["cluster:replicate"],
            None
        ))),
        TrustAccessError::ClusterScopeOnCredential {
            credential: "reader".to_string(),
            scope: Scope::ClusterReplicate,
        }
    );
    assert_eq!(
        refusal(&config(&credential(
            "bad id",
            "caller",
            "s",
            &["receipts:read"],
            None
        ))),
        TrustAccessError::InvalidCredentialId("bad id".to_string())
    );
    let keyword = reader().replace("\"deployment\"\n", "\"tenant\"\n");
    assert_eq!(
        refusal(&config(&keyword)),
        TrustAccessError::InvalidTenantAuthority("reader".to_string())
    );
    assert!(matches!(
        refusal(&config(
            &reader().replace("kind = \"caller\"", "kind = \"admin\"")
        )),
        TrustAccessError::Malformed(_)
    ));
    assert!(matches!(
        refusal(&config(&format!("{}extra = 1\n", reader()))),
        TrustAccessError::Malformed(_)
    ));
}

#[test]
fn peer_shape_refusals_name_their_rule() {
    let keypair = Keypair::generate();
    let node = "https://node-b.example:9101";
    let with_peer = |peer_text: String| config(&format!("{}{peer_text}", reader()));
    assert_eq!(
        refusal(&with_peer(peer(node, &keypair, &["receipts:read"]))),
        TrustAccessError::PeerNonClusterScope {
            node_id: node.to_string(),
            scope: "receipts:read".to_string(),
        }
    );
    assert_eq!(
        refusal(&with_peer(peer(node, &keypair, &[]))),
        TrustAccessError::PeerNoScopes(node.to_string())
    );
    assert_eq!(
        refusal(&with_peer(peer(node, &keypair, &["cluster:replicate"]))),
        TrustAccessError::PeerSnapshotScopeMissing(node.to_string())
    );
    let replica =
        TrustAccessConfig::from_toml_str(&with_peer(peer(node, &keypair, REPLICA_SCOPES)))
            .test_unwrap();
    assert_eq!(
        replica
            .peers
            .iter()
            .map(|pin| pin.scopes.iter().copied().collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        vec![vec![
            Scope::ClusterReplicate,
            Scope::ClusterOpeningsReplicate
        ]]
    );
    assert_eq!(
        refusal(&with_peer(peer(
            node,
            &keypair,
            &["cluster:replicate", "cluster:replicate"]
        ))),
        TrustAccessError::DuplicatePeerScope {
            node_id: node.to_string(),
            scope: Scope::ClusterReplicate,
        }
    );
    let twice = format!(
        "{}{}",
        peer(node, &keypair, REPLICA_SCOPES),
        peer(node, &Keypair::generate(), REPLICA_SCOPES)
    );
    assert_eq!(
        refusal(&with_peer(twice)),
        TrustAccessError::DuplicatePeer(node.to_string())
    );
    let shared_key = format!(
        "{}{}",
        peer(node, &keypair, REPLICA_SCOPES),
        peer("https://node-c.example:9101", &keypair, REPLICA_SCOPES)
    );
    assert_eq!(
        refusal(&with_peer(shared_key)),
        TrustAccessError::DuplicatePeerKey(
            node.to_string(),
            "https://node-c.example:9101".to_string()
        )
    );
    let bad_key =
        peer(node, &keypair, REPLICA_SCOPES).replace(&keypair.public_key().to_text(), "zz");
    assert_eq!(
        refusal(&with_peer(bad_key)),
        TrustAccessError::InvalidPeerKey(node.to_string())
    );
}

#[test]
fn internal_listener_must_not_share_the_public_address() {
    let access = TrustAccessConfig::from_toml_str(&config(&reader())).test_unwrap();
    let shared: SocketAddr = "127.0.0.1:9101".parse().test_unwrap();
    assert_eq!(
        access.validate_listeners(shared).test_unwrap_err(),
        TrustAccessError::InternalListenerShared(shared)
    );
    access
        .validate_listeners("127.0.0.1:9100".parse().test_unwrap())
        .test_unwrap();
}

#[test]
fn validate_caller_requires_scope_and_known_secret() {
    let access = TrustAccessConfig::from_toml_str(&config(&reader())).test_unwrap();
    let caller = access
        .credentials
        .validate_caller(&bearer("reader-secret"), Scope::ReceiptsRead)
        .test_unwrap();
    assert_eq!(caller.credential_id, "reader");
    assert_eq!(caller.deployment, DEPLOYMENT);
    assert_eq!(caller.tenant_authority, TenantAuthority::Deployment);
    assert_eq!(
        access
            .credentials
            .validate_caller(&bearer("reader-secret"), Scope::ReportsRead)
            .test_unwrap_err(),
        CallerAuthError::MissingScope(Scope::ReportsRead)
    );
    assert_eq!(
        access
            .credentials
            .validate_caller(&bearer("other-secret"), Scope::ReceiptsRead)
            .test_unwrap_err(),
        CallerAuthError::Unauthenticated
    );
    assert_eq!(
        access
            .credentials
            .validate_caller(&HeaderMap::new(), Scope::ReceiptsRead)
            .test_unwrap_err(),
        CallerAuthError::Unauthenticated
    );
    let mut doubled = bearer("reader-secret");
    doubled.append(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer reader-secret"),
    );
    assert_eq!(
        access
            .credentials
            .validate_caller(&doubled, Scope::ReceiptsRead)
            .test_unwrap_err(),
        CallerAuthError::Unauthenticated
    );
}

#[test]
fn tenant_credential_limited_to_its_tenant() {
    let text = config(&credential(
        "tenant-a-reader",
        "caller",
        "tenant-a-secret",
        &["receipts:read", "reports:read"],
        Some("tenant-a"),
    ));
    let access = TrustAccessConfig::from_toml_str(&text).test_unwrap();
    let caller = access
        .credentials
        .validate_caller(&bearer("tenant-a-secret"), Scope::ReceiptsRead)
        .test_unwrap();
    assert_eq!(
        caller.tenant_authority,
        TenantAuthority::Tenant("tenant-a".to_string())
    );
    assert_eq!(
        caller.tenant_for_request(None).test_unwrap(),
        Some("tenant-a".to_string())
    );
    assert_eq!(
        caller.tenant_for_request(Some("tenant-a")).test_unwrap(),
        Some("tenant-a".to_string())
    );
    assert_eq!(
        caller
            .tenant_for_request(Some("tenant-b"))
            .test_unwrap_err(),
        CallerAuthError::CrossTenant
    );
    assert_eq!(
        caller.receipt_read_context(),
        chio_kernel::ReceiptReadContext::authenticated_tenant("tenant-a")
    );
}

fn peer_access(node: &str, keypair: &Keypair, scopes: &[&str]) -> TrustAccessConfig {
    TrustAccessConfig::from_toml_str(&config(&format!(
        "{}{}",
        reader(),
        peer(node, keypair, scopes)
    )))
    .test_unwrap()
}

const ISSUED_AT: i64 = 1_792_234_800;
const NODE_B: &str = "https://node-b.example:9101";
const NODE_C: &str = "https://node-c.example:9101";

/// A fresh cluster peer replay database path, in a directory that lives as
/// long as the test process.
pub(crate) fn test_peer_replay_db_path() -> std::path::PathBuf {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    DIR.get_or_init(|| tempfile::tempdir().test_unwrap())
        .path()
        .join(format!("cluster-peer-replay-{index}.sqlite3"))
}

/// A fresh, empty cluster peer replay store.
pub(crate) fn test_peer_replay_store() -> Arc<SqliteClusterPeerReplayStore> {
    Arc::new(SqliteClusterPeerReplayStore::open(test_peer_replay_db_path()).test_unwrap())
}

/// A peer nonce cache on `store` that started at `start_secs`.
pub(crate) fn test_nonce_cache(
    store: &Arc<SqliteClusterPeerReplayStore>,
    start_secs: Option<i64>,
    pinned_peers: usize,
) -> PeerNonceCache {
    PeerNonceCache::open(Arc::clone(store), start_secs, pinned_peers).test_unwrap()
}

fn nonce_cache() -> PeerNonceCache {
    nonce_cache_on(&test_peer_replay_store())
}

fn nonce_cache_on(store: &Arc<SqliteClusterPeerReplayStore>) -> PeerNonceCache {
    test_nonce_cache(
        store,
        Some(ISSUED_AT - CLUSTER_PEER_SIGNATURE_MAX_AGE_SECS),
        1,
    )
}

fn status_target() -> PeerRequestTarget<'static> {
    PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/status",
        query: "",
        body: b"",
    }
}

#[test]
fn peer_signature_binds_node_path_query_body_and_time() {
    let keypair = Keypair::generate();
    let mut access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    withhold_peer_scope(&mut access.peers, NODE_B, Scope::ClusterOpeningsReplicate);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/revocations/delta",
        query: "afterSeq=7",
        body: b"",
    };
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, Some(3));
    let peer = access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap();
    assert_eq!(peer.node_id, NODE_B);
    assert_eq!(peer.term, Some(3));
    for (changed, expected) in [
        (
            PeerRequestTarget {
                path: "/v1/internal/budgets/delta",
                ..target
            },
            PeerAuthError::BadSignature,
        ),
        (
            PeerRequestTarget {
                query: "afterSeq=0",
                ..target
            },
            PeerAuthError::BadSignature,
        ),
        (
            PeerRequestTarget {
                method: "GET",
                ..target
            },
            PeerAuthError::BadSignature,
        ),
        (
            PeerRequestTarget {
                body: b"{}",
                ..target
            },
            PeerAuthError::BadSignature,
        ),
    ] {
        assert_eq!(
            access
                .peers
                .verify(
                    &headers.node_id,
                    &headers.envelope,
                    &changed,
                    ISSUED_AT,
                    Scope::ClusterReplicate,
                    &nonce_cache(),
                )
                .test_unwrap_err(),
            expected
        );
    }
    assert_eq!(
        access
            .peers
            .verify(
                &headers.node_id,
                &headers.envelope,
                &target,
                ISSUED_AT + 61,
                Scope::ClusterReplicate,
                &nonce_cache(),
            )
            .test_unwrap_err(),
        PeerAuthError::Stale
    );
    assert_eq!(
        access
            .peers
            .verify(
                &headers.node_id,
                &headers.envelope,
                &target,
                ISSUED_AT,
                Scope::ClusterOpeningsReplicate,
                &nonce_cache(),
            )
            .test_unwrap_err(),
        PeerAuthError::MissingScope(Scope::ClusterOpeningsReplicate)
    );
}

#[test]
fn peer_envelope_tampered_inner_bytes_refuse_as_bad_signature() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let signed = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/partition",
        query: "",
        body: br#"{"blocked":["https://node-c.example:9101"]}"#,
    };
    let sealed = sealed_peer_request(&keypair, NODE_B, &signed, ISSUED_AT, Some(2));
    let mut flipped = sealed.inner.clone();
    flipped[2] ^= 0x01;
    let tampered = sealed.edited(|envelope| envelope.body = URL_SAFE_NO_PAD.encode(&flipped));
    let (decoded, inner) = PeerEnvelope::decode(&tampered.bytes).test_unwrap();
    assert_eq!(inner, flipped);
    assert_eq!(decoded.signature, sealed.envelope.signature);
    let error = access
        .peers
        .verify(
            &tampered.node_id,
            &decoded,
            &PeerRequestTarget {
                body: &inner,
                ..signed
            },
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap_err();
    assert_eq!(error, PeerAuthError::BadSignature);
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    access
        .peers
        .verify(
            &sealed.node_id,
            &sealed.envelope,
            &PeerRequestTarget {
                body: &sealed.inner,
                ..signed
            },
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap();
}

#[test]
fn peer_nonce_replay_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/status",
        query: "",
        body: b"",
    };
    let nonces = nonce_cache();
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
    let error = access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT + 59,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap_err();
    assert_eq!(error, PeerAuthError::ReplayedNonce);
    assert_eq!(error.to_string(), "cluster peer nonce was already used");
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    let fresh = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    access
        .peers
        .verify(
            &fresh.node_id,
            &fresh.envelope,
            &target,
            ISSUED_AT + 1,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
}

#[test]
fn peer_nonce_cache_refuses_when_full() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/status",
        query: "",
        body: b"",
    };
    let nonces = nonce_cache();
    for index in 0..CLUSTER_PEER_NONCE_CACHE_CAPACITY {
        nonces
            .record(NODE_B, &format!("{index:064x}"), ISSUED_AT, ISSUED_AT)
            .test_unwrap();
    }
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    let full = access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap_err();
    assert_eq!(full, PeerAuthError::ReplayCacheUnavailable);
    assert_eq!(
        full.to_string(),
        "cluster peer replay cache cannot admit another request"
    );
    assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
    let after_window = ISSUED_AT + CLUSTER_PEER_SIGNATURE_MAX_AGE_SECS + 1;
    let later = sealed_peer_request(&keypair, NODE_B, &target, after_window, None);
    access
        .peers
        .verify(
            &later.node_id,
            &later.envelope,
            &target,
            after_window,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
}

#[test]
fn peer_envelope_nonce_must_be_lowercase_hex() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let sealed = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    let uppercase = sealed.edited(|envelope| envelope.nonce = envelope.nonce.to_ascii_uppercase());
    let short = sealed.edited(|envelope| {
        envelope.nonce.pop();
    });
    for edited in [uppercase, short] {
        assert_eq!(
            PeerEnvelope::decode(&edited.bytes).test_unwrap_err(),
            PeerAuthError::Unauthenticated
        );
        assert_eq!(
            access
                .peers
                .verify(
                    &edited.node_id,
                    &edited.envelope,
                    &target,
                    ISSUED_AT,
                    Scope::ClusterReplicate,
                    &nonce_cache(),
                )
                .test_unwrap_err(),
            PeerAuthError::Unauthenticated
        );
    }
}

#[test]
fn peer_signature_from_unpinned_key_refused() {
    let pinned = Keypair::generate();
    let impostor = Keypair::generate();
    let access = peer_access(NODE_B, &pinned, REPLICA_SCOPES);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/status",
        query: "",
        body: b"",
    };
    let forged = sealed_peer_request(&impostor, NODE_B, &target, ISSUED_AT, None);
    let wrong_key = access
        .peers
        .verify(
            &forged.node_id,
            &forged.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap_err();
    assert_eq!(wrong_key, PeerAuthError::BadSignature);
    let unknown_node = sealed_peer_request(
        &impostor,
        "https://node-x.example:9101",
        &target,
        ISSUED_AT,
        None,
    );
    let unpinned = access
        .peers
        .verify(
            &unknown_node.node_id,
            &unknown_node.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap_err();
    assert_eq!(unpinned, wrong_key);
    assert_eq!(unpinned.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn credential_debug_redacts_secret_digests() {
    let access = TrustAccessConfig::from_toml_str(&config(&reader())).test_unwrap();
    let rendered = format!("{access:?}");
    assert!(rendered.contains("[REDACTED]"), "{rendered}");
    assert!(!rendered.contains(&digest("reader-secret")), "{rendered}");
    let bytes = parse_secret_digest("reader", &digest("reader-secret")).test_unwrap();
    assert!(!rendered.contains(&format!("{bytes:?}")), "{rendered}");
}

static NONCE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(crate) fn fresh_nonce() -> [u8; 32] {
    let mut nonce = [0x5a_u8; 32];
    let counter = NONCE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    nonce[..8].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// One sealed peer request as a receiver sees it: the
/// `x-chio-cluster-node-id` header value, the envelope bytes, the decoded
/// envelope and its decoded inner bytes.
#[derive(Clone, Debug)]
pub(crate) struct SealedPeer {
    pub(crate) node_id: String,
    pub(crate) envelope: PeerEnvelope,
    pub(crate) bytes: Vec<u8>,
    pub(crate) inner: Vec<u8>,
}

impl SealedPeer {
    /// The same request with `edit` applied to its envelope, re-serialised.
    /// `inner` keeps the sealed inner bytes.
    pub(crate) fn edited(&self, edit: impl FnOnce(&mut PeerEnvelope)) -> Self {
        let mut envelope = self.envelope.clone();
        edit(&mut envelope);
        let bytes = serde_json::to_vec(&envelope).test_unwrap();
        Self {
            node_id: self.node_id.clone(),
            envelope,
            bytes,
            inner: self.inner.clone(),
        }
    }

    /// The same request sent with `node_id` in the node id header.
    pub(crate) fn with_header_node_id(&self, node_id: &str) -> Self {
        Self {
            node_id: node_id.to_string(),
            ..self.clone()
        }
    }
}

pub(crate) fn test_peer_role(key: &Keypair) -> chio_core::RoleSigner {
    chio_core::RoleSigner::new(chio_core::AuthorityRole::ClusterPeer, Arc::new(key.clone()))
}

pub(crate) fn test_peer_signer(key: &Keypair) -> ClusterPeerSigner {
    use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};

    let expected = key.public_key();
    let enrolled =
        DisjointRoleKeys::from_pins([(AuthorityRole::ClusterPeer, expected.clone())]).test_unwrap();
    ClusterPeerSigner::new(test_peer_role(key), expected, &enrolled).test_unwrap()
}

pub(crate) fn sealed_peer_request(
    keypair: &Keypair,
    node_id: &str,
    target: &PeerRequestTarget<'_>,
    issued_at: i64,
    term: Option<u64>,
) -> SealedPeer {
    sealed_peer_request_for(keypair, node_id, SELF_NODE, target, issued_at, term)
}

pub(crate) fn sealed_peer_request_for(
    keypair: &Keypair,
    node_id: &str,
    recipient: &str,
    target: &PeerRequestTarget<'_>,
    issued_at: i64,
    term: Option<u64>,
) -> SealedPeer {
    let addressing = PeerAddressing {
        deployment: DEPLOYMENT,
        sender: node_id,
        recipient,
    };
    let bytes = seal_cluster_peer_request(
        &test_peer_signer(keypair),
        &addressing,
        target,
        &fresh_nonce(),
        issued_at,
        term,
    )
    .test_unwrap();
    let (envelope, inner) = PeerEnvelope::decode(&bytes).test_unwrap();
    SealedPeer {
        node_id: node_id.to_string(),
        envelope,
        bytes,
        inner,
    }
}

#[test]
fn peer_request_for_another_receiver_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/partition",
        query: "",
        body: br#"{"blocked":[]}"#,
    };
    let for_node_c = sealed_peer_request_for(
        &keypair,
        NODE_B,
        "https://node-c.example:9101",
        &target,
        ISSUED_AT,
        Some(2),
    );
    let refused = access
        .peers
        .verify(
            &for_node_c.node_id,
            &for_node_c.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap_err();
    assert_eq!(refused, PeerAuthError::BadSignature);
    assert_eq!(
        refused.to_string(),
        "cluster peer signature does not verify under a pinned key"
    );
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let for_this_node =
        sealed_peer_request_for(&keypair, NODE_B, SELF_NODE, &target, ISSUED_AT, Some(2));
    access
        .peers
        .verify(
            &for_this_node.node_id,
            &for_this_node.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap();
}

#[test]
fn peer_request_for_another_deployment_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/partition",
        query: "",
        body: br#"{"blocked":[]}"#,
    };
    let other_deployment = seal_cluster_peer_request(
        &test_peer_signer(&keypair),
        &PeerAddressing {
            deployment: "dep-b",
            sender: NODE_B,
            recipient: SELF_NODE,
        },
        &target,
        &fresh_nonce(),
        ISSUED_AT,
        Some(2),
    )
    .test_unwrap();
    let (other_deployment, _) = PeerEnvelope::decode(&other_deployment).test_unwrap();
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, Some(2));
    access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap();
    let headers = headers.edited(|envelope| {
        envelope.signature = other_deployment.signature;
        envelope.nonce = other_deployment.nonce;
    });
    let refused = access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap_err();
    assert_eq!(refused, PeerAuthError::BadSignature);
    assert_eq!(
        refused.to_string(),
        "cluster peer signature does not verify under a pinned key"
    );
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn peer_retry_with_new_nonce_accepted() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/partition",
        query: "",
        body: br#"{"blocked":[]}"#,
    };
    let nonces = nonce_cache();
    let first = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, Some(2));
    access
        .peers
        .verify(
            &first.node_id,
            &first.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
    assert_eq!(
        access
            .peers
            .verify(
                &first.node_id,
                &first.envelope,
                &target,
                ISSUED_AT + 1,
                Scope::ClusterReplicate,
                &nonces
            )
            .test_unwrap_err(),
        PeerAuthError::ReplayedNonce
    );
    let retry = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT + 1, Some(2));
    access
        .peers
        .verify(
            &retry.node_id,
            &retry.envelope,
            &target,
            ISSUED_AT + 1,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
}

#[test]
fn cluster_identity_rules_refuse_at_startup() {
    let keypair = Keypair::generate();
    let peers_without_identity = format!(
        "deployment = \"{DEPLOYMENT}\"\ninternal_listen = \"127.0.0.1:9101\"\n{}{}",
        reader(),
        peer(NODE_B, &keypair, REPLICA_SCOPES)
    );
    assert_eq!(
        refusal(&peers_without_identity),
        TrustAccessError::ClusterIdentityRequired
    );
    let identity_without_peers = format!(
        "deployment = \"{DEPLOYMENT}\"\ninternal_listen = \"127.0.0.1:9101\"\n{}{}",
        cluster_identity(SELF_NODE, "/k"),
        reader()
    );
    assert_eq!(
        refusal(&identity_without_peers),
        TrustAccessError::ClusterIdentityWithoutPeers
    );
    assert_eq!(
        refusal(&config(&format!(
            "{}{}",
            reader(),
            peer(SELF_NODE, &keypair, REPLICA_SCOPES)
        ))),
        TrustAccessError::SelfPinned(SELF_NODE.to_string())
    );
    let invalid_node_id = refusal(
        &config(&format!(
            "{}{}",
            reader(),
            peer(NODE_B, &keypair, REPLICA_SCOPES)
        ))
        .replace(&format!("node_id = \"{SELF_NODE}\""), "node_id = \"  /\""),
    );
    assert_eq!(
        invalid_node_id,
        TrustAccessError::InvalidClusterNodeId("  /".to_string())
    );
    assert_eq!(
        invalid_node_id.to_string(),
        "[cluster] node_id \"  /\" is invalid"
    );
}

/// Deterministic test node key for `node_id`, so every test node pins the same
/// key for a peer.
pub(crate) fn test_node_keypair(node_id: &str) -> Keypair {
    let normalized = normalize_cluster_url(node_id).test_unwrap();
    let seed: [u8; 32] = Sha256::digest(format!("chio-test-node:{normalized}").as_bytes()).into();
    Keypair::from_seed(&seed)
}

/// Every non-cluster scope, for a test credential standing in for a full
/// deployment client.
pub(crate) fn all_caller_scopes() -> Vec<&'static str> {
    Scope::ALL
        .iter()
        .filter(|scope| !scope.is_cluster())
        .map(|scope| scope.as_str())
        .collect()
}

/// Access for a single test node: one deployment credential for `secret`
/// holding every caller scope.
pub(crate) fn test_access(secret: &str) -> std::sync::Arc<TrustAccess> {
    test_access_with_cluster(secret, &[], None, &[])
}

/// Access for a test node: a full deployment credential for `secret`, one
/// `Tenant(t)` read credential per `(tenant, secret)` pair, and when
/// `self_node` is set, a cluster identity pinning each of `peers` (with
/// `internal_url` equal to the peer node id).
pub(crate) fn test_access_with_cluster(
    secret: &str,
    tenant_readers: &[(&str, &str)],
    self_node: Option<&str>,
    peers: &[&str],
) -> std::sync::Arc<TrustAccess> {
    let mut body = credential(
        "test-deployment-client",
        "deployment",
        secret,
        &all_caller_scopes(),
        None,
    );
    for (index, (tenant, tenant_secret)) in tenant_readers.iter().enumerate() {
        body.push_str(&credential(
            &format!("test-tenant-reader-{index}"),
            "caller",
            tenant_secret,
            &["receipts:read", "reports:read", "evidence:read"],
            Some(tenant),
        ));
    }
    let node_signer = match self_node {
        Some(self_node) if !peers.is_empty() => {
            body.push_str(&cluster_identity(self_node, "/test/node.seed"));
            for peer_url in peers {
                body.push_str(&peer(
                    peer_url,
                    &test_node_keypair(peer_url),
                    &["cluster:replicate", "cluster-openings:replicate"],
                ));
            }
            Some(test_peer_role(&test_node_keypair(self_node)))
        }
        _ => None,
    };
    let text = format!("deployment = \"{DEPLOYMENT}\"\ninternal_listen = \"127.0.0.1:0\"\n{body}");
    let config = TrustAccessConfig::from_toml_str(&text).test_unwrap();
    std::sync::Arc::new(TrustAccess::from_parts(config, node_signer).test_unwrap())
}

/// Access with one deployment credential for `secret` holding only `scopes`.
pub(crate) fn test_access_with_scopes(
    secret: &str,
    scopes: &[&str],
) -> std::sync::Arc<TrustAccess> {
    let text = format!(
        "deployment = \"{DEPLOYMENT}\"\ninternal_listen = \"127.0.0.1:0\"\n{}",
        credential("test-limited-client", "deployment", secret, scopes, None)
    );
    let config = TrustAccessConfig::from_toml_str(&text).test_unwrap();
    std::sync::Arc::new(TrustAccess::from_parts(config, None).test_unwrap())
}

/// Make `config` a clustered test node at `self_node` pinning `peers`, with
/// the same full deployment credential for `"token"`.
pub(crate) fn set_test_peers(
    config: &mut super::super::TrustServiceConfig,
    self_node: &str,
    peers: &[&str],
) {
    set_test_peers_with_secret(config, "token", self_node, peers);
}

/// As `set_test_peers`, with the full deployment credential for `secret`.
pub(crate) fn set_test_peers_with_secret(
    config: &mut super::super::TrustServiceConfig,
    secret: &str,
    self_node: &str,
    peers: &[&str],
) {
    let self_id = normalize_cluster_url(self_node).test_unwrap();
    let peers: Vec<&str> = peers
        .iter()
        .copied()
        .filter(|peer| normalize_cluster_url(peer).test_unwrap() != self_id)
        .collect();
    config.advertise_url = Some(self_node.to_string());
    config.access = test_access_with_cluster(secret, &[], Some(self_node), &peers);
    config.cluster_peer_replay_db_path = Some(test_peer_replay_db_path());
}

/// Scopes of the authority workload credential tests stand up beside the
/// full client: authority status and capability issuance only.
pub(crate) const WORKLOAD_SCOPES: &[&str] = &["authority:read", "capabilities:issue"];

/// Scopes a migrated tenant read credential holds.
pub(crate) const TENANT_READ_SCOPES: &[&str] = &["receipts:read", "reports:read", "evidence:read"];

/// Access with the full deployment credential for `secret`, an optional
/// authority workload credential, and one tenant read credential per
/// `(tenant, secret)`.
pub(crate) fn test_access_with_roles(
    secret: &str,
    workload_secret: Option<&str>,
    tenant_readers: &[(&str, &str)],
) -> std::sync::Arc<TrustAccess> {
    let mut body = credential(
        "test-deployment-client",
        "deployment",
        secret,
        &all_caller_scopes(),
        None,
    );
    if let Some(workload_secret) = workload_secret {
        body.push_str(&credential(
            "test-authority-workload",
            "deployment",
            workload_secret,
            WORKLOAD_SCOPES,
            None,
        ));
    }
    for (index, (tenant, tenant_secret)) in tenant_readers.iter().enumerate() {
        body.push_str(&credential(
            &format!("test-tenant-reader-{index}"),
            "caller",
            tenant_secret,
            TENANT_READ_SCOPES,
            Some(tenant),
        ));
    }
    let text = format!("deployment = \"{DEPLOYMENT}\"\ninternal_listen = \"127.0.0.1:0\"\n{body}");
    let config = TrustAccessConfig::from_toml_str(&text).test_unwrap();
    std::sync::Arc::new(TrustAccess::from_parts(config, None).test_unwrap())
}

#[test]
fn peer_replay_after_restart_on_a_reset_store_keeps_the_start_plus_lead_floor() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap();
    let reset = test_peer_replay_store();
    let restarted = test_nonce_cache(&reset, Some(ISSUED_AT + 3), 1);
    let error = access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT + 5,
            Scope::ClusterReplicate,
            &restarted,
        )
        .test_unwrap_err();
    assert_eq!(error, PeerAuthError::Stale);
    assert_eq!(
        error.to_string(),
        "cluster peer signature is outside the freshness window"
    );
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    let started_without_clock = test_nonce_cache(&test_peer_replay_store(), None, 1);
    assert_eq!(
        access
            .peers
            .verify(
                &headers.node_id,
                &headers.envelope,
                &target,
                ISSUED_AT + 5,
                Scope::ClusterReplicate,
                &started_without_clock,
            )
            .test_unwrap_err(),
        PeerAuthError::Stale
    );
    let first_fresh = ISSUED_AT + 3 + CLUSTER_PEER_SIGNATURE_MAX_LEAD_SECS + 1;
    let in_lead = sealed_peer_request(&keypair, NODE_B, &target, first_fresh - 1, None);
    assert_eq!(
        access
            .peers
            .verify(
                &in_lead.node_id,
                &in_lead.envelope,
                &target,
                first_fresh,
                Scope::ClusterReplicate,
                &restarted,
            )
            .test_unwrap_err(),
        PeerAuthError::Stale
    );
    let fresh = sealed_peer_request(&keypair, NODE_B, &target, first_fresh, None);
    access
        .peers
        .verify(
            &fresh.node_id,
            &fresh.envelope,
            &target,
            first_fresh,
            Scope::ClusterReplicate,
            &restarted,
        )
        .test_unwrap();
}

#[test]
fn peer_replay_in_the_restart_second_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    let store = test_peer_replay_store();
    let before_restart = nonce_cache_on(&store);
    access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &before_restart,
        )
        .test_unwrap();
    let restarted = test_nonce_cache(&store, Some(ISSUED_AT), 1);
    assert_eq!(
        access
            .peers
            .verify(
                &headers.node_id,
                &headers.envelope,
                &target,
                ISSUED_AT,
                Scope::ClusterReplicate,
                &restarted,
            )
            .test_unwrap_err(),
        PeerAuthError::Stale
    );
}

#[test]
fn peer_future_dated_replay_after_restart_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let store = test_peer_replay_store();
    let before_restart = nonce_cache_on(&store);
    let led = sealed_peer_request(
        &keypair,
        NODE_B,
        &target,
        ISSUED_AT + CLUSTER_PEER_SIGNATURE_MAX_LEAD_SECS,
        None,
    );
    access
        .peers
        .verify(
            &led.node_id,
            &led.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &before_restart,
        )
        .test_unwrap();
    let restarted = test_nonce_cache(&store, Some(ISSUED_AT + 1), 1);
    assert_eq!(
        access
            .peers
            .verify(
                &led.node_id,
                &led.envelope,
                &target,
                ISSUED_AT + 1,
                Scope::ClusterReplicate,
                &restarted,
            )
            .test_unwrap_err(),
        PeerAuthError::Stale
    );
    let far_ahead = sealed_peer_request(
        &keypair,
        NODE_B,
        &target,
        ISSUED_AT + CLUSTER_PEER_SIGNATURE_MAX_LEAD_SECS + 1,
        None,
    );
    assert_eq!(
        access
            .peers
            .verify(
                &far_ahead.node_id,
                &far_ahead.envelope,
                &target,
                ISSUED_AT,
                Scope::ClusterReplicate,
                &before_restart,
            )
            .test_unwrap_err(),
        PeerAuthError::Stale
    );
}

#[test]
fn peer_replay_after_restart_with_clock_moved_back_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let store = test_peer_replay_store();
    let before_restart = nonce_cache_on(&store);
    let older = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT - 10, None);
    let latest = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    for (headers, now) in [(&older, ISSUED_AT - 10), (&latest, ISSUED_AT)] {
        access
            .peers
            .verify(
                &headers.node_id,
                &headers.envelope,
                &target,
                now,
                Scope::ClusterReplicate,
                &before_restart,
            )
            .test_unwrap();
    }
    let restarted = test_nonce_cache(&store, Some(ISSUED_AT - 20), 1);
    for headers in [&latest, &older] {
        assert_eq!(
            access
                .peers
                .verify(
                    &headers.node_id,
                    &headers.envelope,
                    &target,
                    ISSUED_AT - 3,
                    Scope::ClusterReplicate,
                    &restarted,
                )
                .test_unwrap_err(),
            PeerAuthError::Stale
        );
    }
}

fn two_peer_access(node_b: &Keypair, node_c: &Keypair) -> TrustAccessConfig {
    TrustAccessConfig::from_toml_str(&config(&format!(
        "{}{}{}",
        reader(),
        peer(NODE_B, node_b, REPLICA_SCOPES),
        peer(NODE_C, node_c, REPLICA_SCOPES)
    )))
    .test_unwrap()
}

fn verify_at(
    access: &TrustAccessConfig,
    headers: &SealedPeer,
    now: i64,
    nonces: &PeerNonceCache,
) -> Result<AuthenticatedPeer, PeerAuthError> {
    access.peers.verify(
        &headers.node_id,
        &headers.envelope,
        &status_target(),
        now,
        Scope::ClusterReplicate,
        nonces,
    )
}

#[test]
fn peer_without_a_stored_mark_after_restart_gets_the_start_plus_lead_floor() {
    let node_b = Keypair::generate();
    let node_c = Keypair::generate();
    let access = two_peer_access(&node_b, &node_c);
    let target = status_target();
    let store = test_peer_replay_store();
    let before_restart = test_nonce_cache(
        &store,
        Some(ISSUED_AT - CLUSTER_PEER_SIGNATURE_MAX_AGE_SECS),
        2,
    );
    let from_b = sealed_peer_request(&node_b, NODE_B, &target, ISSUED_AT, None);
    verify_at(&access, &from_b, ISSUED_AT, &before_restart).test_unwrap();
    let start = ISSUED_AT - 20;
    let restarted = test_nonce_cache(&store, Some(start), 2);
    let at_floor = start + CLUSTER_PEER_SIGNATURE_MAX_LEAD_SECS;
    let now = start + 10;
    let c_at_floor = sealed_peer_request(&node_c, NODE_C, &target, at_floor, None);
    assert_eq!(
        verify_at(&access, &c_at_floor, now, &restarted).test_unwrap_err(),
        PeerAuthError::Stale
    );
    let c_above_floor = sealed_peer_request(&node_c, NODE_C, &target, at_floor + 1, None);
    verify_at(&access, &c_above_floor, now, &restarted).test_unwrap();
    let b_above_start_floor = sealed_peer_request(&node_b, NODE_B, &target, at_floor + 1, None);
    assert_eq!(
        verify_at(&access, &b_above_start_floor, now, &restarted).test_unwrap_err(),
        PeerAuthError::Stale
    );
    assert_eq!(
        store.high_waters().test_unwrap(),
        std::collections::BTreeMap::from([
            (NODE_B.to_string(), ISSUED_AT),
            (NODE_C.to_string(), at_floor + 1),
        ])
    );
}

#[test]
fn peer_high_water_marks_are_independent_per_peer() {
    let node_b = Keypair::generate();
    let node_c = Keypair::generate();
    let access = two_peer_access(&node_b, &node_c);
    let target = status_target();
    let store = test_peer_replay_store();
    let before_restart = test_nonce_cache(
        &store,
        Some(ISSUED_AT - CLUSTER_PEER_SIGNATURE_MAX_AGE_SECS),
        2,
    );
    let b_late = sealed_peer_request(&node_b, NODE_B, &target, ISSUED_AT + 3, None);
    verify_at(&access, &b_late, ISSUED_AT, &before_restart).test_unwrap();
    let c_early = sealed_peer_request(&node_c, NODE_C, &target, ISSUED_AT, None);
    verify_at(&access, &c_early, ISSUED_AT, &before_restart).test_unwrap();
    let restarted = test_nonce_cache(&store, Some(ISSUED_AT - 30), 2);
    let c_next = sealed_peer_request(&node_c, NODE_C, &target, ISSUED_AT + 1, None);
    verify_at(&access, &c_next, ISSUED_AT, &restarted).test_unwrap();
    let b_same_second = sealed_peer_request(&node_b, NODE_B, &target, ISSUED_AT + 3, None);
    assert_eq!(
        verify_at(&access, &b_same_second, ISSUED_AT, &restarted).test_unwrap_err(),
        PeerAuthError::Stale
    );
    let b_next = sealed_peer_request(&node_b, NODE_B, &target, ISSUED_AT + 4, None);
    verify_at(&access, &b_next, ISSUED_AT, &restarted).test_unwrap();
}

#[test]
fn peer_requests_in_one_second_share_one_durable_mark() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let store = test_peer_replay_store();
    let nonces = nonce_cache_on(&store);
    for _ in 0..3 {
        let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
        verify_at(&access, &headers, ISSUED_AT, &nonces).test_unwrap();
    }
    let earlier = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT - 1, None);
    verify_at(&access, &earlier, ISSUED_AT, &nonces).test_unwrap();
    assert_eq!(
        store.high_waters().test_unwrap(),
        std::collections::BTreeMap::from([(NODE_B.to_string(), ISSUED_AT)])
    );
}

#[test]
fn peer_replay_store_fault_refuses_with_503() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let path = test_peer_replay_db_path();
    let store = Arc::new(SqliteClusterPeerReplayStore::open(&path).test_unwrap());
    let nonces = nonce_cache_on(&store);
    rusqlite::Connection::open(&path)
        .test_unwrap()
        .execute_batch("DROP TABLE cluster_peer_replay_high_water;")
        .test_unwrap();
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    let error = verify_at(&access, &headers, ISSUED_AT, &nonces).test_unwrap_err();
    assert_eq!(error, PeerAuthError::PeerReplayStoreUnavailable);
    assert_eq!(
        error.to_string(),
        "cluster peer replay high-water store is unavailable"
    );
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        verify_at(&access, &headers, ISSUED_AT, &nonces).test_unwrap_err(),
        PeerAuthError::PeerReplayStoreUnavailable
    );
    assert!(matches!(
        PeerNonceCache::open(Arc::clone(&store), Some(ISSUED_AT), 1).test_unwrap_err(),
        ClusterPeerReplayStoreError::Sqlite(_)
    ));
}

#[test]
fn concurrent_duplicate_peer_requests_accept_exactly_once() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let nonces = nonce_cache();
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    let outcomes: Vec<Result<AuthenticatedPeer, PeerAuthError>> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| verify_at(&access, &headers, ISSUED_AT, &nonces)))
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().test_unwrap())
            .collect()
    });
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    for refused in outcomes.iter().filter_map(|outcome| outcome.as_ref().err()) {
        assert_eq!(*refused, PeerAuthError::ReplayedNonce);
    }
}

#[test]
fn peer_replay_after_clock_step_back_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let nonces = nonce_cache();
    let first = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    access
        .peers
        .verify(
            &first.node_id,
            &first.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
    let later = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT + 200, None);
    access
        .peers
        .verify(
            &later.node_id,
            &later.envelope,
            &target,
            ISSUED_AT + 200,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
    let error = access
        .peers
        .verify(
            &first.node_id,
            &first.envelope,
            &target,
            ISSUED_AT + 5,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap_err();
    assert_eq!(error, PeerAuthError::Stale);
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    let behind = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT + 5, None);
    assert_eq!(
        access
            .peers
            .verify(
                &behind.node_id,
                &behind.envelope,
                &target,
                ISSUED_AT + 5,
                Scope::ClusterReplicate,
                &nonces,
            )
            .test_unwrap_err(),
        PeerAuthError::Stale
    );
    let current = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT + 200, None);
    access
        .peers
        .verify(
            &current.node_id,
            &current.envelope,
            &target,
            ISSUED_AT + 5,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
}

#[test]
fn peer_replay_at_the_window_boundary_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let nonces = nonce_cache();
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
    let at_boundary = ISSUED_AT + CLUSTER_PEER_SIGNATURE_MAX_AGE_SECS;
    assert_eq!(
        access
            .peers
            .verify(
                &headers.node_id,
                &headers.envelope,
                &target,
                at_boundary,
                Scope::ClusterReplicate,
                &nonces,
            )
            .test_unwrap_err(),
        PeerAuthError::ReplayedNonce
    );
    assert_eq!(
        access
            .peers
            .verify(
                &headers.node_id,
                &headers.envelope,
                &target,
                at_boundary + 1,
                Scope::ClusterReplicate,
                &nonces,
            )
            .test_unwrap_err(),
        PeerAuthError::Stale
    );
}

#[test]
fn peer_nonce_quota_keeps_other_peers_admitted() {
    let node_b = Keypair::generate();
    let node_c = Keypair::generate();
    let access = TrustAccessConfig::from_toml_str(&config(&format!(
        "{}{}{}",
        reader(),
        peer(NODE_B, &node_b, REPLICA_SCOPES),
        peer(NODE_C, &node_c, REPLICA_SCOPES)
    )))
    .test_unwrap();
    let target = status_target();
    let nonces = test_nonce_cache(
        &test_peer_replay_store(),
        Some(ISSUED_AT - CLUSTER_PEER_SIGNATURE_MAX_AGE_SECS),
        2,
    );
    for index in 0..CLUSTER_PEER_NONCE_CACHE_CAPACITY / 2 {
        nonces
            .record(NODE_B, &format!("{index:064x}"), ISSUED_AT, ISSUED_AT)
            .test_unwrap();
    }
    let from_b = sealed_peer_request(&node_b, NODE_B, &target, ISSUED_AT, None);
    let error = access
        .peers
        .verify(
            &from_b.node_id,
            &from_b.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap_err();
    assert_eq!(error, PeerAuthError::PeerNonceQuotaExhausted);
    assert_eq!(
        error.to_string(),
        "cluster peer has no nonce capacity left in the replay cache"
    );
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    let from_c = sealed_peer_request(&node_c, NODE_C, &target, ISSUED_AT, None);
    access
        .peers
        .verify(
            &from_c.node_id,
            &from_c.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonces,
        )
        .test_unwrap();
}

const GOLDEN_PEER_PAYLOAD: &str = concat!(
    r#"{"bodySha256":"0227e6dc9acbeb361bffe40ced24bc8f2e238b48617d585bd30e3c5f4cbf3caa","#,
    r#""deployment":"dep-a","issuedAt":1792234800,"method":"POST","#,
    r#""nodeId":"https://node-b.example:9101","#,
    r#""nonce":"1111111111111111111111111111111111111111111111111111111111111111","#,
    r#""path":"/v1/internal/cluster/partition","query":"","#,
    r#""recipient":"https://node-a.example:9101","#,
    r#""scheme":"chio.cluster.peer-signature.v1","term":2}"#
);

const LEGACY_PEER_SIGNATURE: &str = concat!(
    "717af1da49c0ac2917b8de22a4698468ddca0eece498c400e1af3ffdf35cb083",
    "1e8bc67793ee62419c9a0b1af274c326cf235a0da4ac8f208b8281171d29ab0e"
);

#[test]
fn peer_signature_golden_vector() {
    let keypair = Keypair::from_seed(&[7_u8; 32]);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/partition",
        query: "",
        body: br#"{"blocked":[]}"#,
    };
    let sealed = seal_cluster_peer_request(
        &test_peer_signer(&keypair),
        &PeerAddressing {
            deployment: DEPLOYMENT,
            sender: NODE_B,
            recipient: SELF_NODE,
        },
        &target,
        &[0x11_u8; 32],
        ISSUED_AT,
        Some(2),
    )
    .test_unwrap();
    let (envelope, inner) = PeerEnvelope::decode(&sealed).test_unwrap();
    assert_eq!(inner, target.body);
    let body_sha256 = hex::encode(Sha256::digest(target.body));
    let payload = peer_signature_payload(
        &target,
        &SignedPeerFields {
            deployment: DEPLOYMENT,
            recipient: SELF_NODE,
            node_id: NODE_B,
            body_sha256: &body_sha256,
            nonce: &envelope.nonce,
            issued_at: ISSUED_AT,
            term: Some(2),
        },
    )
    .test_unwrap();
    assert_eq!(
        String::from_utf8(payload.as_bytes().to_vec()).test_unwrap(),
        GOLDEN_PEER_PAYLOAD
    );
    // Hedged signatures vary, but their canonical encoding and signed wrapper are fixed.
    let signature = chio_core::Signature::from_text(&envelope.signature).test_unwrap();
    assert!(envelope.signature.starts_with("sig1."));
    assert_eq!(envelope.signature.len(), 6175);
    assert_eq!(signature.to_text(), envelope.signature);
    chio_core::verify_wrapped_bytes(
        &keypair.public_key(),
        CLUSTER_PEER_SIGNATURE_SCHEME,
        &payload,
        &signature,
    )
    .test_unwrap();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    access
        .peers
        .verify(
            NODE_B,
            &envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap();
}

#[test]
fn invalid_deployment_tenant_and_peer_node_id_refuse_at_startup() {
    let bad_deployment = config(&reader()).replacen(
        &format!("deployment = \"{DEPLOYMENT}\"\n"),
        "deployment = \" dep-a\"\n",
        1,
    );
    let error = refusal(&bad_deployment);
    assert_eq!(
        error,
        TrustAccessError::InvalidDeployment(" dep-a".to_string())
    );
    assert_eq!(
        error.to_string(),
        "deployment id \" dep-a\" must be 1 to 128 printable characters without surrounding whitespace"
    );
    let bad_tenant = config(&credential(
        "tenant-reader",
        "caller",
        "tenant-secret",
        &["receipts:read"],
        Some(" tenant-a"),
    ));
    let error = refusal(&bad_tenant);
    assert_eq!(
        error,
        TrustAccessError::InvalidTenant {
            credential: "tenant-reader".to_string(),
            tenant: " tenant-a".to_string(),
        }
    );
    assert_eq!(
        error.to_string(),
        "credential \"tenant-reader\" names an invalid tenant id \" tenant-a\""
    );
    let keypair = Keypair::generate();
    let error = refusal(&config(&format!(
        "{}{}",
        reader(),
        peer("  /", &keypair, REPLICA_SCOPES)
    )));
    assert_eq!(
        error,
        TrustAccessError::InvalidPeerNodeId("  /".to_string())
    );
    assert_eq!(error.to_string(), "cluster peer node id \"  /\" is invalid");
}

#[test]
fn peer_pinning_this_nodes_key_refuses() {
    let seed = [9_u8; 32];
    let shared = Keypair::from_seed(&seed);
    let text = config(&format!(
        "{}{}",
        reader(),
        peer(NODE_B, &shared, REPLICA_SCOPES)
    ))
    .replacen(
        &test_node_keypair(SELF_NODE).public_key().to_text(),
        &shared.public_key().to_text(),
        1,
    );
    let error = refusal(&text);
    assert_eq!(
        error,
        TrustAccessError::PeerSharesNodeKey(NODE_B.to_string())
    );
    assert_eq!(
        error.to_string(),
        "cluster peer \"https://node-b.example:9101\" pins this node's own public key"
    );
}

#[test]
fn single_client_secret_must_be_clean() {
    for secret in ["", " padded", "padded ", "bell\u{7}"] {
        let error =
            TrustAccess::single_client(DEPLOYMENT, "finding-operator", secret).test_unwrap_err();
        assert_eq!(
            error,
            TrustAccessError::InvalidSecret("finding-operator".to_string()),
            "{secret:?}"
        );
        assert_eq!(
            error.to_string(),
            "credential \"finding-operator\" secret must be non-empty, without surrounding whitespace or control characters"
        );
    }
    TrustAccess::single_client(DEPLOYMENT, "finding-operator", "operator-secret").test_unwrap();
}

#[test]
fn peer_signature_over_the_bare_payload_refused() {
    use chio_core::receipt::body::CHIO_RECEIPT_SCHEMA;
    use chio_core::{
        sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole, ExemptFormat, RoleSigner,
        SigningMessage,
    };

    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let headers = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    let node_id = normalize_cluster_url(NODE_B).test_unwrap();
    let recipient = normalize_cluster_url(SELF_NODE).test_unwrap();
    let nonce = headers.envelope.nonce.clone();
    let body_sha256 = hex::encode(Sha256::digest(target.body));
    let signature = chio_core::Signature::from_text(&headers.envelope.signature).test_unwrap();
    let payload = peer_signature_payload(
        &target,
        &SignedPeerFields {
            deployment: DEPLOYMENT,
            recipient: &recipient,
            node_id: &node_id,
            body_sha256: &body_sha256,
            nonce: &nonce,
            issued_at: ISSUED_AT,
            term: None,
        },
    )
    .test_unwrap();
    verify_wrapped_bytes(
        &keypair.public_key(),
        CLUSTER_PEER_SIGNATURE_SCHEME,
        &payload,
        &signature,
    )
    .test_unwrap();
    assert!(matches!(
        SigningMessage::exempt(ExemptFormat::JwsSigningInput, payload.as_bytes()),
        Err(chio_core::Error::ExemptFormatRejected(_))
    ));

    // The signing API refuses bare JSON. Challenge the receiver with the same
    // key and canonical bytes under another wrapper, outside its enrollment.
    let foreign = RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair.clone()));
    let other = sign_wrapped_bytes(&foreign, CHIO_RECEIPT_SCHEMA, &payload)
        .test_unwrap()
        .signature;
    verify_wrapped_bytes(&keypair.public_key(), CHIO_RECEIPT_SCHEMA, &payload, &other)
        .test_unwrap();
    let headers = headers.edited(|envelope| envelope.signature = other.to_text());
    let refused = access
        .peers
        .verify(
            &headers.node_id,
            &headers.envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap_err();
    assert_eq!(refused, PeerAuthError::BadSignature);
}

fn partition_target() -> PeerRequestTarget<'static> {
    PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/cluster/partition",
        query: "",
        body: br#"{"blocked":[]}"#,
    }
}

fn verify_sealed(
    access: &TrustAccessConfig,
    sealed: &SealedPeer,
    target: &PeerRequestTarget<'_>,
    now: i64,
    nonces: &PeerNonceCache,
) -> Result<AuthenticatedPeer, PeerAuthError> {
    access.peers.verify(
        &sealed.node_id,
        &sealed.envelope,
        target,
        now,
        Scope::ClusterReplicate,
        nonces,
    )
}

#[test]
fn peer_envelope_round_trips_and_verifies() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = partition_target();
    let sealed = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, Some(2));
    assert_eq!(sealed.inner, target.body);
    assert_eq!(sealed.envelope.node_id, NODE_B);
    assert_eq!(sealed.envelope.issued_at, ISSUED_AT);
    assert_eq!(sealed.envelope.term, Some(2));
    assert_eq!(
        serde_json::to_vec(&sealed.envelope).test_unwrap(),
        sealed.bytes
    );
    let peer = verify_sealed(&access, &sealed, &target, ISSUED_AT, &nonce_cache()).test_unwrap();
    assert_eq!(peer.node_id, NODE_B);
    assert_eq!(peer.term, Some(2));
    let empty = sealed_peer_request(&keypair, NODE_B, &status_target(), ISSUED_AT, None);
    assert_eq!(empty.envelope.body, "");
    assert!(empty.inner.is_empty());
    assert_eq!(empty.envelope.term, None);
    let text = String::from_utf8(empty.bytes.clone()).test_unwrap();
    assert!(text.contains(r#""term":null"#), "{text}");
    assert!(text.contains(r#""body":"""#), "{text}");
    verify_sealed(&access, &empty, &status_target(), ISSUED_AT, &nonce_cache()).test_unwrap();
}

#[test]
fn peer_envelope_node_id_mismatch_refuses() {
    let node_b = Keypair::generate();
    let node_c = Keypair::generate();
    let access = two_peer_access(&node_b, &node_c);
    let target = status_target();
    let from_c = sealed_peer_request(&node_c, NODE_C, &target, ISSUED_AT, None);
    let from_b = sealed_peer_request(&node_b, NODE_B, &target, ISSUED_AT, None);
    for mismatched in [
        from_c.with_header_node_id(NODE_B),
        from_b.with_header_node_id(NODE_C),
    ] {
        let error = verify_sealed(&access, &mismatched, &target, ISSUED_AT, &nonce_cache())
            .test_unwrap_err();
        assert_eq!(error, PeerAuthError::NodeIdMismatch);
        assert_eq!(
            error.to_string(),
            "cluster peer node id header does not match the signed envelope"
        );
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    }
    verify_sealed(&access, &from_b, &target, ISSUED_AT, &nonce_cache()).test_unwrap();
    verify_sealed(&access, &from_c, &target, ISSUED_AT, &nonce_cache()).test_unwrap();
}

#[test]
fn peer_envelope_unknown_node_refuses() {
    let pinned = Keypair::generate();
    let impostor = Keypair::generate();
    let access = peer_access(NODE_B, &pinned, REPLICA_SCOPES);
    let target = status_target();
    let unknown = "https://node-x.example:9101";
    let sealed = sealed_peer_request(&impostor, unknown, &target, ISSUED_AT, None);
    assert_eq!(
        verify_sealed(&access, &sealed, &target, ISSUED_AT, &nonce_cache()).test_unwrap_err(),
        PeerAuthError::BadSignature
    );
    let mut headers = HeaderMap::new();
    headers.insert(CLUSTER_NODE_ID_HEADER, HeaderValue::from_static(unknown));
    assert_eq!(
        access.peers.precheck(&headers).test_unwrap_err(),
        PeerAuthError::BadSignature
    );
}

#[test]
fn peer_envelope_replayed_nonce_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let nonces = nonce_cache();
    let sealed = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    verify_sealed(&access, &sealed, &target, ISSUED_AT, &nonces).test_unwrap();
    let (replayed, _) = PeerEnvelope::decode(&sealed.bytes).test_unwrap();
    assert_eq!(
        access
            .peers
            .verify(
                &sealed.node_id,
                &replayed,
                &target,
                ISSUED_AT,
                Scope::ClusterReplicate,
                &nonces,
            )
            .test_unwrap_err(),
        PeerAuthError::ReplayedNonce
    );
}

#[test]
fn peer_envelope_stale_issued_at_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let behind = sealed_peer_request(
        &keypair,
        NODE_B,
        &target,
        ISSUED_AT - CLUSTER_PEER_SIGNATURE_MAX_AGE_SECS - 1,
        None,
    );
    assert_eq!(
        verify_sealed(&access, &behind, &target, ISSUED_AT, &nonce_cache()).test_unwrap_err(),
        PeerAuthError::Stale
    );
}

#[test]
fn peer_envelope_future_issued_at_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let too_far = sealed_peer_request(
        &keypair,
        NODE_B,
        &target,
        ISSUED_AT + CLUSTER_PEER_SIGNATURE_MAX_LEAD_SECS + 1,
        None,
    );
    assert_eq!(
        verify_sealed(&access, &too_far, &target, ISSUED_AT, &nonce_cache()).test_unwrap_err(),
        PeerAuthError::Stale
    );
    let at_lead = sealed_peer_request(
        &keypair,
        NODE_B,
        &target,
        ISSUED_AT + CLUSTER_PEER_SIGNATURE_MAX_LEAD_SECS,
        None,
    );
    verify_sealed(&access, &at_lead, &target, ISSUED_AT, &nonce_cache()).test_unwrap();
}

#[test]
fn peer_envelope_wrong_term_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = status_target();
    let sealed = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, Some(7));
    for term in [Some(8), None] {
        let edited = sealed.edited(|envelope| envelope.term = term);
        assert_eq!(
            verify_sealed(&access, &edited, &target, ISSUED_AT, &nonce_cache()).test_unwrap_err(),
            PeerAuthError::BadSignature,
            "{term:?}"
        );
    }
    verify_sealed(&access, &sealed, &target, ISSUED_AT, &nonce_cache()).test_unwrap();
}

#[test]
fn peer_envelope_wrong_method_path_or_query_refuses() {
    let keypair = Keypair::generate();
    let access = peer_access(NODE_B, &keypair, REPLICA_SCOPES);
    let target = PeerRequestTarget {
        method: "POST",
        path: "/v1/internal/revocations/delta",
        query: "afterSeq=7",
        body: b"",
    };
    let sealed = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    for other in [
        PeerRequestTarget {
            path: "/v1/internal/lineage/delta",
            ..target
        },
        PeerRequestTarget {
            query: "afterSeq=8",
            ..target
        },
        PeerRequestTarget {
            method: "GET",
            ..target
        },
    ] {
        assert_eq!(
            verify_sealed(&access, &sealed, &other, ISSUED_AT, &nonce_cache()).test_unwrap_err(),
            PeerAuthError::BadSignature,
            "{other:?}"
        );
    }
    verify_sealed(&access, &sealed, &target, ISSUED_AT, &nonce_cache()).test_unwrap();
}

#[test]
fn peer_envelope_rejects_unknown_duplicate_and_missing_members() {
    let keypair = Keypair::generate();
    let sealed = sealed_peer_request(&keypair, NODE_B, &partition_target(), ISSUED_AT, None);
    let value: serde_json::Value = serde_json::from_slice(&sealed.bytes).test_unwrap();
    let edit = |change: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
        let mut object = value.as_object().test_unwrap().clone();
        change(&mut object);
        serde_json::to_vec(&serde_json::Value::Object(object)).test_unwrap()
    };
    let extra = edit(&|object| {
        object.insert("extra".to_string(), serde_json::json!(1));
    });
    let missing_term = edit(&|object| {
        object.remove("term");
    });
    let mut duplicate_nonce = format!(r#"{{"nonce":"{}","#, sealed.envelope.nonce).into_bytes();
    duplicate_nonce.extend_from_slice(&sealed.bytes[1..]);
    let mut rejected = vec![extra, missing_term, duplicate_nonce];
    for member in ["nodeId", "issuedAt", "nonce", "signature", "body"] {
        rejected.push(edit(&|object| {
            object.remove(member);
        }));
    }
    for bytes in rejected {
        assert_eq!(
            PeerEnvelope::decode(&bytes).test_unwrap_err(),
            PeerAuthError::Unauthenticated,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let (decoded, inner) = PeerEnvelope::decode(&sealed.bytes).test_unwrap();
    assert_eq!(decoded, sealed.envelope);
    assert_eq!(inner, partition_target().body);
    let oversized = vec![b' '; PEER_ENVELOPE_MAX_BYTES + 1];
    assert_eq!(
        PeerEnvelope::decode(&oversized).test_unwrap_err(),
        PeerAuthError::Unauthenticated
    );
}

#[test]
fn peer_envelope_rejects_padded_or_standard_base64_body() {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};

    let keypair = Keypair::generate();
    let target = PeerRequestTarget {
        body: &[0xfb, 0xff],
        ..partition_target()
    };
    let sealed = sealed_peer_request(&keypair, NODE_B, &target, ISSUED_AT, None);
    assert_eq!(sealed.envelope.body, "-_8");
    for body in [
        URL_SAFE.encode(target.body),
        STANDARD.encode(target.body),
        STANDARD_NO_PAD.encode(target.body),
        "-_9".to_string(),
    ] {
        let edited = sealed.edited(|envelope| envelope.body = body.clone());
        assert_eq!(
            PeerEnvelope::decode(&edited.bytes).test_unwrap_err(),
            PeerAuthError::Unauthenticated,
            "{body}"
        );
    }
}
