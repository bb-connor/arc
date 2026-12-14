use super::*;
use chio_control_plane::trust_control::caller_credentials::{
    seal_cluster_peer_request, ClusterPeerSigner, PeerAddressing, PeerRequestTarget,
};
use chio_control_plane::{load_role_seed, SeedBinding};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};
use zeroize::Zeroizing;

fn internal_peer_registry() -> &'static Mutex<HashMap<String, String>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn internal_listen_registry() -> &'static Mutex<HashMap<String, SocketAddr>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, SocketAddr>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn trust_cluster_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn register_internal_peer(base_url: &str, peer_urls: &[String]) {
    let mut registry = internal_peer_registry()
        .lock()
        .expect("lock internal peer registry");
    if let Some(peer_url) = peer_urls.first() {
        registry.insert(base_url.to_string(), peer_url.clone());
    } else {
        registry.remove(base_url);
    }
}

pub(super) fn internal_peer_node_id(base_url: &str) -> Option<String> {
    internal_peer_registry()
        .lock()
        .expect("lock internal peer registry")
        .get(base_url)
        .cloned()
}

/// The internal listener address of the node advertised at `node_url`,
/// reserved on first use so every peer pins the same address.
pub(super) fn internal_listen(node_url: &str) -> SocketAddr {
    *internal_listen_registry()
        .lock()
        .expect("lock internal listen registry")
        .entry(node_url.to_string())
        .or_insert_with(reserve_listen_addr)
}

pub(super) fn internal_url(node_url: &str) -> String {
    format!("http://{}", internal_listen(node_url))
}

#[derive(Clone)]
struct TestNode {
    key_file: PathBuf,
    public_key: PublicKey,
}

fn test_nodes() -> &'static Mutex<HashMap<String, TestNode>> {
    static NODES: OnceLock<Mutex<HashMap<String, TestNode>>> = OnceLock::new();
    NODES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Provision the synthetic identity once per reserved URL. Keep the pin
/// independent of subsequent file reads, including after a node restarts.
pub(super) fn provision_test_node(node_url: &str) {
    let seed = chio_core::sha256(format!("chio-cli-test-node:{node_url}").as_bytes());
    let public_key = Keypair::from_seed(seed.as_bytes()).public_key();
    let line = Zeroizing::new(format!(
        "chio-seed.v1 {} {}\n",
        AuthorityRole::ClusterPeer.as_str(),
        seed.to_hex(),
    ));
    let key_file = trust_access::write_private(&line, "seed");
    test_nodes()
        .lock()
        .expect("lock test node identities")
        .insert(
            node_url.to_owned(),
            TestNode {
                key_file,
                public_key,
            },
        );
}

fn test_node(node_url: &str) -> TestNode {
    test_nodes()
        .lock()
        .expect("lock test node identities")
        .get(node_url)
        .cloned()
        .expect("cluster node provisioned at reservation")
}

fn peer_signer(sender: &str) -> ClusterPeerSigner {
    let node = test_node(sender);
    let role = AuthorityRole::ClusterPeer;
    let enrolled = DisjointRoleKeys::from_pins([(role, node.public_key.clone())])
        .expect("enroll test peer identity");
    let signer = load_role_seed(&node.key_file, SeedBinding::Role(role))
        .expect("load existing test peer seed")
        .role_signer(role)
        .expect("require cluster peer role");
    ClusterPeerSigner::new(signer, node.public_key, &enrolled)
        .expect("bind test peer signer to its enrolled node")
}

/// A `POST` from `sender` to the node advertised at `base_url`: the node id
/// and content-type headers, and the peer envelope to send as the body,
/// sealed with the sender's node key over the exact path, query and inner
/// body.
pub(super) fn signed_internal_request(
    base_url: &str,
    sender: &str,
    path: &str,
    query: &str,
    inner_body: &[u8],
    term: Option<u64>,
) -> (Vec<(&'static str, String)>, Vec<u8>) {
    let issued_at = i64::try_from(chio_test_support::clock::unix_seconds()).expect("issued_at");
    let mut nonce = [0_u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    let envelope = seal_cluster_peer_request(
        &peer_signer(sender),
        &PeerAddressing {
            deployment: trust_access::TEST_DEPLOYMENT,
            sender,
            recipient: base_url,
        },
        &PeerRequestTarget {
            method: "POST",
            path,
            query,
            body: inner_body,
        },
        &nonce,
        issued_at,
        term,
    )
    .expect("seal test peer request");
    let headers = vec![
        (CLUSTER_NODE_ID_HEADER, sender.to_string()),
        ("content-type", "application/json".to_string()),
    ];
    (headers, envelope)
}

/// The access configuration for one test node: the full client credential
/// for `service_token`, and for a clustered node its identity and the pins
/// of every peer.
pub(super) fn write_node_access_config(
    service_token: &str,
    advertise_url: &str,
    peer_urls: &[String],
) -> PathBuf {
    let internal_listen = internal_listen(advertise_url).to_string();
    if peer_urls.is_empty() {
        let text = trust_access::access_config_text(service_token, &[], &internal_listen, None);
        return trust_access::write_private(&text, "toml");
    }
    let node = test_node(advertise_url);
    let peer_entries: Vec<(String, String, PublicKey)> = peer_urls
        .iter()
        .map(|peer_url| {
            (
                peer_url.clone(),
                internal_url(peer_url),
                test_node(peer_url).public_key,
            )
        })
        .collect();
    let peers: Vec<trust_access::TestPeer<'_>> = peer_entries
        .iter()
        .map(
            |(node_id, internal_url, public_key)| trust_access::TestPeer {
                node_id,
                internal_url,
                public_key,
            },
        )
        .collect();
    let cluster = trust_access::TestCluster {
        node_id: advertise_url,
        node_key_file: &node.key_file,
        node_public_key: &node.public_key,
        peers: &peers,
    };
    let text =
        trust_access::access_config_text(service_token, &[], &internal_listen, Some(&cluster));
    trust_access::write_private(&text, "toml")
}
