use super::*;
use std::time::Duration;

/// Default wall-clock ceiling on a single upstream proxy hop, including reading
/// the full response body. Kept below the serve site's drain window so an
/// in-flight hop is resolved and receipted before a shutdown force-closes the
/// connection.
pub const DEFAULT_UPSTREAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Operator custody of the sidecar's role signers: a directory holding
/// `receipt.seed`, `dispatch.seed` and `capability.seed`, and the key enrolled
/// for each role. The enrolled keys come from the operator, never from the
/// seed files; startup refuses a missing file, a key reused across roles and
/// a seed whose key differs from its enrollment.
#[derive(Clone, Debug)]
pub struct ProtectRoleCustody {
    /// Receipt role seed file. Holds a secret; only its path is ever logged.
    pub receipt_seed_file: std::path::PathBuf,
    /// Dispatch role seed file. Holds a secret; only its path is ever logged.
    pub dispatch_seed_file: std::path::PathBuf,
    /// Capability role seed file. Holds a secret; only its path is ever logged.
    pub capability_seed_file: std::path::PathBuf,
    /// Enrolled Receipt key. Signs `chio.http-receipt.v1` and `chio.receipt.v1`.
    pub receipt: PublicKey,
    /// Enrolled Dispatch key. Signs execution nonces.
    pub dispatch: PublicKey,
    /// Enrolled Capability key. Signs capabilities the sidecar mints.
    pub capability: PublicKey,
}

/// Configuration for the protect proxy.
pub struct ProtectConfig {
    /// Upstream URL to proxy to.
    pub upstream: String,
    /// Optional in-memory OpenAPI spec content (YAML or JSON).
    pub spec_content: Option<String>,
    /// Optional OpenAPI spec path. When omitted, the proxy auto-discovers the spec.
    pub spec_path: Option<String>,
    /// SHA-256 of the exact local spec bytes. Required to honor permissive
    /// side-effect overrides; valid only together with spec_path.
    pub spec_sha256: Option<String>,
    /// Local operator opt-in for anonymous reads on registered routes.
    pub allow_anonymous_reads: bool,
    /// Address to listen on (e.g., "127.0.0.1:9090").
    pub listen_addr: String,
    /// Listener confidentiality and explicit plaintext policy.
    pub transport: chio_http_serve::ServerTransportConfig,
    /// Optional SQLite path for receipt persistence.
    pub receipt_db: Option<String>,
    /// Explicit opt-in to run without a durable receipt store. A durable audit
    /// log is the product's core promise, so a `None` `receipt_db` is refused at
    /// startup unless this is set, mirroring the CLI boot gate. When set, the
    /// proxy runs with in-memory receipts and revocations that are lost on every
    /// restart. Leave it `false` for durable-by-default embedding.
    pub allow_ephemeral_receipts: bool,
    /// Bearer token required for all sidecar control requests, including loopback.
    /// Missing or blank configuration disables control routes without disabling
    /// public liveness or the independently authorized proxy path. Keep this
    /// operator/tool-server credential separate from agent credentials.
    /// Nonempty values must use the RFC 6750 bearer-token alphabet and be at most
    /// 512 bytes after trimming; invalid configuration rejects before startup I/O.
    /// Proxy routes reject this token's bytes in any header value before egress.
    pub sidecar_control_token: Option<String>,
    /// Explicit archive policy. Disabled when absent.
    pub receipt_retention: Option<super::ProtectRetentionConfig>,
    /// Operator custody of the sidecar's role signers. Required in every mode:
    /// startup refuses when it is absent, never generating a key.
    pub role_custody: Option<ProtectRoleCustody>,
    /// Explicit capability issuers trusted by the HTTP authority and the
    /// mediation kernel. The sidecar's own Capability key is not added.
    pub trusted_capability_issuers: Vec<PublicKey>,
    /// Independently trusted DPoP domain, already activated in the durable
    /// admission authority. Absent configuration refuses DPoP-required calls.
    pub dpop_replay_authority: Option<chio_kernel::dpop::authority::DpopReplayAuthority>,
    /// Explicit ordinary approval authority and authenticated executor.
    pub approval: Option<super::approval_authority::ProtectApprovalConfig>,
    /// Control-plane URL. When set, budget holds go through a `RemoteBudgetStore`.
    /// Rejected at startup with a durable `receipt_db`: durable admission
    /// reserves budget in the authority co-located with the receipt store.
    pub control_url: Option<String>,
    /// Bearer token for the control-plane budget endpoints.
    pub control_token: Option<String>,
    /// Local SQLite budget-store path used when no `control_url` is configured.
    /// Rejected at startup with a durable `receipt_db`: durable admission
    /// reserves budget in the authority co-located with the receipt store.
    pub budget_db: Option<String>,
    /// Optional durable SQLite revocation-store path. When set, the sidecar
    /// loads its revoked capability ids at startup so operator revocations
    /// recorded through `chio trust revoke --revocation-db <path>` are enforced
    /// on `/v1/evaluate` and every other path that consults the revoked set.
    /// Opening or reading a configured store that fails is fatal (fail-closed):
    /// the sidecar refuses to start rather than run without the revocations it
    /// was told to enforce.
    pub revocation_db: Option<String>,
    /// When true, the `/v1/evaluate/advisory` route is active.
    /// Defaults to false; production deployments should leave this off to
    /// prevent agents from receiving advisory receipts and bypassing the
    /// kernel-mediated route.
    pub allow_advisory: bool,
    /// Wall-clock ceiling on a single upstream proxy hop, including reading the
    /// full response body. Raise it for upstreams with legitimately slow calls or
    /// large bounded responses; the serve site widens its drain window to match so
    /// an in-flight hop is still receipted before shutdown force-closes it.
    /// Defaults to [`DEFAULT_UPSTREAM_REQUEST_TIMEOUT`].
    pub upstream_request_timeout: Duration,
}

impl std::fmt::Debug for ProtectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectConfig")
            .field("upstream", &self.upstream)
            .field(
                "spec_content",
                &self.spec_content.as_ref().map(|_| "<inline>"),
            )
            .field("spec_path", &self.spec_path)
            .field("spec_sha256", &self.spec_sha256)
            .field("allow_anonymous_reads", &self.allow_anonymous_reads)
            .field("listen_addr", &self.listen_addr)
            .field("receipt_db", &self.receipt_db)
            .field("receipt_retention", &self.receipt_retention)
            .field("role_custody", &self.role_custody)
            .field("allow_ephemeral_receipts", &self.allow_ephemeral_receipts)
            .field(
                "sidecar_control_token",
                &self.sidecar_control_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "trusted_capability_issuers",
                &self.trusted_capability_issuers,
            )
            .field("dpop_replay_authority", &self.dpop_replay_authority)
            .field("control_url", &self.control_url)
            .field("budget_db", &self.budget_db)
            .field("revocation_db", &self.revocation_db)
            .field("allow_advisory", &self.allow_advisory)
            .field("upstream_request_timeout", &self.upstream_request_timeout)
            .finish()
    }
}
