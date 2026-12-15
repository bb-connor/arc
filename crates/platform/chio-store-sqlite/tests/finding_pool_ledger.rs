use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use chio_core::canonical_json_bytes;
use chio_core::capability::scope::{
    ChioScope, FindingPurchaseMarkerV1, FindingSettlementSelector, MonetaryAmount,
};
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core::crypto::{
    ensure_schema_role, sha256_hex, verify_wrapped, AuthorityRole, DisjointRoleKeys, KeySet,
    Keypair, PublicKey, RoleSigner, Signature,
};
use chio_core::receipt::body::{chio_receipt_id, ChioReceipt};
use chio_core::receipt::lineage::{SignedBodyRef, SignedExportEnvelope};
use chio_core::receipt::signing::ChioReceiptSigningBody;
use chio_core::session::{
    OAuthBearerFederatedClaims, OAuthBearerSessionAuthInput, OperationContext, RequestId,
    SessionAuthContext,
};
use chio_kernel::finding_denial::FindingDenial;
use chio_kernel::finding_pool::{
    FindingPoolDebitAuthorities, FindingPoolDebitAuthorityResolver, FindingPoolDebitAuthorization,
    FindingPoolDebitError, FindingPoolDebitRequest, FindingPoolDebitState, FindingPoolDebitUse,
    FindingPoolLedger, FindingPoolLedgerError, QualifiedFindingPoolLedger,
    FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1,
};
use chio_kernel::finding_purchase::{
    FindingCallerBinding, FindingPoolFunding, FindingPurchaseContextView, FindingPurchaseVerifier,
    FindingStatusProofContextView, FindingStatusProofVerifier, PurchaseSubjectUse,
    VerifiedFindingPurchase, VerifiedFindingStatusProof,
};
use chio_kernel::receipt_store::{ReceiptStore, ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::session::SessionState;
use chio_kernel::{
    AuthorityProfile, ChioKernel, HotPathDeadlineConfig, KernelAuthorities, KernelAuthoritiesSpec,
    KernelConfig, MemoryBudgetConfig, DEFAULT_CHECKPOINT_BATCH_SIZE,
    DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use chio_store_sqlite::{finding_pool_ledger::SqliteFindingPoolLedger, SqliteReceiptStore};
use chio_swarm_authority::finding_pool::{
    sign_finding_pool_allocation, swarm_budget_pool_sha256, verify_finding_pool_allocation,
    FindingPoolAllocation, SignedFindingPoolAllocation, FINDING_POOL_ALLOCATION_SCHEMA_V1,
    FINDING_POOL_PURPOSE_V1,
};
use chio_swarm_authority::{SwarmBudgetPool, CHIO_SWARM_BUDGET_POOL_SCHEMA};
use chio_test_support::prelude::*;

#[path = "finding_pool_ledger/qualified_storage.rs"]
mod qualified_storage;
#[path = "finding_pool_ledger/tenant_isolation.rs"]
mod tenant_isolation;

mod tempfile {
    pub use ::tempfile::{Builder, TempDir};

    pub fn tempdir() -> std::io::Result<TempDir> {
        let mut builder = Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        builder.tempdir()
    }
}

fn ledger_domain() -> String {
    let thread = std::thread::current();
    format!(
        "ledger:cognition-market:test:{}:{}",
        std::process::id(),
        thread.name().unwrap_or("unnamed")
    )
}

fn store_identity() -> Keypair {
    Keypair::from_seed(&[70_u8; 32])
}

// The test host provisions these pins separately from the signed request and
// SQLite rows. Rotation can change fresh admission without rewriting history.
struct DebitPins {
    fresh_allocation: PublicKey,
    historical_allocation: PublicKey,
    fresh_purchaser: PublicKey,
    historical_purchaser: PublicKey,
}

impl Default for DebitPins {
    fn default() -> Self {
        let allocation = Keypair::from_seed(&[71; 32]).public_key();
        let purchaser = Keypair::from_seed(&[72; 32]).public_key();
        Self {
            fresh_allocation: allocation.clone(),
            historical_allocation: allocation,
            fresh_purchaser: purchaser.clone(),
            historical_purchaser: purchaser,
        }
    }
}

// A new purchase name must be enrolled here independently of the request.
fn enrolled_single_tenant_purchase(purchase_id: &str) -> bool {
    const PURCHASES: &[&str] = &[
        "purchase:abandoned",
        "purchase:after-rotation",
        "purchase:before-authority-rotation",
        "purchase:before-rotation",
        "purchase:before-verifier-rotation",
        "purchase:clock-rollback",
        "purchase:committed",
        "purchase:copied-context-without-key",
        "purchase:first",
        "purchase:history",
        "purchase:invalid-debit-signature",
        "purchase:new",
        "purchase:new-after-admission-expiry",
        "purchase:new-after-authority-rotation",
        "purchase:new-after-verifier-rotation",
        "purchase:new-without-status",
        "purchase:original",
        "purchase:outbox-claim:first",
        "purchase:outbox-claim:second",
        "purchase:outbox-restart",
        "purchase:overflow",
        "purchase:overlap",
        "purchase:receipt-authority-one",
        "purchase:receipt-authority-unauthored",
        "purchase:receipt-rollback",
        "purchase:remainder",
        "purchase:replacement",
        "purchase:replacement-batch",
        "purchase:replacement-progress",
        "purchase:restart-overflow",
        "purchase:rollback-spend",
        "purchase:second",
        "purchase:status",
        "purchase:too-early",
        "purchase:unpinned-purchaser",
        "purchase:wrong-authority",
        "purchase:wrong-digest",
        "purchase:wrong-pool",
        "purchase:wrong-purchaser",
        "purchase:wrong-store",
    ];
    PURCHASES.contains(&purchase_id)
        || (0..20).any(|index| purchase_id == format!("purchase:concurrent:{index}"))
        || (0..65).any(|index| {
            purchase_id == format!("purchase:expired:{index:02}")
                || purchase_id == format!("purchase:expired-progress:{index:02}")
        })
}

impl FindingPoolDebitAuthorityResolver for DebitPins {
    fn resolve_debit_authorities(
        &self,
        purchase_id: &str,
        tenant_id: Option<&str>,
        usage: FindingPoolDebitUse,
    ) -> Result<FindingPoolDebitAuthorities, FindingPoolLedgerError> {
        // Both tenants have the same pins in the isolation test. The ledger
        // must still distinguish the authenticated owner of the reservation.
        let enrolled = match (purchase_id, tenant_id) {
            ("purchase:authenticated-tenant", Some("tenant-A" | "tenant-B"))
            | (
                "purchase:session:initializing"
                | "purchase:session:draining"
                | "purchase:session:closed",
                Some("tenant-A"),
            ) => true,
            (id, None) => enrolled_single_tenant_purchase(id),
            _ => false,
        };
        if !enrolled {
            return Err(FindingPoolLedgerError::Storage(
                "no test host enrollment for purchase and tenant".into(),
            ));
        }
        let (allocation, purchaser) = match usage {
            FindingPoolDebitUse::Fresh => (&self.fresh_allocation, &self.fresh_purchaser),
            FindingPoolDebitUse::Historical => {
                (&self.historical_allocation, &self.historical_purchaser)
            }
        };
        Ok(FindingPoolDebitAuthorities {
            allocation: allocation.clone(),
            purchaser: if purchase_id == "purchase:second" {
                Keypair::from_seed(&[75; 32]).public_key()
            } else {
                purchaser.clone()
            },
        })
    }
}

fn rollback_anchor_root() -> &'static std::path::Path {
    static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let root = std::path::Path::new("/dev/shm").join(format!(
            "chio-finding-pool-test-anchors-{}",
            std::process::id()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        if let Err(error) = builder.create(&root) {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                panic!("create test rollback anchor root: {error}");
            }
        }
        root
    })
}

fn rollback_anchor_tempdir(prefix: &str) -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder
        .tempdir_in("/dev/shm")
        .test_expect("create rollback anchor directory")
}

fn open_qualified(
    path: impl AsRef<std::path::Path>,
    ledger_domain: impl Into<String>,
) -> Result<SqliteFindingPoolLedger, FindingPoolLedgerError> {
    open_with_pins(path, ledger_domain, DebitPins::default())
}

fn open_with_pins(
    path: impl AsRef<std::path::Path>,
    ledger_domain: impl Into<String>,
    pins: DebitPins,
) -> Result<SqliteFindingPoolLedger, FindingPoolLedgerError> {
    SqliteFindingPoolLedger::open_qualified(
        path,
        ledger_domain,
        &store_identity(),
        rollback_anchor_root(),
        Arc::new(pins),
    )
}

#[derive(Clone)]
struct PoolFixture {
    pool: SwarmBudgetPool,
    allocation: SignedFindingPoolAllocation,
    body_ref: SignedBodyRef,
    envelope_sha256: String,
    authority: Keypair,
    receipt_authority: Keypair,
    capability_issuer: Keypair,
    purchaser: Keypair,
    debit_signer: Keypair,
    substituted_debit_signature: Option<Signature>,
    receipt_store: Arc<SqliteReceiptStore>,
    _receipt_directory: Arc<tempfile::TempDir>,
}

fn fixture(amount_units: u64, ledger: &SqliteFindingPoolLedger) -> PoolFixture {
    fixture_until(amount_units, 10_000, ledger)
}

fn fixture_until(
    amount_units: u64,
    expires_at_unix_ms: u64,
    ledger: &SqliteFindingPoolLedger,
) -> PoolFixture {
    fixture_for_pool(
        amount_units,
        expires_at_unix_ms,
        "buyer-1",
        71,
        72,
        76,
        ledger,
    )
}

fn signer(role: AuthorityRole, key: &Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

fn allocation_evidence(
    allocation: &SignedFindingPoolAllocation,
    pool: &SwarmBudgetPool,
    authority: &PublicKey,
    ledger: &SqliteFindingPoolLedger,
) -> (SignedBodyRef, String) {
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::FindingPool, authority.clone())])
        .test_expect("pin allocation authority");
    let verified = verify_finding_pool_allocation(
        allocation,
        pool,
        &pins,
        ledger.ledger_domain(),
        ledger.ledger_store_binding_sha256(),
        1_000,
    )
    .test_expect("verify signed fixture under the independently configured authority");
    let envelope = canonical_json_bytes(allocation).test_expect("canonicalize allocation");
    (verified.body_ref, sha256_hex(&envelope))
}

impl PoolFixture {
    fn sign_allocation(&mut self, body: FindingPoolAllocation, ledger: &SqliteFindingPoolLedger) {
        self.allocation = sign_finding_pool_allocation(
            body,
            &signer(AuthorityRole::FindingPool, &self.authority),
        )
        .test_expect("sign replacement pool allocation");
        (self.body_ref, self.envelope_sha256) = allocation_evidence(
            &self.allocation,
            &self.pool,
            &self.authority.public_key(),
            ledger,
        );
    }
}

fn fixture_for_pool(
    amount_units: u64,
    expires_at_unix_ms: u64,
    pool_suffix: &str,
    authority_seed: u8,
    purchaser_seed: u8,
    receipt_seed: u8,
    ledger: &SqliteFindingPoolLedger,
) -> PoolFixture {
    let receipt_directory =
        Arc::new(tempfile::tempdir().test_expect("create fixture receipt directory"));
    let receipt_store = Arc::new(
        SqliteReceiptStore::open_for_finding_pool(
            receipt_directory.path().join("receipts.sqlite3"),
            rollback_anchor_root(),
            chio_store_sqlite::ReceiptStoreTrust::new(pool_receipt_trust())
                .with_checkpoint_signer_keys(pool_role_keys()),
        )
        .test_expect("open fixture receipt store")
        .with_export_signer_keys(pool_role_keys()),
    );
    let authority = Keypair::from_seed(&[authority_seed; 32]);
    let purchaser = Keypair::from_seed(&[purchaser_seed; 32]);
    let pool = SwarmBudgetPool {
        schema: CHIO_SWARM_BUDGET_POOL_SCHEMA.to_string(),
        pool_id: format!("pool:cognition-market:{pool_suffix}"),
        graph_id: format!("graph:cognition-market:{pool_suffix}"),
        currency: "USD".to_string(),
        total_units: amount_units,
        allocations: Vec::new(),
    };
    let allocation = sign_finding_pool_allocation(
        FindingPoolAllocation {
            schema: FINDING_POOL_ALLOCATION_SCHEMA_V1.to_string(),
            allocation_id: String::new(),
            ledger_domain: ledger.ledger_domain().to_owned(),
            ledger_store_binding_sha256: ledger.ledger_store_binding_sha256().to_owned(),
            pool_id: pool.pool_id.clone(),
            pool_sha256: swarm_budget_pool_sha256(&pool).test_expect("hash pool"),
            graph_id: pool.graph_id.clone(),
            purpose: FINDING_POOL_PURPOSE_V1.to_string(),
            purchaser_id: format!("buyer-agent:{pool_suffix}"),
            purchaser_key: purchaser.public_key().id(),
            currency: "USD".to_string(),
            amount_units: amount_units.to_string(),
            nonce: format!("pool-allocation-nonce:{pool_suffix}"),
            authority: authority.public_key().id(),
            issued_at_unix_ms: 1_000,
            expires_at_unix_ms,
        },
        &signer(AuthorityRole::FindingPool, &authority),
    )
    .test_expect("sign pool allocation");
    let (body_ref, envelope_sha256) =
        allocation_evidence(&allocation, &pool, &authority.public_key(), ledger);
    PoolFixture {
        pool,
        allocation,
        body_ref,
        envelope_sha256,
        receipt_authority: Keypair::from_seed(&[receipt_seed; 32]),
        capability_issuer: Keypair::from_seed(&[78; 32]),
        authority,
        debit_signer: purchaser.clone(),
        substituted_debit_signature: None,
        purchaser,
        receipt_store,
        _receipt_directory: receipt_directory,
    }
}

/// Receipt trust for every kernel key these fixtures sign with: the ordinary
/// and rotated Receipt keys, and the FindingPool keys that sign pool mutation
/// receipts.
fn pool_receipt_trust() -> ReceiptTrustSource {
    let receipt = [99_u8, 100].map(|seed| Keypair::from_seed(&[seed; 32]).public_key());
    let pool = [76_u8, 77].map(|seed| Keypair::from_seed(&[seed; 32]).public_key());
    let pins = DisjointRoleKeys::from_pins(
        receipt
            .iter()
            .map(|key| (AuthorityRole::Receipt, key.clone()))
            .chain(
                pool.iter()
                    .map(|key| (AuthorityRole::FindingPool, key.clone())),
            ),
    )
    .test_expect("pin kernel receipt and finding pool keys");
    ReceiptTrustSource::fixed(
        TrustedKernelKeys::new(receipt, &pins)
            .and_then(|trusted| trusted.with_role(AuthorityRole::FindingPool, pool, &pins))
            .test_expect("trust kernel receipt and finding pool keys"),
    )
}

/// The kernel's Checkpoint key and the fixture's Capability issuer, pinned
/// for the receipt store's checkpoint and lineage reads.
fn pool_role_keys() -> Arc<DisjointRoleKeys> {
    Arc::new(
        DisjointRoleKeys::from_pins([
            (
                AuthorityRole::Checkpoint,
                Keypair::from_seed(&[80; 32]).public_key(),
            ),
            (
                AuthorityRole::Capability,
                Keypair::from_seed(&[78; 32]).public_key(),
            ),
        ])
        .test_expect("pin checkpoint and capability keys"),
    )
}

fn pool_kernel(fixture: &PoolFixture, kernel_key: Keypair, policy_hash: &str) -> ChioKernel {
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(kernel_key)),
            dispatch: signer(AuthorityRole::Dispatch, &Keypair::from_seed(&[79; 32])),
            capability: signer(AuthorityRole::Capability, &fixture.capability_issuer),
            checkpoint: Some(signer(
                AuthorityRole::Checkpoint,
                &Keypair::from_seed(&[80; 32]),
            )),
            finding_pool: Some(signer(
                AuthorityRole::FindingPool,
                &fixture.receipt_authority,
            )),
            exempt_dsse: None,
        },
        AuthorityProfile::CheckpointingFindingMarket,
    )
    .test_expect("install independent kernel signing slots");
    ChioKernel::new_with_clock(
        KernelConfig {
            authorities: Arc::new(authorities),
            verify_only_keys: Default::default(),
            capability_issuers: KeySet::default(),
            capability_trust_roots: Default::default(),
            max_delegation_depth: 1,
            policy_hash: policy_hash.to_owned(),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: true,
            allow_ephemeral_revocation_store: true,
            checkpoint_batch_size: DEFAULT_CHECKPOINT_BATCH_SIZE,
            retention_config: None,
            memory_budget: MemoryBudgetConfig::defaults(),
            deadlines: HotPathDeadlineConfig::default(),
        },
        chio_test_support::clock::clock(),
    )
    .test_expect("construct finding-market kernel")
}

fn debit(
    ledger: &SqliteFindingPoolLedger,
    fixture: &PoolFixture,
    purchase_id: &str,
    amount_units: u64,
) -> Result<chio_kernel::finding_pool::FindingPoolDebitReceipt, FindingPoolDebitError> {
    debit_at(ledger, fixture, purchase_id, amount_units, 2_000)
}

#[derive(Clone)]
struct StaticPurchaseVerifier {
    purchase: VerifiedFindingPurchase,
    tenant_id: Option<String>,
    subject_pins: Arc<DebitPins>,
    admissions: Arc<AtomicU64>,
    reject_verification: bool,
    reject_admission: bool,
}

impl FindingPurchaseVerifier for StaticPurchaseVerifier {
    fn resolve_caller(
        &self,
        binding: &FindingCallerBinding<'_>,
        usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial> {
        let id = &self.purchase.purchase_intent_id;
        if binding.request.request_id != format!("request:{id}")
            || binding.tenant_id != self.tenant_id.as_deref()
            || binding.durable_operation_id.is_empty()
        {
            return Err(FindingDenial::binding_mismatch(
                "caller binding does not match the enrolled context",
            ));
        }
        let usage = match usage {
            PurchaseSubjectUse::Fresh => FindingPoolDebitUse::Fresh,
            PurchaseSubjectUse::Historical => FindingPoolDebitUse::Historical,
        };
        self.subject_pins
            .resolve_debit_authorities(id, self.tenant_id.as_deref(), usage)
            .map(|pins| pins.purchaser)
            .map_err(|_| FindingDenial::authority_invalid("no caller enrollment"))
    }

    fn resolve_purchase_subject(
        &self,
        caller: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial> {
        let id = &self.purchase.purchase_intent_id;
        let expected = caller.admission.subject();
        if purchase != &self.purchase
            || caller.request.request_id != format!("request:{id}")
            || caller.admission.id() != format!("capability:{id}")
        {
            return Err(FindingDenial::binding_mismatch(
                "purchase subject request does not match the enrolled context",
            ));
        }
        let usage = match usage {
            PurchaseSubjectUse::Fresh => FindingPoolDebitUse::Fresh,
            PurchaseSubjectUse::Historical => FindingPoolDebitUse::Historical,
        };
        let pins = self
            .subject_pins
            .resolve_debit_authorities(id, self.tenant_id.as_deref(), usage)
            .map_err(|_| FindingDenial::authority_invalid("no purchase subject enrollment"))?;
        if pins.purchaser.id() != expected
            || pins.purchaser.id() == pins.allocation.id()
            || pins.purchaser.to_text() != purchase.payer_key_hex
        {
            return Err(FindingDenial::authority_invalid(
                "purchase subject does not match the independent pin",
            ));
        }
        Ok(pins.purchaser)
    }

    fn verify_funding(
        &self,
        caller: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        _caller_key: &PublicKey,
    ) -> Result<FindingPoolFunding, FindingDenial> {
        if purchase != &self.purchase
            || caller.tenant_id != self.tenant_id.as_deref()
            || caller.durable_operation_id.is_empty()
        {
            return Err(FindingDenial::binding_mismatch(
                "funding lookup does not match the purchase context",
            ));
        }
        // Debit fixtures have an allocation and a purchaser authorization, but
        // neither authenticates a funding choice for a durable operation.
        Err(FindingDenial::unavailable(
            "no authenticated durable funding record",
        ))
    }

    fn verify_purchase(
        &self,
        _caller: &FindingCallerBinding<'_>,
        _view: &FindingPurchaseContextView<'_>,
    ) -> Result<VerifiedFindingPurchase, FindingDenial> {
        if self.reject_verification {
            Err(FindingDenial::authority_invalid(
                "purchase verifier key is retired",
            ))
        } else {
            Ok(self.purchase.clone())
        }
    }

    fn verify_purchase_admission(
        &self,
        _caller: &FindingCallerBinding<'_>,
        _view: &FindingPurchaseContextView<'_>,
        _verified: &VerifiedFindingPurchase,
        _now_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        self.admissions.fetch_add(1, Ordering::SeqCst);
        if self.reject_admission {
            Err(FindingDenial::stale_or_superseded(
                "purchase admission is no longer live",
            ))
        } else {
            Ok(())
        }
    }

    fn mark_capture_pending(
        &self,
        _caller: &FindingCallerBinding<'_>,
        _verified: &VerifiedFindingPurchase,
        _marked_at_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        Ok(())
    }
}

fn debit_at(
    ledger: &SqliteFindingPoolLedger,
    fixture: &PoolFixture,
    purchase_id: &str,
    amount_units: u64,
    now_unix_ms: u64,
) -> Result<chio_kernel::finding_pool::FindingPoolDebitReceipt, FindingPoolDebitError> {
    debit_at_with_status(
        ledger,
        fixture,
        purchase_id,
        amount_units,
        now_unix_ms,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn debit_at_with_status(
    ledger: &SqliteFindingPoolLedger,
    fixture: &PoolFixture,
    purchase_id: &str,
    amount_units: u64,
    now_unix_ms: u64,
    status_verifier: Option<Arc<dyn FindingStatusProofVerifier>>,
    status_proof_b64: Option<&str>,
) -> Result<chio_kernel::finding_pool::FindingPoolDebitReceipt, FindingPoolDebitError> {
    debit_at_with_policy(
        ledger,
        fixture,
        purchase_id,
        amount_units,
        now_unix_ms,
        status_verifier,
        status_proof_b64,
        Arc::new(AtomicU64::new(0)),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn debit_at_with_policy(
    ledger: &SqliteFindingPoolLedger,
    fixture: &PoolFixture,
    purchase_id: &str,
    amount_units: u64,
    now_unix_ms: u64,
    status_verifier: Option<Arc<dyn FindingStatusProofVerifier>>,
    status_proof_b64: Option<&str>,
    purchase_admissions: Arc<AtomicU64>,
    reject_purchase_admission: bool,
) -> Result<chio_kernel::finding_pool::FindingPoolDebitReceipt, FindingPoolDebitError> {
    debit_at_with_policy_and_kernel_key(
        ledger,
        fixture,
        purchase_id,
        amount_units,
        now_unix_ms,
        status_verifier,
        status_proof_b64,
        purchase_admissions,
        reject_purchase_admission,
        Keypair::from_seed(&[99_u8; 32]),
    )
}

#[allow(clippy::too_many_arguments)]
fn debit_at_with_policy_and_kernel_key(
    ledger: &SqliteFindingPoolLedger,
    fixture: &PoolFixture,
    purchase_id: &str,
    amount_units: u64,
    now_unix_ms: u64,
    status_verifier: Option<Arc<dyn FindingStatusProofVerifier>>,
    status_proof_b64: Option<&str>,
    purchase_admissions: Arc<AtomicU64>,
    reject_purchase_admission: bool,
    kernel_key: Keypair,
) -> Result<chio_kernel::finding_pool::FindingPoolDebitReceipt, FindingPoolDebitError> {
    debit_at_with_policy_and_authority(
        ledger,
        fixture,
        purchase_id,
        amount_units,
        now_unix_ms,
        status_verifier,
        status_proof_b64,
        purchase_admissions,
        reject_purchase_admission,
        kernel_key,
        fixture.authority.public_key(),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn debit_at_with_policy_and_authority(
    ledger: &SqliteFindingPoolLedger,
    fixture: &PoolFixture,
    purchase_id: &str,
    amount_units: u64,
    now_unix_ms: u64,
    status_verifier: Option<Arc<dyn FindingStatusProofVerifier>>,
    status_proof_b64: Option<&str>,
    purchase_admissions: Arc<AtomicU64>,
    reject_purchase_admission: bool,
    kernel_key: Keypair,
    allocation_authority: PublicKey,
    reject_purchase_verification: bool,
) -> Result<chio_kernel::finding_pool::FindingPoolDebitReceipt, FindingPoolDebitError> {
    debit_at_with_policy_and_authority_and_tenant(
        ledger,
        fixture,
        purchase_id,
        amount_units,
        now_unix_ms,
        status_verifier,
        status_proof_b64,
        purchase_admissions,
        reject_purchase_admission,
        kernel_key,
        allocation_authority,
        reject_purchase_verification,
        None,
        SessionState::Ready,
    )
}

fn debit_purchase(
    fixture: &PoolFixture,
    purchase_id: &str,
    amount_units: u64,
) -> VerifiedFindingPurchase {
    VerifiedFindingPurchase {
        finding_id: "a".repeat(64),
        listing_id: "listing:cognition-market:1".to_string(),
        payload_sha256: "c".repeat(64),
        payload_media_type: "application/json".to_string(),
        expected_status_feed_id: "status-feed/test".to_string(),
        accepted_price: MonetaryAmount {
            units: amount_units,
            currency: "USD".to_string(),
        },
        payer_key_hex: fixture.purchaser.public_key().to_text(),
        reservation_id: format!("reservation:{purchase_id}"),
        purchase_intent_id: purchase_id.to_string(),
        authoritative_payment_operation_id: format!("payment:{purchase_id}"),
        accepted_bid_envelope_sha256: sha256_hex(purchase_id.as_bytes()),
        venue_admission_envelope_sha256: "d".repeat(64),
        status_proof: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn debit_at_with_policy_and_authority_and_tenant(
    ledger: &SqliteFindingPoolLedger,
    fixture: &PoolFixture,
    purchase_id: &str,
    amount_units: u64,
    now_unix_ms: u64,
    status_verifier: Option<Arc<dyn FindingStatusProofVerifier>>,
    status_proof_b64: Option<&str>,
    purchase_admissions: Arc<AtomicU64>,
    reject_purchase_admission: bool,
    kernel_key: Keypair,
    allocation_authority: PublicKey,
    reject_purchase_verification: bool,
    tenant_id: Option<&str>,
    session_state: SessionState,
) -> Result<chio_kernel::finding_pool::FindingPoolDebitReceipt, FindingPoolDebitError> {
    let verifier = StaticPurchaseVerifier {
        purchase: debit_purchase(fixture, purchase_id, amount_units),
        tenant_id: tenant_id.map(str::to_owned),
        subject_pins: Arc::new(DebitPins::default()),
        admissions: purchase_admissions,
        reject_verification: reject_purchase_verification,
        reject_admission: reject_purchase_admission,
    };
    let _runtime = chio_test_support::clock::scope_unix_secs(now_unix_ms / 1_000);
    let mut kernel = pool_kernel(fixture, kernel_key, "finding-pool-ledger-test");
    kernel
        .set_receipt_store_handle(fixture.receipt_store.clone())
        .test_expect("configure durable receipt store");
    kernel.set_finding_purchase_verifier(Arc::new(verifier));
    kernel
        .set_finding_pool_allocation_authority(allocation_authority)
        .test_expect("configure pool allocation authority");
    kernel
        .set_finding_pool_ledger(Arc::new(ledger.clone()))
        .test_expect("configure qualified pool ledger");
    if let Some(status_verifier) = status_verifier {
        kernel.set_finding_status_proof_verifier(status_verifier);
    }
    let marker = FindingPurchaseMarkerV1 {
        finding_id: "a".repeat(64),
        listing_id: "listing:cognition-market:1".to_string(),
        settlement: FindingSettlementSelector::LocalReversibleHold,
    };
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: format!("capability:{purchase_id}"),
            issuer: fixture.capability_issuer.public_key().id(),
            subject: fixture.purchaser.public_key().id(),
            scope: ChioScope::default(),
            issued_at: 1,
            expires_at: 1_000,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &signer(AuthorityRole::Capability, &fixture.capability_issuer),
    )
    .test_expect("sign purchase capability with its configured issuer");
    let agent_id = fixture.purchaser.public_key().id().to_hex();
    let session_id = kernel
        .open_session(agent_id.clone(), vec![capability.clone()])
        .test_expect("open authenticated purchaser session");
    if let Some(tenant_id) = tenant_id {
        kernel
            .set_session_auth_context(
                &session_id,
                SessionAuthContext::streamable_http_oauth_bearer_with_claims(
                    OAuthBearerSessionAuthInput {
                        principal: Some(format!("oidc:https://issuer.example#sub:{agent_id}")),
                        issuer: Some("https://issuer.example".to_owned()),
                        subject: Some(agent_id.clone()),
                        audience: Some("chio-mcp".to_owned()),
                        scopes: vec!["mcp:invoke".to_owned()],
                        federated_claims: OAuthBearerFederatedClaims {
                            tenant_id: Some(tenant_id.to_owned()),
                            ..OAuthBearerFederatedClaims::default()
                        },
                        enterprise_identity: None,
                        token_fingerprint: Some("finding-pool-test-token".to_owned()),
                        origin: Some("https://app.example".to_owned()),
                    },
                ),
            )
            .test_expect("install authenticated purchaser tenant");
    }
    match session_state {
        SessionState::Initializing => {}
        SessionState::Ready => kernel
            .activate_session(&session_id)
            .test_expect("activate purchaser session"),
        SessionState::Draining => {
            kernel
                .activate_session(&session_id)
                .test_expect("activate purchaser session before draining");
            kernel
                .begin_draining_session(&session_id)
                .test_expect("begin draining purchaser session");
        }
        SessionState::Closed => kernel
            .close_session(&session_id)
            .test_expect("close purchaser session"),
    }
    let operation_context = OperationContext::new(
        session_id,
        RequestId::new(format!("request:{purchase_id}")),
        agent_id,
    );
    let arguments = serde_json::Value::Null;
    let context_b64 = "test-purchase-context";
    let expected_output_digest = "c".repeat(64);
    let mut purchaser_authorization = SignedExportEnvelope::sign(
        FindingPoolDebitAuthorization {
            schema: FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1.to_owned(),
            purchase_id: purchase_id.to_owned(),
            allocation_envelope_sha256: fixture.envelope_sha256.clone(),
            purchaser_id: fixture.allocation.body.purchaser_id.clone(),
            purchase_context_sha256: sha256_hex(context_b64.as_bytes()),
            capability_id: capability.id.clone(),
            server_id: "finding-server".to_owned(),
            tool_name: "read_finding".to_owned(),
            arguments_sha256: sha256_hex(
                &canonical_json_bytes(&arguments).test_expect("canonicalize debit arguments"),
            ),
            expected_output_digest: expected_output_digest.clone(),
            expires_at_unix_ms: now_unix_ms.saturating_add(60_000).to_string(),
        },
        &signer(AuthorityRole::Subject, &fixture.debit_signer),
    )
    .test_expect("sign purchaser debit authorization");
    if let Some(signature) = &fixture.substituted_debit_signature {
        purchaser_authorization.signature = signature.clone();
    }
    kernel.debit_finding_pool_purchase(FindingPoolDebitRequest {
        operation_context: &operation_context,
        allocation: &fixture.allocation,
        pool: &fixture.pool,
        expected_allocation_envelope_sha256: &fixture.envelope_sha256,
        purchaser_id: &fixture.allocation.body.purchaser_id,
        purchaser_authorization: &purchaser_authorization,
        purchase_context: FindingPurchaseContextView {
            caller_subject: fixture.purchaser.public_key().id(),
            marker: &marker,
            context_b64,
            capability: &capability,
            server_id: "finding-server",
            tool_name: "read_finding",
            arguments: &arguments,
            expected_output_digest: &expected_output_digest,
        },
        status_proof_b64,
    })
}

#[derive(Clone)]
struct StaticStatusVerifier {
    admissions: Arc<AtomicU64>,
}

impl FindingStatusProofVerifier for StaticStatusVerifier {
    fn verify_status_proof(
        &self,
        view: &FindingStatusProofContextView<'_>,
    ) -> Result<VerifiedFindingStatusProof, FindingDenial> {
        if view.proof_b64 != "live-status-proof"
            || view.expected_finding_id != "a".repeat(64)
            || view.expected_feed_id != "status-feed/test"
        {
            return Err(FindingDenial::binding_mismatch("status proof mismatch"));
        }
        Ok(VerifiedFindingStatusProof {
            feed_id: "status-feed/test".to_owned(),
            key_domain_nonce: 1,
            map_epoch: 1,
            status_epoch_id: "b".repeat(64),
            status_epoch_artifact_sha256: "c".repeat(64),
            proof_sha256: "d".repeat(64),
            root_hash: "e".repeat(64),
            non_inclusion_checked_at: 2,
            operator_authorization_sha256: "f".repeat(64),
            service_bond_evidence_sha256: "1".repeat(64),
        })
    }

    fn verify_status_admission(
        &self,
        _view: &FindingStatusProofContextView<'_>,
        _verified: &VerifiedFindingStatusProof,
        _now_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        self.admissions.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn cognition_market_debit_rejects_non_ready_sessions_before_reservation() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);

    for (state, suffix) in [
        (SessionState::Initializing, "initializing"),
        (SessionState::Draining, "draining"),
        (SessionState::Closed, "closed"),
    ] {
        let purchase_id = format!("purchase:session:{suffix}");
        let purchase_admissions = Arc::new(AtomicU64::new(0));
        let error = debit_at_with_policy_and_authority_and_tenant(
            &ledger,
            &fixture,
            &purchase_id,
            10,
            2_000,
            None,
            None,
            Arc::clone(&purchase_admissions),
            false,
            Keypair::from_seed(&[99_u8; 32]),
            fixture.authority.public_key(),
            false,
            Some("tenant-A"),
            state,
        )
        .test_expect_err("non-ready sessions must not reserve pool allocation");
        assert!(
            matches!(error, FindingPoolDebitError::SessionContext(ref message) if message.contains("cannot handle tool_call") && message.contains(suffix)),
            "unexpected {suffix} session error: {error}"
        );
        assert_eq!(purchase_admissions.load(Ordering::SeqCst), 0);
        assert!(!ledger
            .contains_purchase(&purchase_id)
            .test_expect("inspect rejected session reservation"));
    }
}

#[test]
fn cognition_market_authenticated_pool_restart_never_exceeds_signed_amount() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let ledger =
        Arc::new(open_qualified(&database, ledger_domain()).test_expect("open qualified ledger"));
    let fixture = Arc::new(fixture(100, &ledger));

    let mut handles = Vec::new();
    for index in 0..20_u64 {
        let ledger = Arc::clone(&ledger);
        let fixture = Arc::clone(&fixture);
        handles.push(thread::spawn(move || {
            debit(
                &ledger,
                &fixture,
                &format!("purchase:concurrent:{index}"),
                10,
            )
        }));
    }

    let mut successful = 0_u64;
    let mut exhausted = 0_u64;
    let mut successful_purchase_id = None;
    for handle in handles {
        match handle.join().test_expect("join debit thread") {
            Ok(receipt) => {
                successful += 1;
                successful_purchase_id.get_or_insert(receipt.purchase_id.clone());
                assert_eq!(receipt.state, FindingPoolDebitState::Reserved);
                assert!(receipt.reserved_after_units <= 100);
            }
            Err(FindingPoolDebitError::Ledger(FindingPoolLedgerError::AmountExceeded)) => {
                exhausted += 1;
            }
            Err(error) => panic!("unexpected pool debit result: {error}"),
        }
    }
    assert_eq!(successful, 10);
    assert_eq!(exhausted, 10);
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read reserved units"),
        Some(100)
    );
    assert_eq!(
        ledger
            .spent_units(&fixture.body_ref)
            .test_expect("read spent units"),
        Some(0)
    );

    drop(ledger);
    let restarted = open_qualified(&database, ledger_domain()).test_expect("restart ledger");
    assert_eq!(
        restarted
            .reserved_units(&fixture.body_ref)
            .test_expect("read restarted reservations"),
        Some(100)
    );
    let replay_purchase_id = successful_purchase_id
        .as_deref()
        .test_expect("at least one successful purchase id");
    let replay = debit(&restarted, &fixture, replay_purchase_id, 10)
        .test_expect("exact replay after restart");
    assert!(replay.replayed);
    assert_eq!(replay.state, FindingPoolDebitState::Reserved);
    assert!(replay.reserved_after_units <= 100);
    assert_eq!(
        restarted
            .reserved_units(&fixture.body_ref)
            .test_expect("read reservations after replay"),
        Some(100)
    );

    let verifier_drift_replay = debit(&restarted, &fixture, replay_purchase_id, 11)
        .test_expect("replay uses the retained signed debit request");
    assert!(verifier_drift_replay.replayed);
    assert_eq!(verifier_drift_replay.amount_units, 10);
    assert_eq!(
        verifier_drift_replay.reserved_after_units,
        replay.reserved_after_units
    );
    assert_eq!(
        restarted
            .reserved_units(&fixture.body_ref)
            .test_expect("read reservations after verifier drift replay"),
        Some(100)
    );

    assert!(matches!(
        debit(&restarted, &fixture, "purchase:restart-overflow", 11),
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::AmountExceeded
        ))
    ));
}

#[test]
fn cognition_market_pool_resigned_allocation_reuses_balance_and_retains_original_evidence() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let original = fixture(10, &ledger);
    let first =
        debit(&ledger, &original, "purchase:original", 7).test_expect("reserve first debit");
    assert!(!first.replayed);
    assert_eq!(first.allocation_body_ref, original.body_ref);
    assert_eq!(first.reserved_after_units, 7);
    drop(ledger);

    let ledger = open_qualified(&database, ledger_domain()).test_expect("reopen qualified ledger");
    let mut resigned = original.clone();
    resigned.sign_allocation(original.allocation.body.clone(), &ledger);
    assert_eq!(resigned.allocation.body, original.allocation.body);
    assert_eq!(resigned.body_ref, original.body_ref);
    // Each call signs a new purchaser authorization over the actual envelope.
    // The resulting reservation is keyed by the verified body reference.
    let replay = debit(&ledger, &resigned, "purchase:original", 7)
        .test_expect("replay after re-signing the same allocation");
    assert!(replay.replayed);
    assert_eq!(replay.allocation_body_ref, first.allocation_body_ref);
    assert_eq!(replay.reserved_after_units, 7);
    assert_eq!(
        ledger
            .reserved_units(&original.body_ref)
            .test_expect("read replay balance"),
        Some(7)
    );
    assert_eq!(
        debit(&ledger, &resigned, "purchase:overflow", 4),
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::AmountExceeded
        ))
    );
    let second = debit(&ledger, &resigned, "purchase:remainder", 3)
        .test_expect("reserve just the remaining capacity under the second signature");
    assert!(!second.replayed);
    assert_eq!(second.allocation_body_ref, original.body_ref);
    assert_eq!(
        ledger
            .reserved_units(&original.body_ref)
            .test_expect("read shared balance"),
        Some(10)
    );
    assert_eq!(
        ledger
            .spent_units(&original.body_ref)
            .test_expect("read shared spend"),
        Some(0)
    );

    let connection =
        rusqlite::Connection::open(&database).test_expect("inspect allocation evidence");
    let counts: (i64, i64, i64) = connection
        .query_row(
            "SELECT (SELECT count(*) FROM finding_pool_allocations),
                (SELECT count(*) FROM finding_pool_debits),
                (SELECT count(*) FROM finding_pool_receipt_outbox)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .test_expect("count charged reservations and emitted mutations");
    assert_eq!(counts, (1, 2, 2));
    for (purchase, evidence) in [
        ("purchase:original", &original),
        ("purchase:remainder", &resigned),
    ] {
        let (reference, purchaser, debit_hash, mutation_hash, receipt_json): (
            String,
            String,
            String,
            String,
            String,
        ) = connection
            .query_row(
                "SELECT a.allocation_body_ref, a.purchaser_key_id,
                        d.allocation_envelope_sha256, o.allocation_envelope_sha256,
                        o.signed_receipt_json
                   FROM finding_pool_allocations a
                   JOIN finding_pool_debits d USING (allocation_body_ref)
                   JOIN finding_pool_receipt_outbox o USING (purchase_id)
                  WHERE d.purchase_id = ?1 AND o.mutation_kind = 'reserve'",
                [purchase],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .test_expect("read original per-debit envelope evidence");
        assert_eq!(reference, original.body_ref.to_hex());
        assert_eq!(purchaser, original.purchaser.public_key().id().to_hex());
        assert_eq!(debit_hash, evidence.envelope_sha256);
        assert_eq!(mutation_hash, evidence.envelope_sha256);
        let receipt: ChioReceipt =
            serde_json::from_str(&receipt_json).test_expect("decode original mutation evidence");
        assert_pool_receipt(&receipt, &original.receipt_authority.public_key());
        assert_eq!(receipt.capability_id, evidence.envelope_sha256);
        assert_eq!(
            receipt
                .action
                .parameters
                .get("allocation_envelope_sha256")
                .and_then(serde_json::Value::as_str),
            Some(evidence.envelope_sha256.as_str())
        );
    }
}

fn assert_pool_receipt(receipt: &ChioReceipt, pinned: &PublicKey) {
    const SCHEMA: &str = chio_core::receipt::body::CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA;
    ensure_schema_role(SCHEMA, AuthorityRole::FindingPool)
        .test_expect("mutation receipts must be registered for the FindingPool role");
    assert_eq!(receipt.signer, pinned.id());
    // The store selects the verification schema with the same fn: it must
    // name the schema the kernel signed this receipt under.
    assert_eq!(receipt.wrapper_schema(), SCHEMA);
    let body = receipt.body();
    body.validate_signable_semantics()
        .test_expect("valid mutation receipt body");
    assert_eq!(
        chio_receipt_id(&body).test_expect("derive mutation receipt id"),
        receipt.id
    );
    verify_wrapped(
        pinned,
        SCHEMA,
        &ChioReceiptSigningBody::from(&body),
        &receipt.signature,
    )
    .test_expect("verify the mutation receipt under the independent FindingPool pin");
    assert!(
        !matches!(receipt.verify_signature(pinned), Ok(true)),
        "a mutation receipt must not verify as an ordinary kernel receipt"
    );
}

#[test]
fn sqlite_outbox_claim_serializes_independent_ledger_instances() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let producer = open_qualified(&database, ledger_domain()).test_expect("open producer ledger");
    let fixture = fixture(100, &producer);
    debit(&producer, &fixture, "purchase:outbox-claim:first", 10)
        .test_expect("commit and project first pool debit");
    debit(&producer, &fixture, "purchase:outbox-claim:second", 10)
        .test_expect("commit and project second pool debit");
    let connection = rusqlite::Connection::open(&database).test_expect("open outbox fixture");
    assert_eq!(
        connection
            .execute(
                "UPDATE finding_pool_receipt_outbox \
                 SET acknowledged_at_unix_ms = NULL, delivery_claim_owner = NULL, \
                     delivery_claim_expires_at_unix_ms = NULL",
                [],
            )
            .test_expect("restage two pending outbox rows"),
        2
    );
    drop(connection);

    let first = open_qualified(&database, ledger_domain()).test_expect("open first consumer");
    let second = open_qualified(&database, ledger_domain()).test_expect("open second consumer");
    let pinned = fixture.receipt_authority.public_key();
    first
        .bind_receipt_authority(&pinned)
        .test_expect("bind first consumer pin");
    assert!(matches!(
        second.claim_pending_mutation_receipts("worker:second", 3_000, 60_000, 1),
        Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
    ));
    second
        .bind_receipt_authority(&pinned)
        .test_expect("bind second consumer pin");
    let claimed = first
        .claim_pending_mutation_receipts("worker:first", 3_000, 60_000, 1)
        .test_expect("first consumer claims the row");
    assert_eq!(claimed.len(), 1);
    let blocked = second
        .claim_pending_mutation_receipts("worker:second", 3_000, 60_000, 1)
        .test_expect("second consumer observes the live claim")
        .is_empty();
    assert!(blocked, "a live head lease must block the later receipt");
    assert!(second
        .acknowledge_mutation_receipt(&claimed[0].id, "worker:second", 3_001)
        .is_err());
    first
        .acknowledge_mutation_receipt(&claimed[0].id, "worker:first", 3_001)
        .test_expect("claim owner acknowledges the projection");
    let second_claim = second
        .claim_pending_mutation_receipts("worker:second", 3_002, 60_000, 1)
        .test_expect("claim the second receipt after acknowledging the head");
    assert_eq!(second_claim.len(), 1);
    second
        .acknowledge_mutation_receipt(&second_claim[0].id, "worker:second", 3_003)
        .test_expect("second consumer acknowledges the next projection");
}

#[test]
fn sqlite_outbox_restart_reclaims_a_prior_epoch_after_clock_rollback() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let domain = ledger_domain();
    let producer = open_qualified(&database, &domain).test_expect("open producer ledger");
    let fixture = fixture(100, &producer);
    debit(&producer, &fixture, "purchase:outbox-restart", 10)
        .test_expect("commit and project pool debit");
    let connection = rusqlite::Connection::open(&database).test_expect("open outbox fixture");
    let epoch = connection
        .query_row(
            "SELECT outbox_lease_epoch FROM finding_pool_ledger_metadata WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .test_expect("read producer lease epoch");
    assert_eq!(
        connection
            .execute(
                "UPDATE finding_pool_receipt_outbox \
                 SET acknowledged_at_unix_ms = NULL, delivery_claim_owner = 'worker:crashed', \
                     delivery_claim_expires_at_unix_ms = 9000000000000000, \
                     delivery_claim_epoch = ?1",
                [epoch],
            )
            .test_expect("stage prior-epoch lease"),
        1
    );
    drop(connection);
    drop(producer);

    let restarted = open_qualified(&database, &domain).test_expect("restart ledger");
    restarted
        .bind_receipt_authority(&fixture.receipt_authority.public_key())
        .test_expect("bind the independent pin after restart");
    let claimed = restarted
        .claim_pending_mutation_receipts("worker:replacement", 1, 60_000, 1)
        .test_expect("new epoch reclaims prior lease despite wall-clock rollback");
    assert_eq!(claimed.len(), 1);
}

#[test]
fn cognition_market_pool_ledger_persists_its_authority_selected_domain() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    drop(
        open_qualified(&database, ledger_domain())
            .test_expect("initialize qualified ledger domain"),
    );

    assert!(matches!(
        open_qualified(&database, "ledger:cognition-market:other-deployment",),
        Err(FindingPoolLedgerError::LedgerDomainMismatch)
    ));
}

#[test]
fn cognition_market_pool_domain_excludes_a_second_live_store() {
    let first_directory = tempfile::tempdir().test_expect("create first ledger directory");
    let second_directory = tempfile::tempdir().test_expect("create second ledger directory");
    let domain = format!("{}:exclusive", ledger_domain());
    let first_path = first_directory.path().join("pool.sqlite3");
    let second_path = second_directory.path().join("pool.sqlite3");
    let first = open_qualified(&first_path, &domain).test_expect("open first domain owner");
    let same = open_qualified(&first_path, &domain)
        .test_expect("share the lease for the same durable store");
    assert!(matches!(
        open_qualified(&second_path, &domain),
        Err(FindingPoolLedgerError::LedgerDomainInUse)
    ));
    drop(same);
    drop(first);
}

#[test]
fn cognition_market_allocation_binds_one_concrete_store_across_deployments() {
    let first_directory = tempfile::tempdir().test_expect("create first ledger directory");
    let second_directory = tempfile::tempdir().test_expect("create second ledger directory");
    let domain = format!("{}:store-binding", ledger_domain());
    let first = open_qualified(first_directory.path().join("pool.sqlite3"), &domain)
        .test_expect("open allocation-bound store");
    let fixture = fixture(100, &first);
    let first_binding = first.ledger_store_binding_sha256().to_owned();
    drop(first);

    let second = open_qualified(second_directory.path().join("pool.sqlite3"), &domain)
        .test_expect("open distinct deployment store");
    assert_ne!(second.ledger_store_binding_sha256(), first_binding);
    let error = debit(&second, &fixture, "purchase:wrong-store", 10)
        .test_expect_err("allocation must not cross its authority-bound store");
    assert!(matches!(error, FindingPoolDebitError::Allocation(_)));
}

#[test]
fn cognition_market_sqlite_clone_cannot_reuse_the_store_binding() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let source_path = directory.path().join("source.sqlite3");
    let clone_path = directory.path().join("clone.sqlite3");
    let domain = format!("{}:clone-binding", ledger_domain());
    let source = open_qualified(&source_path, &domain).test_expect("open source ledger");
    let source_binding = source.ledger_store_binding_sha256().to_owned();
    drop(source);

    std::fs::copy(&source_path, &clone_path).test_expect("copy SQLite ledger");
    assert!(matches!(
        open_qualified(&clone_path, &domain),
        Err(FindingPoolLedgerError::LedgerStoreBindingMismatch)
    ));

    let reopened = open_qualified(&source_path, &domain).test_expect("reopen source ledger");
    assert_eq!(reopened.ledger_store_binding_sha256(), source_binding);
}

#[test]
fn cognition_market_pool_receipts_survive_ordinary_kernel_key_rotation() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    debit(&ledger, &fixture, "purchase:before-rotation", 10)
        .test_expect("reserve before kernel key rotation");

    let reopened =
        open_qualified(&database, ledger_domain()).test_expect("reopen qualified ledger");
    debit_at_with_policy_and_kernel_key(
        &reopened,
        &fixture,
        "purchase:after-rotation",
        10,
        2_001,
        None,
        None,
        Arc::new(AtomicU64::new(0)),
        false,
        Keypair::from_seed(&[100_u8; 32]),
    )
    .test_expect("reserve after ordinary kernel key rotation");

    let connection = rusqlite::Connection::open(&database).test_expect("open receipt outbox");
    let mut statement = connection
        .prepare("SELECT signed_receipt_json FROM finding_pool_receipt_outbox ORDER BY rowid")
        .test_expect("prepare receipt authority query");
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .test_expect("query receipt authorities");
    let stable_authority = fixture.receipt_authority.public_key();
    assert_ne!(stable_authority.id(), fixture.authority.public_key().id());
    let rotated_kernel_key = Keypair::from_seed(&[100_u8; 32]).public_key();
    let mut receipt_count = 0;
    for row in rows {
        let receipt: ChioReceipt =
            serde_json::from_str(&row.test_expect("read signed mutation receipt"))
                .test_expect("decode signed mutation receipt");
        assert_pool_receipt(&receipt, &stable_authority);
        assert_ne!(receipt.signer, rotated_kernel_key.id());
        receipt_count += 1;
    }
    assert_eq!(receipt_count, 2);
}

#[test]
fn cognition_market_pool_receipt_authority_is_pinned_ledger_wide() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let first = fixture_for_pool(100, 10_000, "receipt-authority-one", 71, 72, 76, &ledger);
    debit(&ledger, &first, "purchase:receipt-authority-one", 10)
        .test_expect("record the first ledger authority");

    let second = fixture_for_pool(100, 10_000, "receipt-authority-two", 73, 74, 77, &ledger);
    assert_eq!(
        ledger.bind_receipt_authority(&second.receipt_authority.public_key()),
        Err(FindingPoolLedgerError::ReceiptAuthorityMismatch)
    );
    let reopened =
        open_qualified(&database, ledger_domain()).test_expect("reopen authority-bound ledger");
    reopened
        .bind_receipt_authority(&first.receipt_authority.public_key())
        .test_expect("retain the same receipt authority across reopen");
}

#[test]
fn cognition_market_pool_refuses_outbox_receipts_without_bound_authority() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture_for_pool(
        100,
        10_000,
        "receipt-authority-unauthored",
        71,
        72,
        76,
        &ledger,
    );
    debit(
        &ledger,
        &fixture,
        "purchase:receipt-authority-unauthored",
        10,
    )
    .test_expect("record an outbox receipt under the bound authority");

    let connection = rusqlite::Connection::open(&database).test_expect("open ledger metadata");
    let receipt_sink_id = connection
        .query_row(
            "SELECT receipt_sink_id FROM finding_pool_ledger_metadata WHERE singleton = 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .test_expect("read the bound receipt sink");
    connection
        .execute(
            "UPDATE finding_pool_ledger_metadata SET receipt_authority_id = NULL",
            [],
        )
        .test_expect("clear the bound receipt authority");
    drop(connection);

    let authority = fixture.receipt_authority.public_key();
    assert_eq!(
        ledger.bind_receipt_authority(&authority),
        Err(FindingPoolLedgerError::UnauthoredReceiptOutbox)
    );
    assert_eq!(
        ledger.bind_receipt_configuration(&authority, &receipt_sink_id),
        Err(FindingPoolLedgerError::UnauthoredReceiptOutbox)
    );
    assert!(matches!(
        open_qualified(&database, ledger_domain()),
        Err(FindingPoolLedgerError::UnauthoredReceiptOutbox)
    ));
}

#[test]
fn cognition_market_pool_configuration_failure_is_atomic() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified ledger");
    ledger
        .bind_receipt_sink("receipt-sink:existing")
        .test_expect("bind the receipt sink alone");
    let rejected_authority = Keypair::from_seed(&[73_u8; 32]).public_key();
    assert_eq!(
        ledger.bind_receipt_configuration(&rejected_authority, "receipt-sink:wrong"),
        Err(FindingPoolLedgerError::ReceiptSinkMismatch)
    );

    let accepted_authority = Keypair::from_seed(&[71_u8; 32]).public_key();
    ledger
        .bind_receipt_configuration(&accepted_authority, "receipt-sink:existing")
        .test_expect("bind both identities after the rejected attempt");
}

#[test]
fn cognition_market_pool_rejects_authority_purchaser_digest_and_pool_substitution() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);

    let mut wrong_digest = fixture.clone();
    wrong_digest.envelope_sha256 = "0".repeat(64);
    assert_eq!(
        debit(&ledger, &wrong_digest, "purchase:wrong-digest", 10),
        Err(FindingPoolDebitError::EnvelopeDigestMismatch)
    );

    let mut wrong_authority = fixture.clone();
    wrong_authority.authority = Keypair::from_seed(&[73_u8; 32]);
    assert!(matches!(
        debit(&ledger, &wrong_authority, "purchase:wrong-authority", 10),
        Err(FindingPoolDebitError::Allocation(_))
    ));

    // A full public key cannot occupy either field in an ID-only body.
    let full_key = fixture.authority.public_key().to_text();
    assert!(PublicKey::from_text(&full_key).is_ok());
    for field in ["authority", "purchaser_key"] {
        let mut body =
            serde_json::to_value(&fixture.allocation.body).test_expect("encode allocation");
        *body.get_mut(field).test_expect("allocation identity field") = serde_json::json!(full_key);
        assert!(serde_json::from_value::<FindingPoolAllocation>(body).is_err());
    }
    let wrong_role =
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, fixture.authority.public_key())])
            .test_expect("enroll the real allocation key for a different role");
    let authority_error = verify_finding_pool_allocation(
        &fixture.allocation,
        &fixture.pool,
        &wrong_role,
        ledger.ledger_domain(),
        ledger.ledger_store_binding_sha256(),
        2_000,
    )
    .test_expect_err("a matching key outside FindingPool is not allocation authority");
    assert!(authority_error
        .to_string()
        .contains("unresolved FindingPool signer"));

    let mut wrong_purchaser = fixture.clone();
    wrong_purchaser.purchaser = Keypair::from_seed(&[74_u8; 32]);
    assert_eq!(
        debit(&ledger, &wrong_purchaser, "purchase:wrong-purchaser", 10),
        Err(FindingPoolDebitError::PurchaserMismatch)
    );

    let mut invalid_signature = fixture.clone();
    invalid_signature.substituted_debit_signature = Some(fixture.allocation.signature.clone());
    assert_eq!(
        debit(
            &ledger,
            &invalid_signature,
            "purchase:invalid-debit-signature",
            10
        ),
        Err(FindingPoolDebitError::PurchaserAuthorization(
            "signature is invalid".into()
        )),
        "a matching Subject id does not authenticate a signature from another schema"
    );

    let mut copied_context_without_key = fixture.clone();
    copied_context_without_key.debit_signer = Keypair::from_seed(&[74_u8; 32]);
    assert_eq!(
        debit(
            &ledger,
            &copied_context_without_key,
            "purchase:copied-context-without-key",
            10,
        ),
        Err(FindingPoolDebitError::PurchaserMismatch)
    );
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read reservations after rejected copied context"),
        None,
        "a caller without the purchaser key cannot create the allocation row"
    );

    let mut unpinned_purchaser = fixture.clone();
    let mut allocation = fixture.allocation.body.clone();
    unpinned_purchaser.purchaser = Keypair::from_seed(&[74; 32]);
    unpinned_purchaser.debit_signer = unpinned_purchaser.purchaser.clone();
    allocation.purchaser_key = unpinned_purchaser.purchaser.public_key().id();
    unpinned_purchaser.sign_allocation(allocation, &ledger);
    assert_ne!(unpinned_purchaser.body_ref, fixture.body_ref);
    assert_eq!(
        debit(
            &ledger,
            &unpinned_purchaser,
            "purchase:unpinned-purchaser",
            10
        ),
        Err(FindingPoolDebitError::PurchaserMismatch),
        "even a matching allocation, capability and debit signature require a host pin"
    );
    assert_eq!(
        ledger
            .reserved_units(&unpinned_purchaser.body_ref)
            .test_expect("read unpinned allocation"),
        None
    );

    let mut wrong_pool = fixture.clone();
    wrong_pool.pool.total_units = 101;
    assert!(matches!(
        debit(&ledger, &wrong_pool, "purchase:wrong-pool", 10),
        Err(FindingPoolDebitError::Allocation(_))
    ));
}

#[test]
fn cognition_market_pool_refuses_unenrolled_purchase_and_overlapping_authorities() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_with_pins(
        &database,
        ledger_domain(),
        DebitPins {
            fresh_purchaser: Keypair::from_seed(&[71; 32]).public_key(),
            ..Default::default()
        },
    )
    .test_expect("open with overlapping fixture pins");
    let mut fixture = fixture(100, &ledger);
    // All presented IDs and signatures agree. The host must still reject
    // a missing purchase or the same key enrolled in both roles.
    fixture.purchaser = fixture.authority.clone();
    fixture.debit_signer = fixture.authority.clone();
    let mut body = fixture.allocation.body.clone();
    body.purchaser_key = fixture.purchaser.public_key().id();
    fixture.sign_allocation(body, &ledger);
    assert_eq!(
        debit(&ledger, &fixture, "purchase:unenrolled", 10),
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::Storage(
                "no test host enrollment for purchase and tenant".into()
            )
        ))
    );
    assert_eq!(
        debit(&ledger, &fixture, "purchase:overlap", 10),
        Err(FindingPoolDebitError::PurchaserMismatch)
    );
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("inspect refused allocation"),
        None
    );
}

#[test]
fn cognition_market_pool_binds_one_purchaser_allocation_per_pool() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified ledger");
    let first = fixture(100, &ledger);
    debit(&ledger, &first, "purchase:first", 10).test_expect("first pool debit");

    let mut second = first.clone();
    second.purchaser = Keypair::from_seed(&[75_u8; 32]);
    second.debit_signer = second.purchaser.clone();
    let mut body = second.allocation.body.clone();
    body.purchaser_id = "buyer-agent-2".to_string();
    body.purchaser_key = second.purchaser.public_key().id();
    body.nonce = "pool-allocation-nonce-2".to_string();
    second.sign_allocation(body, &ledger);
    assert_ne!(first.body_ref, second.body_ref);

    let error = debit(&ledger, &second, "purchase:second", 10);
    assert!(matches!(
        error,
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::PoolBindingConflict
        ))
    ));
}

#[test]
fn cognition_market_pool_replays_after_expiry_and_clock_rollback_but_rejects_new_spend() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let domain = ledger_domain();
    let ledger = open_qualified(&database, domain.clone()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    debit_at(&ledger, &fixture, "purchase:committed", 10, 9_999)
        .test_expect("commit before allocation expiry");

    let replay = debit_at(&ledger, &fixture, "purchase:committed", 10, 10_000)
        .test_expect("replay committed debit after expiry");
    assert!(replay.replayed);
    assert!(matches!(
        debit_at(&ledger, &fixture, "purchase:new", 10, 10_000),
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::AllocationNotLive
        ))
    ));
    drop(ledger);

    let reopened = open_qualified(&database, domain).test_expect("reopen qualified ledger");
    assert!(matches!(
        debit_at(&reopened, &fixture, "purchase:clock-rollback", 10, 9_999),
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::AllocationNotLive
        ))
    ));
}

#[test]
fn cognition_market_pool_replays_after_allocation_authority_rotation() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    debit(&ledger, &fixture, "purchase:before-authority-rotation", 10)
        .test_expect("commit debit before allocation authority rotation");
    let rotated_authority = Keypair::from_seed(&[73_u8; 32]).public_key();
    drop(ledger);
    let ledger = open_with_pins(
        &database,
        ledger_domain(),
        DebitPins {
            fresh_allocation: rotated_authority.clone(),
            ..Default::default()
        },
    )
    .test_expect("reopen with the prior authority qualified for historical use only");
    let replay = debit_at_with_policy_and_authority(
        &ledger,
        &fixture,
        "purchase:before-authority-rotation",
        10,
        2_001,
        None,
        None,
        Arc::new(AtomicU64::new(0)),
        false,
        Keypair::from_seed(&[99_u8; 32]),
        rotated_authority.clone(),
        false,
    )
    .test_expect("replay debit signed by the prior allocation authority");
    assert!(replay.replayed);
    assert!(matches!(
        debit_at_with_policy_and_authority(
            &ledger,
            &fixture,
            "purchase:new-after-authority-rotation",
            10,
            2_001,
            None,
            None,
            Arc::new(AtomicU64::new(0)),
            false,
            Keypair::from_seed(&[99_u8; 32]),
            rotated_authority,
            false,
        ),
        Err(FindingPoolDebitError::Allocation(_))
    ));
}

#[test]
fn cognition_market_pool_replay_requires_independent_historical_pins() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let purchase = "purchase:history";
    debit(&ledger, &fixture, purchase, 10).test_expect("reserve with enrolled authorities");
    drop(ledger);

    // The kernel's current allocation key, the request and the retained debit
    // still agree. None can replace a missing historical enrollment.
    let wrong_allocation = open_with_pins(
        &database,
        ledger_domain(),
        DebitPins {
            historical_allocation: Keypair::from_seed(&[73; 32]).public_key(),
            ..Default::default()
        },
    )
    .test_expect("open with a different historical allocation authority");
    assert!(matches!(
        debit(&wrong_allocation, &fixture, purchase, 10),
        Err(FindingPoolDebitError::Allocation(_))
    ));
    drop(wrong_allocation);
    let wrong_purchaser = open_with_pins(
        &database,
        ledger_domain(),
        DebitPins {
            historical_purchaser: Keypair::from_seed(&[74; 32]).public_key(),
            ..Default::default()
        },
    )
    .test_expect("open with a different historical purchaser");
    assert_eq!(
        debit(&wrong_purchaser, &fixture, purchase, 10),
        Err(FindingPoolDebitError::PurchaserMismatch)
    );
    drop(wrong_purchaser);

    let restored =
        open_qualified(&database, ledger_domain()).test_expect("restore historical pins");
    let replay =
        debit(&restored, &fixture, purchase, 10).test_expect("replay original reservation");
    assert!(replay.replayed);
    assert_eq!(
        restored
            .reserved_units(&fixture.body_ref)
            .test_expect("read retained balance"),
        Some(10)
    );
}

#[test]
fn cognition_market_pool_replays_after_purchase_verifier_rotation() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    debit(&ledger, &fixture, "purchase:before-verifier-rotation", 10)
        .test_expect("commit debit before purchase verifier rotation");

    let replay = debit_at_with_policy_and_authority(
        &ledger,
        &fixture,
        "purchase:before-verifier-rotation",
        10,
        2_001,
        None,
        None,
        Arc::new(AtomicU64::new(0)),
        false,
        Keypair::from_seed(&[99_u8; 32]),
        fixture.authority.public_key(),
        true,
    )
    .test_expect("replay debit without consulting the retired purchase verifier");
    assert!(replay.replayed);
    assert!(matches!(
        debit_at_with_policy_and_authority(
            &ledger,
            &fixture,
            "purchase:new-after-verifier-rotation",
            10,
            2_001,
            None,
            None,
            Arc::new(AtomicU64::new(0)),
            false,
            Keypair::from_seed(&[99_u8; 32]),
            fixture.authority.public_key(),
            true,
        ),
        Err(FindingPoolDebitError::Allocation(denial))
            if denial.detail().contains("purchase verifier key is retired")
    ));
}

#[test]
fn cognition_market_pool_replay_skips_mutable_purchase_admission() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let admissions = Arc::new(AtomicU64::new(0));
    debit_at_with_policy(
        &ledger,
        &fixture,
        "purchase:committed",
        10,
        2_000,
        None,
        None,
        Arc::clone(&admissions),
        false,
    )
    .test_expect("commit live pool debit");
    assert_eq!(admissions.load(Ordering::SeqCst), 1);

    let replay = debit_at_with_policy(
        &ledger,
        &fixture,
        "purchase:committed",
        10,
        2_001,
        None,
        None,
        Arc::clone(&admissions),
        true,
    )
    .test_expect("replay after mutable purchase admission expires");
    assert!(replay.replayed);
    assert_eq!(admissions.load(Ordering::SeqCst), 1);
    assert!(matches!(
        debit_at_with_policy(
            &ledger,
            &fixture,
            "purchase:new-after-admission-expiry",
            10,
            2_001,
            None,
            None,
            Arc::clone(&admissions),
            true,
        ),
        Err(FindingPoolDebitError::Allocation(_))
    ));
    assert_eq!(admissions.load(Ordering::SeqCst), 2);
}

#[test]
fn cognition_market_pool_reclaims_unclaimed_reservations_at_the_claim_deadline() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture_until(10, 100_000, &ledger);
    debit_at(&ledger, &fixture, "purchase:abandoned", 10, 2_000)
        .test_expect("reserve the complete allocation");
    assert!(matches!(
        debit_at(&ledger, &fixture, "purchase:too-early", 10, 31_999),
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::AmountExceeded
        ))
    ));

    let replacement = debit_at(&ledger, &fixture, "purchase:replacement", 10, 32_000)
        .test_expect("reclaim the abandoned reservation at its claim deadline");
    assert_eq!(replacement.state, FindingPoolDebitState::Reserved);
    assert!(!replacement.replayed);
    let abandoned = debit_at(&ledger, &fixture, "purchase:abandoned", 10, 32_000)
        .test_expect("replay the reclaimed reservation terminal");
    assert_eq!(abandoned.state, FindingPoolDebitState::Released);
    assert!(abandoned.replayed);
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read replacement reservation"),
        Some(10)
    );

    let connection = rusqlite::Connection::open(&database).test_expect("open receipt outbox");
    let mut statement = connection
        .prepare(
            "SELECT mutation_kind, signed_receipt_json, acknowledged_at_unix_ms \
             FROM finding_pool_receipt_outbox ORDER BY rowid",
        )
        .test_expect("prepare receipt outbox query");
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .test_expect("query receipt outbox");
    let mut kinds = Vec::new();
    for row in rows {
        let (kind, receipt_json, acknowledged_at) = row.test_expect("read receipt outbox row");
        let receipt: ChioReceipt =
            serde_json::from_str(&receipt_json).test_expect("decode signed pool receipt");
        assert_pool_receipt(&receipt, &fixture.receipt_authority.public_key());
        assert!(acknowledged_at.is_some());
        kinds.push(kind);
    }
    assert_eq!(kinds, ["reserve", "expired_release", "reserve"]);
}

#[test]
fn cognition_market_pool_bounds_expired_reclamation_per_debit() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture_until(129, 100_000, &ledger);
    for index in 0..65_u64 {
        debit_at(
            &ledger,
            &fixture,
            &format!("purchase:expired:{index:02}"),
            1,
            2_000,
        )
        .test_expect("reserve one expiring unit");
    }

    debit_at(&ledger, &fixture, "purchase:replacement-batch", 64, 32_000)
        .test_expect("reclaim one bounded expiration batch");
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read reservations after bounded reclamation"),
        Some(65)
    );

    let connection = rusqlite::Connection::open(&database).test_expect("open ledger database");
    let released: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM finding_pool_debits WHERE state = 'released'",
            [],
            |row| row.get(0),
        )
        .test_expect("count released reservations");
    let reserved: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM finding_pool_debits WHERE state = 'reserved'",
            [],
            |row| row.get(0),
        )
        .test_expect("count reserved reservations");
    assert_eq!(released, 64);
    assert_eq!(reserved, 2);
}

#[test]
fn cognition_market_pool_reclamation_progress_survives_a_capacity_rejection() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture_until(65, 100_000, &ledger);
    for index in 0..65_u64 {
        debit_at(
            &ledger,
            &fixture,
            &format!("purchase:expired-progress:{index:02}"),
            1,
            2_000,
        )
        .test_expect("reserve one expiring unit");
    }

    assert!(matches!(
        debit_at(
            &ledger,
            &fixture,
            "purchase:replacement-progress",
            65,
            32_000,
        ),
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::AmountExceeded
        ))
    ));
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read reservations after the first cleanup batch"),
        Some(1)
    );

    debit_at(
        &ledger,
        &fixture,
        "purchase:replacement-progress",
        65,
        32_000,
    )
    .test_expect("retry after the committed cleanup batch");
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read the replacement reservation"),
        Some(65)
    );

    let connection = rusqlite::Connection::open(&database).test_expect("open ledger database");
    let released: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM finding_pool_debits WHERE state = 'released'",
            [],
            |row| row.get(0),
        )
        .test_expect("count released reservations");
    let reserved: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM finding_pool_debits WHERE state = 'reserved'",
            [],
            |row| row.get(0),
        )
        .test_expect("count reserved reservations");
    assert_eq!(released, 65);
    assert_eq!(reserved, 1);
}

#[test]
fn cognition_market_pool_requires_live_status_before_new_debit_but_replays() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let admissions = Arc::new(AtomicU64::new(0));
    let verifier = Arc::new(StaticStatusVerifier {
        admissions: Arc::clone(&admissions),
    });

    assert!(matches!(
        debit_at_with_status(
            &ledger,
            &fixture,
            "purchase:status",
            10,
            2_000,
            Some(verifier.clone()),
            None,
        ),
        Err(FindingPoolDebitError::Allocation(_))
    ));
    assert_eq!(admissions.load(Ordering::SeqCst), 0);
    let committed = debit_at_with_status(
        &ledger,
        &fixture,
        "purchase:status",
        10,
        2_000,
        Some(verifier.clone()),
        Some("live-status-proof"),
    )
    .test_expect("live status admits new pool debit");
    assert!(!committed.replayed);
    assert_eq!(admissions.load(Ordering::SeqCst), 1);

    let replay = debit_at_with_status(
        &ledger,
        &fixture,
        "purchase:status",
        10,
        2_000,
        Some(verifier.clone()),
        None,
    )
    .test_expect("committed pool debit replays without a fresh status proof");
    assert!(replay.replayed);
    assert_eq!(admissions.load(Ordering::SeqCst), 1);
    assert!(matches!(
        debit_at_with_status(
            &ledger,
            &fixture,
            "purchase:new-without-status",
            10,
            2_000,
            Some(verifier),
            None,
        ),
        Err(FindingPoolDebitError::Allocation(_))
    ));
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read status-qualified reservation"),
        Some(10)
    );
}

#[test]
fn cognition_market_kernel_refuses_pool_ledger_replacement() {
    let first_directory = tempfile::tempdir().test_expect("create first ledger directory");
    let second_directory = tempfile::tempdir().test_expect("create second ledger directory");
    let first = open_qualified(first_directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open first qualified ledger");
    let second = open_qualified(
        second_directory.path().join("pool.sqlite3"),
        "ledger:cognition-market:replacement",
    )
    .test_expect("open second qualified ledger");
    let fixture = fixture(100, &first);
    let receipt_directory = tempfile::tempdir().test_expect("create receipt directory");
    let mut kernel = pool_kernel(
        &fixture,
        Keypair::from_seed(&[99_u8; 32]),
        "finding-pool-ledger-pinning-test",
    );
    kernel
        .set_receipt_store(Box::new(
            SqliteReceiptStore::open_for_finding_pool(
                receipt_directory.path().join("receipts.sqlite3"),
                rollback_anchor_root(),
                pool_receipt_trust(),
            )
            .test_expect("open durable receipt store"),
        ))
        .test_expect("configure durable receipt store");
    kernel
        .set_finding_pool_ledger(Arc::new(first))
        .test_expect("pin first ledger");
    assert_eq!(
        kernel.set_finding_pool_ledger(Arc::new(second)),
        Err(FindingPoolLedgerError::AlreadyConfigured)
    );
}

#[test]
fn sqlite_receipt_store_identity_survives_reopen() {
    let directory = tempfile::tempdir().test_expect("create receipt directory");
    let path = directory.path().join("receipts.sqlite3");
    let first = SqliteReceiptStore::open_for_finding_pool(
        &path,
        rollback_anchor_root(),
        pool_receipt_trust(),
    )
    .test_expect("open first receipt store");
    let first_sink = first
        .durable_sink_id()
        .test_expect("read first durable sink identity")
        .to_owned();
    drop(first);

    let reopened = SqliteReceiptStore::open_existing_for_finding_pool(
        &path,
        rollback_anchor_root(),
        pool_receipt_trust(),
    )
    .test_expect("reopen existing receipt store");
    assert_eq!(reopened.durable_sink_id(), Some(first_sink.as_str()));
}

#[test]
fn independent_receipt_anchors_produce_distinct_sink_identities() {
    let directory = tempfile::tempdir().test_expect("create receipt directory");
    let first_anchor = rollback_anchor_tempdir("chio-first-receipt-anchor");
    let second_anchor = rollback_anchor_tempdir("chio-second-receipt-anchor");
    let path = directory.path().join("receipts.sqlite3");
    let first =
        SqliteReceiptStore::open_for_finding_pool(&path, first_anchor.path(), pool_receipt_trust())
            .test_expect("open receipt store with first anchor");
    let first_sink = first
        .durable_sink_id()
        .test_expect("read first anchored sink identity")
        .to_owned();
    drop(first);

    let second = SqliteReceiptStore::open_existing_for_finding_pool(
        &path,
        second_anchor.path(),
        pool_receipt_trust(),
    )
    .test_expect("open empty receipt clone with an independent anchor");
    let second_sink = second
        .durable_sink_id()
        .test_expect("read second anchored sink identity");
    assert_ne!(first_sink, second_sink);
}

#[test]
fn cloned_receipt_database_cannot_reuse_the_ledger_sink_binding() {
    let directory = tempfile::tempdir().test_expect("create store directory");
    let receipt_path = directory.path().join("receipts.sqlite3");
    let clone_path = directory.path().join("receipts-restored.sqlite3");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified pool ledger");
    let first = SqliteReceiptStore::open_for_finding_pool(
        &receipt_path,
        rollback_anchor_root(),
        pool_receipt_trust(),
    )
    .test_expect("open first receipt store");
    let first_sink = first
        .durable_sink_id()
        .test_expect("read first durable sink identity")
        .to_owned();
    ledger
        .bind_receipt_sink(&first_sink)
        .test_expect("bind first receipt sink");
    drop(first);

    std::fs::copy(&receipt_path, &clone_path).test_expect("clone receipt database snapshot");
    let cloned = SqliteReceiptStore::open_existing_for_finding_pool(
        &clone_path,
        rollback_anchor_root(),
        pool_receipt_trust(),
    )
    .test_expect("open cloned receipt database");
    let cloned_sink = cloned
        .durable_sink_id()
        .test_expect("read cloned durable sink identity");

    assert_ne!(cloned_sink, first_sink);
    assert_eq!(
        ledger.bind_receipt_sink(cloned_sink),
        Err(FindingPoolLedgerError::ReceiptSinkMismatch)
    );
}

#[test]
fn cognition_market_ledger_rejects_an_in_place_rollback() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let snapshot = directory.path().join("pool-before-spend.sqlite3");
    let domain = ledger_domain();

    let ledger = open_qualified(&database, &domain).test_expect("initialize qualified ledger");
    let fixture = fixture(100, &ledger);
    drop(ledger);
    let checkpoint = rusqlite::Connection::open(&database).test_expect("open ledger checkpoint");
    checkpoint
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .test_expect("checkpoint initial ledger");
    drop(checkpoint);
    std::fs::copy(&database, &snapshot).test_expect("snapshot initial ledger");

    let ledger = open_qualified(&database, &domain).test_expect("reopen qualified ledger");
    debit(&ledger, &fixture, "purchase:rollback-spend", 25).test_expect("commit pool spend");
    drop(ledger);
    let checkpoint = rusqlite::Connection::open(&database).test_expect("open spent checkpoint");
    checkpoint
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .test_expect("checkpoint spent ledger");
    drop(checkpoint);

    std::fs::copy(&snapshot, &database).test_expect("restore snapshot in place");
    assert!(matches!(
        open_qualified(&database, &domain),
        Err(FindingPoolLedgerError::Storage(message))
            if message.contains("rollback protection")
    ));
}

#[test]
fn cognition_market_receipt_sink_rejects_an_in_place_rollback_after_acknowledgment() {
    let directory = tempfile::tempdir().test_expect("create store directory");
    let snapshot = directory.path().join("receipts-before-append.sqlite3");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified pool ledger");
    let fixture = fixture(100, &ledger);
    let receipt_directory = Arc::clone(&fixture._receipt_directory);
    let receipt_path = receipt_directory.path().join("receipts.sqlite3");
    fixture
        .receipt_store
        .flush_receipt_writes()
        .test_expect("flush initial receipt sink");
    let checkpoint =
        rusqlite::Connection::open(&receipt_path).test_expect("open initial receipt checkpoint");
    checkpoint
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .test_expect("checkpoint initial receipt store");
    drop(checkpoint);
    std::fs::copy(&receipt_path, &snapshot).test_expect("snapshot initial receipt store");

    debit(&ledger, &fixture, "purchase:receipt-rollback", 25)
        .test_expect("append and acknowledge pool mutation receipt");
    drop(fixture);
    drop(ledger);
    let checkpoint =
        rusqlite::Connection::open(&receipt_path).test_expect("open appended receipt checkpoint");
    checkpoint
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .test_expect("checkpoint appended receipt store");
    drop(checkpoint);

    std::fs::copy(&snapshot, &receipt_path).test_expect("restore receipt snapshot in place");
    assert!(matches!(
        SqliteReceiptStore::open_existing_for_finding_pool(
            &receipt_path,
            rollback_anchor_root(),
            pool_receipt_trust(),
        ),
        Err(chio_kernel::ReceiptStoreError::Conflict(message))
            if message.contains("rollback protection")
    ));
}

#[test]
fn in_memory_receipt_stores_never_advertise_a_durable_pool_sink() {
    for path in [":memory:", "file:receipt-pool?mode=memory"] {
        if let Ok(ordinary) = SqliteReceiptStore::open(path, pool_receipt_trust()) {
            assert_eq!(ordinary.durable_sink_id(), None);
        }
        assert!(SqliteReceiptStore::open_for_finding_pool(
            path,
            rollback_anchor_root(),
            pool_receipt_trust()
        )
        .is_err());
    }
}

#[cfg(unix)]
#[test]
fn finding_pool_receipt_sink_rejects_unsafe_file_permissions_and_links() {
    use std::os::unix::fs::PermissionsExt as _;

    for mode in [0o620, 0o602] {
        let directory = tempfile::tempdir().test_expect("create receipt directory");
        let database = directory.path().join("receipts.sqlite3");
        std::fs::File::create(&database).test_expect("create receipt database");
        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(mode))
            .test_expect("set unsafe receipt mode");
        assert!(matches!(
            SqliteReceiptStore::open_for_finding_pool(&database, rollback_anchor_root(), pool_receipt_trust()),
            Err(chio_kernel::ReceiptStoreError::Conflict(message))
                if message.contains("unsafe ownership or permissions")
        ));
    }

    let directory = tempfile::tempdir().test_expect("create linked receipt directory");
    let database = directory.path().join("receipts.sqlite3");
    let link = directory.path().join("receipts-hardlink.sqlite3");
    std::fs::File::create(&database).test_expect("create linked receipt database");
    std::fs::hard_link(&database, &link).test_expect("link receipt database");
    assert!(matches!(
        SqliteReceiptStore::open_for_finding_pool(&database, rollback_anchor_root(), pool_receipt_trust()),
        Err(chio_kernel::ReceiptStoreError::Conflict(message))
            if message.contains("unsafe ownership or permissions")
    ));
}

#[cfg(unix)]
#[test]
fn finding_pool_receipt_sink_rejects_a_writable_parent_directory() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().test_expect("create receipt root");
    let unsafe_parent = directory.path().join("unsafe-parent");
    std::fs::create_dir(&unsafe_parent).test_expect("create unsafe receipt parent");
    std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o770))
        .test_expect("set unsafe parent permissions");
    let database = unsafe_parent.join("receipts.sqlite3");
    assert!(matches!(
        SqliteReceiptStore::open_for_finding_pool(&database, rollback_anchor_root(), pool_receipt_trust()),
        Err(chio_kernel::ReceiptStoreError::Conflict(message))
            if message.contains("parent has unsafe ownership or permissions")
    ));
}
