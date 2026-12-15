#![allow(dead_code)]

pub mod supplemental;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use chio_core_types::capability::attenuation::{
    compute_attenuation_witness, delegate, scope_hash, AttenuationProof, DelegationLink,
    DelegationParent,
};
use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::capability::token::{
    CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody,
};
use chio_core_types::crypto::{
    sha256_hex, AuthorityRole, DisjointRoleKeys, KeySet, Keypair, RoleSigner,
};
use chio_core_types::ScopeAttenuation;
use chio_kernel::admission_operation::{
    AdmissionDigest, AdmissionIdentifier, DurableAdmissionMode,
};
use chio_kernel::dpop::authority::{DpopReplayAuthority, DpopReplayAuthorityInput};
use chio_kernel::dpop::replay_source::{DpopReplaySourceBinding, DpopReplaySourcePort};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::test_support::RetainedTestOrigins;
use chio_kernel::{
    AuthorityProfile, ChioKernel, KernelAuthorities, KernelAuthoritiesSpec, KernelConfig,
    ToolServerConnection,
};
use chio_process::{ProcessLimits, ProcessRuntime};
use chio_store_sqlite::{SqliteAuthorityStore, SqliteReceiptStore};

pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

// Fixed test credentials only. Never used by a serving product.
pub fn issuer() -> Keypair {
    Keypair::from_seed(&[31; 32])
}
pub fn parent_key() -> Keypair {
    Keypair::from_seed(&[32; 32])
}
pub fn receipt_key() -> Keypair {
    Keypair::from_seed(&[83; 32])
}
pub fn dispatch_key() -> Keypair {
    Keypair::from_seed(&[86; 32])
}
pub fn approver_key() -> Keypair {
    Keypair::from_seed(&[87; 32])
}
/// A Checkpoint-role key, distinct from every kernel slot.
pub fn checkpoint_signer() -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Checkpoint,
        Arc::new(Keypair::from_seed(&[89; 32])),
    )
}

/// Retained tool originals for one kernel directory. A reopened kernel in
/// the same test process resolves the originals its predecessor retained.
pub fn retained_origins(path: &Path) -> Result<Arc<RetainedTestOrigins>> {
    static ORIGINS: OnceLock<Mutex<BTreeMap<PathBuf, Arc<RetainedTestOrigins>>>> =
        OnceLock::new();
    let mut origins = ORIGINS
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| "retained origins lock poisoned")?;
    Ok(origins
        .entry(path.to_path_buf())
        .or_insert_with(RetainedTestOrigins::new)
        .clone())
}
/// The host's Manifest-role key for native servers such as mailboxes.
pub fn manifest_signer() -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Manifest,
        Arc::new(Keypair::from_seed(&[88; 32])),
    )
}

/// This fixed test enrollment survives reopen independently of the journal.
/// Only the Receipt slot is eligible to authenticate stored receipts.
pub fn receipt_trust() -> Result<ReceiptTrustSource> {
    let receipt = receipt_key().public_key();
    let enrolled = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, receipt.clone()),
        (AuthorityRole::Dispatch, dispatch_key().public_key()),
        (AuthorityRole::Capability, issuer().public_key()),
        (AuthorityRole::Subject, parent_key().public_key()),
        (AuthorityRole::Subject, approver_key().public_key()),
    ])?;
    let selected = TrustedKernelKeys::new([receipt], &enrolled)?;
    Ok(ReceiptTrustSource::fixed(selected))
}

pub fn private_dir(path: &Path) -> Result {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn config() -> Result<KernelConfig> {
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt_key())),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, Arc::new(dispatch_key())),
            capability: RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer())),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    Ok(KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: BTreeMap::new(),
        capability_issuers: KeySet::from_untrusted_keys([issuer().public_key()])?,
        capability_trust_roots: BTreeMap::new(),
        max_delegation_depth: 8,
        policy_hash: sha256_hex(b"process-test-policy"),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: 30,
        max_stream_total_bytes: 1_048_576,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: false,
        allow_ephemeral_revocation_store: false,
        checkpoint_batch_size: 0,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: Default::default(),
    })
}

pub fn kernel(path: &Path, server: Box<dyn ToolServerConnection>) -> Result<Arc<ChioKernel>> {
    kernel_with_payment(path, server, false)
}

pub fn kernel_with_dpop(
    path: &Path,
    server: Box<dyn ToolServerConnection>,
) -> Result<Arc<ChioKernel>> {
    kernel_with_artifacts_and_clock(
        path,
        server,
        false,
        false,
        false,
        true,
        chio_test_support::clock::clock(),
    )
}

pub fn kernel_with_payment(
    path: &Path,
    server: Box<dyn ToolServerConnection>,
    payment: bool,
) -> Result<Arc<ChioKernel>> {
    kernel_with_artifacts(path, server, payment, false, false)
}

pub fn kernel_with_artifacts(
    path: &Path,
    server: Box<dyn ToolServerConnection>,
    payment: bool,
    nonce: bool,
    supplemental: bool,
) -> Result<Arc<ChioKernel>> {
    kernel_with_artifacts_and_clock(
        path,
        server,
        payment,
        nonce,
        supplemental,
        false,
        chio_test_support::clock::clock(),
    )
}

pub fn kernel_with_clock(
    path: &Path,
    server: Box<dyn ToolServerConnection>,
    clock: Arc<dyn chio_kernel::authority::Clock>,
) -> Result<Arc<ChioKernel>> {
    kernel_with_artifacts_and_clock(path, server, false, false, false, false, clock)
}

fn kernel_with_artifacts_and_clock(
    path: &Path,
    server: Box<dyn ToolServerConnection>,
    payment: bool,
    nonce: bool,
    supplemental: bool,
    dpop: bool,
    clock: Arc<dyn chio_kernel::authority::Clock>,
) -> Result<Arc<ChioKernel>> {
    let config = config()?;
    let receipt_trust = receipt_trust()?;
    private_dir(path)?;
    let locks = path.join("locks");
    private_dir(&locks)?;
    let database = path.join("authority.db");
    let fresh_authority = !database.exists();
    if fresh_authority {
        SqliteAuthorityStore::provision(&database, &locks)?;
    }
    let authority =
        SqliteAuthorityStore::open_serving_with_clock(&database, &locks, clock.clone())?;
    let dpop_authority = dpop
        .then(|| fixture_dpop_authority(&authority, clock.clone(), fresh_authority))
        .transpose()?;
    let mut kernel = ChioKernel::new_with_clock(config, clock)?;
    kernel.set_capability_trust_root(
        issuer().public_key(),
        scope_hash(&scope(&["append", "read"]))?,
    )?;
    let receipts = SqliteReceiptStore::open(path.join("receipts.db"), receipt_trust)?
        .with_export_signer_keys(Arc::new(capability_keys()?));
    // Match the production host's startup barrier. A reopened writer verifies
    // its persisted head asynchronously and must stay closed until that ends.
    receipts.wait_for_writer_ready(std::time::Duration::from_secs(30))?;
    kernel.set_receipt_store(Box::new(receipts))?;
    kernel.set_revocation_store(Box::new(authority.revocation_store()));
    kernel.set_budget_store(Box::new(authority.budget_store()));
    let origins = retained_origins(path)?;
    kernel.set_durable_admission_store(
        Arc::new(authority.admission_operation_store()),
        Arc::new(authority.tool_outcome_store()),
        authority.mutation_fence(),
        origins.clone(),
        origins,
    )?;
    if let Some(dpop_authority) = dpop_authority {
        kernel.set_operation_owned_dpop_authority(dpop_authority)?;
    }
    kernel.configure_durable_admission(DurableAdmissionMode::All, false)?;
    kernel.set_governed_approval_policy(
        "process-test-tenant".into(),
        vec![approver_key().public_key()],
    )?;
    kernel.set_governed_approval_replay_store(Box::new(
        chio_kernel::InMemoryGovernedApprovalReplayStore::new(64)?,
    ));
    if nonce {
        let config = chio_kernel::execution_nonce::ExecutionNonceConfig {
            nonce_ttl_secs: 300,
            nonce_store_capacity: 64,
            require_nonce: true,
        };
        kernel.set_execution_nonce_store(
            config.clone(),
            Box::new(
                chio_kernel::execution_nonce::InMemoryExecutionNonceStore::from_config(&config),
            ),
        );
    }
    if payment {
        chio_store_sqlite::initialize_finding_operator_database(path.join("payments.db"))?;
        kernel.set_payment_adapter(Box::new(
            chio_store_sqlite::SqliteFindingOperatorPaymentAdapter::open(path.join("payments.db"))?,
        ));
    }
    if supplemental {
        kernel.set_supplemental_quota_verifier(
            Arc::new(supplemental::Verifier),
            chio_kernel::supplemental_quota::SupplementalQuotaVerifierBinding {
                verifier_identity: "process-test-signed-supplemental".into(),
                configuration_digest: sha256_hex(b"process-test-supplemental-v1"),
            },
        )?;
    }
    kernel.register_tool_server(server);
    kernel.reconcile_durable_admission_startup()?;
    Ok(Arc::new(kernel))
}

fn fixture_dpop_authority(
    store: &SqliteAuthorityStore,
    clock: Arc<dyn chio_kernel::authority::Clock>,
    fresh: bool,
) -> Result<DpopReplayAuthority> {
    let operations = store.admission_operation_store();
    let fence = store.mutation_fence();
    let authority_id = AdmissionIdentifier::try_new("dpop_authority", "process-test-dpop")?;
    let now = clock.unix_millis()?.get();
    if !fresh {
        let retained = operations
            .load_dpop_replay_migration(&authority_id, &fence, now)?
            .ok_or("process DPoP activation is missing after restart")?;
        let authority = retained
            .authority()
            .ok_or("process DPoP authority is not activated")?;
        return Ok(operations.load_dpop_replay_activation(authority, &fence, now)?);
    }
    let source = chio_kernel::dpop::DpopNonceStore::with_clock(
        8,
        8,
        4096,
        std::time::Duration::from_secs(3600),
        clock,
    )?;
    let snapshot = source.preview_unsealed(&DpopReplaySourceBinding {
        dpop_authority_id: authority_id.clone(),
        destination_authority_id: AdmissionIdentifier::try_new(
            "destination",
            fence.store_uuid.as_str(),
        )?,
    })?;
    let source_id = AdmissionIdentifier::try_new("source_instance", snapshot.instance_id())?;
    let pinned =
        operations.expect_dpop_replay_source(&source_id, &authority_id, &source, &fence, now)?;
    let imported = operations.import_dpop_replay_source(
        &authority_id,
        pinned.expectation_id(),
        &source,
        &fence,
        now,
    )?;
    let authority = DpopReplayAuthority::new(DpopReplayAuthorityInput {
        destination_store_uuid: AdmissionIdentifier::try_new(
            "destination",
            imported.snapshot().destination_authority_id(),
        )?,
        dpop_authority_id: authority_id,
        expectation_id: AdmissionDigest::try_new(
            "expectation",
            imported.expectation_id().as_str(),
        )?,
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    })?;
    assert!(operations
        .activate_dpop_replay_source(&authority, &source, &fence, now)?
        .is_active());
    Ok(authority)
}

pub fn scope(tools: &[&str]) -> ChioScope {
    ChioScope {
        grants: tools
            .iter()
            .map(|tool| ToolGrant {
                server_id: "tools".to_owned(),
                tool_name: (*tool).to_owned(),
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: Vec::new(),
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            })
            .collect(),
        ..Default::default()
    }
}

pub fn root(
    runtime: &ProcessRuntime,
    kernel: &ChioKernel,
    max_calls: u32,
) -> Result<CapabilityToken> {
    let capability =
        kernel.issue_capability(&parent_key().public_key(), scope(&["append", "read"]), 3600)?;
    runtime.create_root("root", &capability, limits(max_calls))?;
    Ok(capability)
}

pub fn limits(max_calls: u32) -> ProcessLimits {
    ProcessLimits {
        max_processes: 100,
        max_depth: 8,
        max_calls,
        state: Default::default(),
    }
}

pub fn child(
    parent: &CapabilityToken,
    parent_key: &Keypair,
    id: &str,
    child_key: &Keypair,
    scope: ChioScope,
) -> Result<CapabilityToken> {
    let chain = delegation_chain(parent, parent_key, child_key, &scope)?;
    signed_child(parent, parent_key, id, child_key, scope, chain)
}

/// The parent's chain plus one Subject-signed hop from `parent_key` to
/// `child_key`, anchored at the kernel's pinned root scope.
pub fn delegation_chain(
    parent: &CapabilityToken,
    parent_key: &Keypair,
    child_key: &Keypair,
    scope: &ChioScope,
) -> Result<Vec<DelegationLink>> {
    // The root's own scope anchors a plain root; a delegated parent keeps
    // the anchor its first hop recorded.
    let trusted_scope_hash = match parent.delegation_chain.first() {
        Some(first) => first.scope_hash.clone(),
        None => scope_hash(&parent.scope)?,
    };
    let receipt = delegate(
        DelegationParent {
            token: parent,
            issuer_key: &issuer().public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        scope,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_key.clone())),
        &child_key.public_key(),
        ScopeAttenuation {
            budget_share_bps: Some(parent.budget_share_bps.unwrap_or(10_000).min(1_000)),
            ..Default::default()
        },
        parent.issued_at,
        [11; 16],
    )?;
    Ok(receipt.complete_chain())
}

/// Issue a child over `chain` under the kernel's Capability key.
/// `parent_key` is the parent Subject that signed the final hop.
pub fn signed_child(
    parent: &CapabilityToken,
    parent_key: &Keypair,
    id: &str,
    child_key: &Keypair,
    scope: ChioScope,
    chain: Vec<DelegationLink>,
) -> Result<CapabilityToken> {
    Ok(CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: id.to_owned(),
                issuer: issuer().public_key().id(),
                subject: child_key.public_key().id(),
                issued_at: parent.issued_at,
                expires_at: parent.expires_at,
                delegation_chain: chain,
                aggregate_invocation_budget: parent.aggregate_invocation_budget.clone(),
                scope: scope.clone(),
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: AttenuationProof {
                parent_scope_hash: scope_hash(&parent.scope)?,
                child_scope_hash: scope_hash(&scope)?,
                normalized_subset_proof: compute_attenuation_witness(&parent.scope, &scope)?,
            },
            budget_share_bps: Some(parent.budget_share_bps.unwrap_or(10_000).min(1_000)),
        },
        delegator_keys(parent, parent_key)?,
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer())),
    )?)
}

/// The unsigned key table: exactly the distinct link delegators, the
/// parent's plus `parent_key` for the new hop.
fn delegator_keys(parent: &CapabilityToken, parent_key: &Keypair) -> Result<KeySet> {
    let mut delegators: BTreeMap<_, _> = parent
        .keys
        .iter()
        .flat_map(|keys| keys.iter().map(|(id, key)| (*id, key.clone())))
        .collect();
    let parent_public = parent_key.public_key();
    delegators.insert(parent_public.id(), parent_public);
    Ok(KeySet::from_untrusted_entries(delegators)?)
}

/// A plain delegated child: the parent's exact scope, no attenuation proof
/// and no link attenuations. Core accepts plain chains at any depth, so
/// depth, ancestry and cancellation tests use this. Multi-hop narrowing
/// needs per-hop witnesses, which core refuses by design.
pub fn plain_child(
    parent: &CapabilityToken,
    parent_key: &Keypair,
    id: &str,
    child_key: &Keypair,
) -> Result<CapabilityToken> {
    let trusted_scope_hash = match parent.delegation_chain.first() {
        Some(first) => first.scope_hash.clone(),
        None => scope_hash(&parent.scope)?,
    };
    let receipt = delegate(
        DelegationParent {
            token: parent,
            issuer_key: &issuer().public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &parent.scope,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_key.clone())),
        &child_key.public_key(),
        ScopeAttenuation::default(),
        parent.issued_at,
        [12; 16],
    )?;
    Ok(CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: id.to_owned(),
            issuer: issuer().public_key().id(),
            subject: child_key.public_key().id(),
            issued_at: parent.issued_at,
            expires_at: parent.expires_at,
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: parent.aggregate_invocation_budget.clone(),
            scope: parent.scope.clone(),
        },
        delegator_keys(parent, parent_key)?,
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer())),
    )?)
}

/// Capability-role keys a host passes to verify dynamic children.
pub fn capability_keys() -> Result<DisjointRoleKeys> {
    Ok(DisjointRoleKeys::from_pins([(
        AuthorityRole::Capability,
        issuer().public_key(),
    )])?)
}
