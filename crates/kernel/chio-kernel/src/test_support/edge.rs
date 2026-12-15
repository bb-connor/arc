//! Shared kernel setup for protocol-edge tests.
//!
//! The MCP, A2A and cross-protocol edges build their test kernels, pinned
//! capabilities and signed manifests from this one module. Every key comes
//! from a fixed test seed or from a fresh key the caller holds. Nothing reads
//! a seed from the environment or from argv.

use std::sync::Arc;

use chio_core::capability::attenuation::scope_hash;
use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    ThresholdApprovalProposal, ThresholdApprovalProposalBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::capability::token::CapabilityToken;
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleSigner, Signer,
};
use chio_manifest::{sign_manifest, RuntimeToolTopology, ToolManifest, VerifiedManifestRegistry};
use sha2::{Digest, Sha256};

use crate::receipt_store::TrustedKernelKeys;
use crate::{
    AuthorityProfile, ChioKernel, HotPathDeadlineConfig, KernelAuthorities, KernelAuthoritiesSpec,
    KernelConfig, MemoryBudgetConfig, DEFAULT_CHECKPOINT_BATCH_SIZE,
    DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
};

/// Error from an edge test fixture.
pub type EdgeFixtureError = Box<dyn std::error::Error + Send + Sync>;

/// Result of an edge test fixture.
pub type EdgeFixtureResult<T> = Result<T, EdgeFixtureError>;

/// A signer for `role` whose key comes from the fixed test seed `[seed; 32]`.
#[must_use]
pub fn seeded_role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
}

/// Install `receipt` as the Receipt slot and derive every other slot from
/// its key, so a kernel rebuilt from the same Receipt key reinstalls the same
/// roles.
pub fn role_authorities(receipt: Keypair) -> EdgeFixtureResult<Arc<KernelAuthorities>> {
    anchored_authorities(AuthorityRole::Receipt, receipt)
}

/// Install `capability` as the Capability slot and derive every other slot
/// from its key. A test that holds the issuer can then sign capabilities the
/// kernel trusts as its own, once their scope is pinned.
pub fn issuer_authorities(capability: Keypair) -> EdgeFixtureResult<Arc<KernelAuthorities>> {
    anchored_authorities(AuthorityRole::Capability, capability)
}

fn anchored_authorities(
    anchor_role: AuthorityRole,
    anchor_key: Keypair,
) -> EdgeFixtureResult<Arc<KernelAuthorities>> {
    let anchor = anchor_key.public_key().id().to_hex();
    let mut anchor_key = Some(anchor_key);
    let mut slot = |role: AuthorityRole| {
        let key = match anchor_key.take() {
            Some(key) if role == anchor_role => key,
            unused => {
                anchor_key = unused;
                let label = format!("{}:{anchor}", role.as_str());
                let seed: [u8; 32] = Sha256::digest(label.as_bytes()).into();
                Keypair::from_seed(&seed)
            }
        };
        RoleSigner::new(role, Arc::new(key))
    };
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: slot(AuthorityRole::Receipt),
            dispatch: slot(AuthorityRole::Dispatch),
            capability: slot(AuthorityRole::Capability),
            checkpoint: Some(slot(AuthorityRole::Checkpoint)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?;
    Ok(Arc::new(authorities))
}

/// A kernel configuration over `authorities` with an empty trust policy,
/// process-local receipt and revocation stores, and default limits.
#[must_use]
pub fn test_kernel_config(authorities: Arc<KernelAuthorities>) -> KernelConfig {
    KernelConfig {
        authorities,
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: Default::default(),
        max_delegation_depth: 8,
        policy_hash: "edge-test-policy".to_string(),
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
    }
}

/// A kernel with fresh authorities and the [`test_kernel_config`] defaults.
pub fn test_kernel() -> EdgeFixtureResult<ChioKernel> {
    let authorities = role_authorities(Keypair::generate())?;
    Ok(ChioKernel::new(test_kernel_config(authorities))?)
}

/// A configuration whose Capability slot is a fresh key with `pinned` as its
/// trust root, and that key as a signer. Capabilities the test signs for
/// exactly `pinned` verify; any other scope needs [`pin_capability_scope`].
pub fn test_kernel_config_with_issuer(
    pinned: &ChioScope,
) -> EdgeFixtureResult<(KernelConfig, RoleSigner)> {
    let issuer = Keypair::generate();
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer.clone()));
    let issuer_id = issuer.public_key().id();
    let mut config = test_kernel_config(issuer_authorities(issuer)?);
    config
        .capability_trust_roots
        .insert(issuer_id, scope_hash(pinned)?);
    Ok((config, signer))
}

/// A scope with one Invoke grant on `tool_name` of `server_id` and no limits.
#[must_use]
pub fn invoke_scope(server_id: &str, tool_name: &str) -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: server_id.to_string(),
            tool_name: tool_name.to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![],
        prompt_grants: vec![],
    }
}

/// A kernel whose Capability slot is a fresh key, returned as a signer so the
/// test can sign capabilities directly. Pin each scope with
/// [`pin_capability_scope`] before the kernel evaluates it.
pub fn test_kernel_with_issuer() -> EdgeFixtureResult<(ChioKernel, RoleSigner)> {
    let issuer = Keypair::generate();
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer.clone()));
    let kernel = ChioKernel::new(test_kernel_config(issuer_authorities(issuer)?))?;
    Ok((kernel, signer))
}

/// Pin `scope` as the operator policy for the kernel's own Capability
/// issuer. A later pin replaces it.
pub fn pin_capability_scope(kernel: &ChioKernel, scope: &ChioScope) -> EdgeFixtureResult<()> {
    let snapshot = kernel.authority_snapshot();
    let issuer_id = snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .ok_or("kernel has no Capability slot")?;
    let issuer = snapshot
        .current_capability_issuer(&issuer_id)
        .ok_or("Capability slot is not a current issuer")?;
    let _previous = kernel.set_capability_trust_root(issuer, scope_hash(scope)?)?;
    Ok(())
}

/// Pin `scope` for the kernel's Capability issuer, then issue a plain
/// capability for exactly that scope to `subject`.
pub fn make_pinned_capability(
    kernel: &ChioKernel,
    subject: &PublicKey,
    scope: ChioScope,
    ttl_seconds: u64,
) -> EdgeFixtureResult<CapabilityToken> {
    pin_capability_scope(kernel, &scope)?;
    Ok(kernel.issue_capability(subject, scope, ttl_seconds)?)
}

/// The kernel's Checkpoint key as a pin set, for a receipt store that must
/// accept this kernel's checkpoints.
pub fn kernel_checkpoint_pins(
    authorities: &KernelAuthorities,
) -> EdgeFixtureResult<DisjointRoleKeys> {
    let key = authorities
        .checkpoint()?
        .ok_or("kernel has no Checkpoint slot")?
        .public_key()?;
    Ok(DisjointRoleKeys::from_pins([(
        AuthorityRole::Checkpoint,
        key,
    )])?)
}

/// Receipt-role trust pinned to the kernel's installed Receipt slot key,
/// resolved from its authority snapshot rather than from any receipt.
pub fn kernel_receipt_trust(kernel: &ChioKernel) -> EdgeFixtureResult<TrustedKernelKeys> {
    let key = kernel
        .authority_snapshot()
        .authorities()
        .slot_keys()
        .find_map(|(role, key)| (role == AuthorityRole::Receipt).then(|| key.clone()))
        .ok_or("kernel has no Receipt slot")?;
    receipt_trust(key)
}

/// Receipt-role trust holding exactly `key`.
pub fn receipt_trust(key: PublicKey) -> EdgeFixtureResult<TrustedKernelKeys> {
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, key.clone())])?;
    Ok(TrustedKernelKeys::new([key], &pins)?)
}

/// A Manifest-role signer from the fixed test seed `[seed; 32]`.
#[must_use]
pub fn manifest_signer(seed: u8) -> RoleSigner {
    seeded_role_signer(AuthorityRole::Manifest, seed)
}

/// The key id a manifest names as `signer` when [`manifest_signer`] signs it.
#[must_use]
pub fn manifest_signer_id(seed: u8) -> KeyId {
    Keypair::from_seed(&[seed; 32]).public_key().id()
}

/// Sign each manifest with the Manifest key from `seed` and register it as
/// public-only under `server_id`, pinned to that key. Each manifest must
/// already name [`manifest_signer_id`] of the same seed as its `signer`.
pub fn signed_manifest_registry(
    manifests: &[ToolManifest],
    server_id: &str,
    seed: u8,
    topology: RuntimeToolTopology,
) -> EdgeFixtureResult<VerifiedManifestRegistry> {
    let signer = manifest_signer(seed);
    let pin = signer.public_key()?;
    let mut registry = VerifiedManifestRegistry::default();
    for manifest in manifests {
        let signed = sign_manifest(manifest, &signer)?;
        registry.register_public_only(signed, server_id, &pin, topology)?;
    }
    Ok(registry)
}

/// A signed two-of-two threshold proposal for `request_id` and its two
/// approvals, each from a fresh key. The proposal is signed under the
/// Capability role and each approval under the Subject role.
pub fn threshold_approval_artifacts(
    subject: &PublicKey,
    request_id: &str,
) -> EdgeFixtureResult<(Vec<GovernedApprovalToken>, ThresholdApprovalProposal)> {
    let policy_authority = Keypair::generate();
    let intent_hash = "a".repeat(64);
    let proposal = ThresholdApprovalProposal::sign(
        ThresholdApprovalProposalBody {
            schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_string(),
            proposal_id: format!("proposal-{request_id}"),
            request_id: request_id.to_string(),
            governed_intent_hash: intent_hash.clone(),
            subject: subject.id(),
            authorizing_capability_digest: "b".repeat(64),
            policy_hash: "c".repeat(64),
            threshold: 2,
            eligible_set_digest: "d".repeat(64),
            proposal_created_at: 100,
            proposal_deadline: 200,
            policy_authority: policy_authority.public_key().id(),
        },
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(policy_authority)),
    )?;
    let proposal_hash = proposal.artifact_digest()?;
    let mut approvals = Vec::with_capacity(2);
    for index in 0..2 {
        let approver = Keypair::generate();
        approvals.push(GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: format!("approval-{request_id}-{index}"),
                approver: approver.public_key().id(),
                subject: subject.id(),
                governed_intent_hash: intent_hash.clone(),
                request_id: request_id.to_string(),
                threshold_proposal_hash: Some(proposal_hash.clone()),
                issued_at: 100,
                expires_at: 200,
                decision: GovernedApprovalDecision::Approved,
            },
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(approver)),
        )?);
    }
    Ok((approvals, proposal))
}
