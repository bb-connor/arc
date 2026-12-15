//! Role-checked test authorities shared by the arena integration tests.
//! Each role has its own fixed test seed. Nothing here is a production pin.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core::capability::attenuation::scope_hash;
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeySet, Keypair, PublicKey, RoleSigner};
use chio_kernel::receipt_store::TrustedKernelKeys;
use chio_kernel::{
    AuthorityProfile, ChioKernel, KernelAuthorities, KernelAuthoritiesSpec, KernelConfig,
    DEFAULT_CHECKPOINT_BATCH_SIZE, DEFAULT_MAX_STREAM_DURATION_SECS,
    DEFAULT_MAX_STREAM_TOTAL_BYTES,
};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const RECEIPT: u8 = 0xa1;
const DISPATCH: u8 = 0xa2;
const CAPABILITY: u8 = 0xa3;
const CHECKPOINT: u8 = 0xa4;
const CAPTURE: u8 = 0xa6;

fn signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
}

/// The Receipt signer for receipts a test constructs directly.
pub fn receipt_signer() -> RoleSigner {
    signer(AuthorityRole::Receipt, RECEIPT)
}

/// The independently pinned Receipt key.
pub fn receipt_pin() -> PublicKey {
    Keypair::from_seed(&[RECEIPT; 32]).public_key()
}

/// Receipt trust that enrolls only the pinned Receipt key.
pub fn receipt_trust() -> TestResult<TrustedKernelKeys> {
    let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, receipt_pin())])?;
    Ok(TrustedKernelKeys::new([receipt_pin()], &enrolled)?)
}

/// The CaptureFrame signer for promoted replay frames.
pub fn capture_signer() -> RoleSigner {
    signer(AuthorityRole::CaptureFrame, CAPTURE)
}

/// CaptureFrame pins that enroll only the capture test key.
pub fn capture_pins() -> TestResult<DisjointRoleKeys> {
    Ok(DisjointRoleKeys::from_pins([(
        AuthorityRole::CaptureFrame,
        Keypair::from_seed(&[CAPTURE; 32]).public_key(),
    )])?)
}

/// Distinct Receipt, Dispatch, Capability and Checkpoint authorities.
pub fn kernel_config() -> TestResult<KernelConfig> {
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: receipt_signer(),
            dispatch: signer(AuthorityRole::Dispatch, DISPATCH),
            capability: signer(AuthorityRole::Capability, CAPABILITY),
            checkpoint: Some(signer(AuthorityRole::Checkpoint, CHECKPOINT)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?;
    Ok(KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: BTreeMap::new(),
        capability_issuers: KeySet::default(),
        // The kernel's own Capability key is pinned to the one scope the
        // reference scenarios grant; nothing trusts it implicitly.
        capability_trust_roots: BTreeMap::from([(
            Keypair::from_seed(&[CAPABILITY; 32]).public_key().id(),
            scope_hash(&read_file_scope())?,
        )]),
        max_delegation_depth: 5,
        policy_hash: "arena-test-policy".to_string(),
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
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    })
}

/// A kernel installed with [`kernel_config`].
pub fn kernel() -> TestResult<ChioKernel> {
    Ok(ChioKernel::new(kernel_config()?)?)
}

/// A capability subject identity, distinct from every kernel authority.
pub fn subject() -> PublicKey {
    Keypair::from_seed(&[0xa5; 32]).public_key()
}

/// The single grant every reference scenario step uses.
pub fn read_file_scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "filesystem".to_string(),
            tool_name: "read_file".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}
