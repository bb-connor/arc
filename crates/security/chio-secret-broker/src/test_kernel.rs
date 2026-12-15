//! The one kernel construction for the broker's kernel-admission tests:
//! distinct Receipt, Dispatch and Capability role signers (and a Checkpoint
//! signer when checkpointing), with every other setting at its test value.
use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, Keypair, PublicKey, RoleSigner};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::{
    AuthorityProfile, ChioKernel, KernelAuthorities, KernelAuthoritiesSpec, KernelConfig,
};

type TestResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const RECEIPT_SEED: u8 = 0x71;
const DISPATCH_SEED: u8 = 0x72;
const CHECKPOINT_SEED: u8 = 0x75;

fn role_signer(role: AuthorityRole, keypair: Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(keypair))
}

/// The kernel's Receipt key, which its receipts verify under.
pub(crate) fn receipt_key() -> PublicKey {
    Keypair::from_seed(&[RECEIPT_SEED; 32]).public_key()
}

/// The Receipt trust a receipt store written by the test kernel opens under.
pub(crate) fn receipt_trust() -> TestResult<ReceiptTrustSource> {
    let pins = chio_core_types::crypto::DisjointRoleKeys::from_pins([(
        AuthorityRole::Receipt,
        receipt_key(),
    )])?;
    Ok(ReceiptTrustSource::fixed(TrustedKernelKeys::new(
        [receipt_key()],
        &pins,
    )?))
}

/// A kernel whose Capability slot signs with `capability` and which also
/// trusts capabilities issued by `trusted_issuers`.
pub(crate) fn kernel(
    capability: Keypair,
    trusted_issuers: &[PublicKey],
    policy_hash: String,
    checkpointing: bool,
) -> TestResult<ChioKernel> {
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: role_signer(
                AuthorityRole::Receipt,
                Keypair::from_seed(&[RECEIPT_SEED; 32]),
            ),
            dispatch: role_signer(
                AuthorityRole::Dispatch,
                Keypair::from_seed(&[DISPATCH_SEED; 32]),
            ),
            capability: role_signer(AuthorityRole::Capability, capability),
            checkpoint: checkpointing.then(|| {
                role_signer(
                    AuthorityRole::Checkpoint,
                    Keypair::from_seed(&[CHECKPOINT_SEED; 32]),
                )
            }),
            finding_pool: None,
            exempt_dsse: None,
        },
        if checkpointing {
            AuthorityProfile::Checkpointing
        } else {
            AuthorityProfile::Local
        },
    )?;
    Ok(ChioKernel::new(KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: Default::default(),
        capability_issuers: chio_core_types::crypto::KeySet::from_untrusted_keys(
            trusted_issuers.iter().cloned(),
        )?,
        capability_trust_roots: Default::default(),
        max_delegation_depth: 5,
        policy_hash,
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: false,
        allow_ephemeral_revocation_store: false,
        checkpoint_batch_size: if checkpointing {
            chio_kernel::DEFAULT_CHECKPOINT_BATCH_SIZE
        } else {
            0
        },
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    })?)
}
