//! The hosted kernel's role custody: one existing seed file per kernel role,
//! each with the key the operator enrolled for it. Nothing here creates a key.
//! A file is made by `chio key generate --role <role> --out <file>` and is
//! used only when it holds its enrolled key.

use std::path::PathBuf;
use std::sync::Arc;

use chio_control_plane::{load_pinned_role_seed_file, CliError, KernelAuthorityInputs};
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, KeySet, PublicKey, RoleSigner, Signature, Signer,
};
use chio_core::{CanonicalBytes, CanonicalJsonWitness};
use chio_kernel::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};

/// The operator's kernel role files and enrolled keys for the hosted edge.
#[derive(Clone, Debug)]
pub struct HostedKernelRoleFiles {
    /// Receipt role seed file. Holds a secret; only its path is ever logged.
    pub receipt_seed_file: PathBuf,
    /// Enrolled Receipt key. Signs receipts and the edge's durable records.
    pub receipt: PublicKey,
    /// Dispatch role seed file. Holds a secret; only its path is ever logged.
    pub dispatch_seed_file: PathBuf,
    /// Enrolled Dispatch key.
    pub dispatch: PublicKey,
    /// Capability role seed file. Holds a secret; only its path is ever logged.
    pub capability_seed_file: PathBuf,
    /// Enrolled Capability key. The kernel's only capability issuer.
    pub capability: PublicKey,
}

/// The kernel's Receipt signer, shared by the kernel and the edge's durable
/// records (operator approvals and session credentials), whose schemas the
/// registry binds to the Receipt role.
#[derive(Clone)]
pub(crate) struct KernelReceiptSigner {
    signer: Arc<RoleSigner>,
    public_key: PublicKey,
}

impl KernelReceiptSigner {
    /// The enrolled Receipt key.
    pub(crate) fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    /// Sign `canonical` under `schema_id`. The Receipt role refuses a schema
    /// the registry binds to another role.
    pub(crate) fn sign_wrapped(
        &self,
        schema_id: &str,
        canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> chio_core::Result<Signature> {
        chio_core::crypto::sign_wrapped_bytes(self.signer.as_ref(), schema_id, canonical)
            .map(|outcome| outcome.signature)
    }
}

/// The loaded hosted kernel installation: Receipt, Dispatch and Capability.
pub(crate) struct HostedKernelRoles {
    authorities: Arc<KernelAuthorities>,
    receipt: KernelReceiptSigner,
}

impl HostedKernelRoles {
    /// Load the three role files, each checked against its enrolled key.
    pub(crate) fn load(files: &HostedKernelRoleFiles) -> Result<Self, CliError> {
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, files.receipt.clone()),
            (AuthorityRole::Dispatch, files.dispatch.clone()),
            (AuthorityRole::Capability, files.capability.clone()),
        ])
        .map_err(|error| {
            CliError::policy_error(format!(
                "the hosted kernel role keys must be distinct for each role: {error}"
            ))
        })?;
        let receipt = Arc::new(load_pinned_role_seed_file(
            &files.receipt_seed_file,
            AuthorityRole::Receipt,
            &files.receipt,
            &enrolled,
        )?);
        let shared: Arc<dyn Signer> = receipt.clone();
        let authorities = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, shared),
                dispatch: load_pinned_role_seed_file(
                    &files.dispatch_seed_file,
                    AuthorityRole::Dispatch,
                    &files.dispatch,
                    &enrolled,
                )?,
                capability: load_pinned_role_seed_file(
                    &files.capability_seed_file,
                    AuthorityRole::Capability,
                    &files.capability,
                    &enrolled,
                )?,
                checkpoint: None,
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Local,
        )
        .map_err(|error| {
            CliError::cli_other_error(format!("hosted kernel authority error: {error}"))
        })?;
        Ok(Self {
            authorities: Arc::new(authorities),
            receipt: KernelReceiptSigner {
                signer: receipt,
                public_key: files.receipt.clone(),
            },
        })
    }

    /// The installation inputs for one session kernel. The kernel's own
    /// Capability slot is its only issuer, so no further issuer or trust root
    /// is pinned here.
    pub(crate) fn kernel_inputs(&self) -> KernelAuthorityInputs {
        KernelAuthorityInputs {
            authorities: Arc::clone(&self.authorities),
            verify_only_keys: std::collections::BTreeMap::new(),
            capability_issuers: KeySet::default(),
            capability_trust_roots: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn receipt_signer(&self) -> &KernelReceiptSigner {
        &self.receipt
    }
}

/// The refusal when the hosted kernel has no role files: the edge never
/// mints a kernel key.
pub(crate) fn missing_kernel_roles() -> CliError {
    CliError::cli_other_error(
        "hosted MCP requires the kernel's Receipt, Dispatch and Capability role seed files \
         and enrolled keys; create each with `chio key generate --role <role> --out <file>`"
            .to_string(),
    )
}
