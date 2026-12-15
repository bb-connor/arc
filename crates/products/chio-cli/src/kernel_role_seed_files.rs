//! The kernel's role seed files and enrolled keys: the one flag set for every
//! command that signs as the kernel it runs (the sidecar, compliance
//! certificates, evidence package commitments and strict MCP wrap).

use std::path::{Path, PathBuf};

use chio_control_plane::load_pinned_role_seed_file;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, RoleSigner};
use chio_kernel::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};

use crate::cert::parse_trusted_pk1;
use crate::CliError;

/// One existing role seed file per kernel role, each with the key the
/// operator enrolled for it. Files are made by
/// `chio key generate --role <role> --out <file>`; nothing here creates a
/// key, and a file is used only when it holds its enrolled key.
#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct KernelRoleSeedFiles {
    /// The kernel's Receipt role seed file.
    #[arg(long = "kernel-receipt-seed-file", value_name = "FILE")]
    pub(crate) receipt_seed_file: Option<PathBuf>,

    /// The kernel's enrolled Receipt key in pk1. text.
    #[arg(
        long = "kernel-receipt-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) receipt_key: Option<PublicKey>,

    /// The kernel's Dispatch role seed file.
    #[arg(long = "kernel-dispatch-seed-file", value_name = "FILE")]
    pub(crate) dispatch_seed_file: Option<PathBuf>,

    /// The kernel's enrolled Dispatch key in pk1. text.
    #[arg(
        long = "kernel-dispatch-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) dispatch_key: Option<PublicKey>,

    /// The kernel's Capability role seed file.
    #[arg(long = "kernel-capability-seed-file", value_name = "FILE")]
    pub(crate) capability_seed_file: Option<PathBuf>,

    /// The kernel's enrolled Capability key in pk1. text.
    #[arg(
        long = "kernel-capability-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) capability_key: Option<PublicKey>,
}

/// One role's file and enrolled key, both required.
struct RoleSlot<'a> {
    file: &'a Path,
    key: &'a PublicKey,
}

impl KernelRoleSeedFiles {
    /// Whether the operator supplied any kernel role input.
    pub(crate) fn is_set(&self) -> bool {
        self.receipt_seed_file.is_some()
            || self.dispatch_seed_file.is_some()
            || self.capability_seed_file.is_some()
            || self.receipt_key.is_some()
            || self.dispatch_key.is_some()
            || self.capability_key.is_some()
    }

    fn slot<'a>(
        purpose: &str,
        role: &str,
        file: Option<&'a PathBuf>,
        key: Option<&'a PublicKey>,
    ) -> Result<RoleSlot<'a>, CliError> {
        let file = file
            .map(PathBuf::as_path)
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or_else(|| {
                CliError::cli_other_error(format!("{purpose} requires --kernel-{role}-seed-file"))
            })?;
        let key = key.ok_or_else(|| {
            CliError::policy_error(format!("{purpose} requires --kernel-{role}-key"))
        })?;
        Ok(RoleSlot { file, key })
    }

    fn receipt(&self, purpose: &str) -> Result<RoleSlot<'_>, CliError> {
        Self::slot(
            purpose,
            "receipt",
            self.receipt_seed_file.as_ref(),
            self.receipt_key.as_ref(),
        )
    }

    fn dispatch(&self, purpose: &str) -> Result<RoleSlot<'_>, CliError> {
        Self::slot(
            purpose,
            "dispatch",
            self.dispatch_seed_file.as_ref(),
            self.dispatch_key.as_ref(),
        )
    }

    fn capability(&self, purpose: &str) -> Result<RoleSlot<'_>, CliError> {
        Self::slot(
            purpose,
            "capability",
            self.capability_seed_file.as_ref(),
            self.capability_key.as_ref(),
        )
    }

    /// The kernel's Receipt signer and its enrolled key, for artifacts the
    /// kernel signs outside a running kernel: compliance certificates and
    /// evidence commitments.
    pub(crate) fn receipt_signer(
        &self,
        purpose: &str,
    ) -> Result<(RoleSigner, PublicKey), CliError> {
        let slot = self.receipt(purpose)?;
        let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, slot.key.clone())])?;
        let signer =
            load_pinned_role_seed_file(slot.file, AuthorityRole::Receipt, slot.key, &enrolled)?;
        Ok((signer, slot.key.clone()))
    }

    /// The local kernel authority set: Receipt, Dispatch and Capability, each
    /// from its file and checked against its enrolled key.
    pub(crate) fn authorities(&self, purpose: &str) -> Result<KernelAuthorities, CliError> {
        let receipt = self.receipt(purpose)?;
        let dispatch = self.dispatch(purpose)?;
        let capability = self.capability(purpose)?;
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, receipt.key.clone()),
            (AuthorityRole::Dispatch, dispatch.key.clone()),
            (AuthorityRole::Capability, capability.key.clone()),
        ])
        .map_err(|error| {
            CliError::policy_error(format!(
                "the kernel role keys must be distinct for each role: {error}"
            ))
        })?;
        let load = |slot: &RoleSlot<'_>, role| {
            load_pinned_role_seed_file(slot.file, role, slot.key, &enrolled)
        };
        KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: load(&receipt, AuthorityRole::Receipt)?,
                dispatch: load(&dispatch, AuthorityRole::Dispatch)?,
                capability: load(&capability, AuthorityRole::Capability)?,
                checkpoint: None,
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Local,
        )
        .map_err(|error| CliError::cli_other_error(format!("kernel authority error: {error}")))
    }

    /// The kernel's enrolled Receipt key: what a durable admission store is
    /// bound to.
    pub(crate) fn receipt_key(&self, purpose: &str) -> Result<&PublicKey, CliError> {
        Ok(self.receipt(purpose)?.key)
    }

    /// The installation inputs for a local kernel: its three role signers.
    /// The kernel's own Capability slot is its only issuer, so no further
    /// issuer or trust root is pinned here.
    pub(crate) fn kernel_inputs(
        &self,
        purpose: &str,
    ) -> Result<chio_control_plane::KernelAuthorityInputs, CliError> {
        Ok(chio_control_plane::KernelAuthorityInputs {
            authorities: std::sync::Arc::new(self.authorities(purpose)?),
            verify_only_keys: std::collections::BTreeMap::new(),
            capability_issuers: chio_core::crypto::KeySet::default(),
            capability_trust_roots: std::collections::BTreeMap::new(),
        })
    }

    /// Build the policy kernel from the role seed files.
    pub(crate) fn build_kernel(
        &self,
        purpose: &str,
        loaded_policy: chio_control_plane::policy::LoadedPolicy,
    ) -> Result<chio_kernel::ChioKernel, CliError> {
        chio_control_plane::build_kernel(loaded_policy, self.kernel_inputs(purpose)?)
            .map_err(|error| CliError::cli_other_error(format!("kernel startup refused: {error}")))
    }

    /// The sidecar's role custody: the three files and their enrolled keys,
    /// all required. The sidecar loads and checks them at startup.
    pub(crate) fn protect_custody(
        &self,
        purpose: &str,
    ) -> Result<chio_api_protect::ProtectRoleCustody, CliError> {
        let receipt = self.receipt(purpose)?;
        let dispatch = self.dispatch(purpose)?;
        let capability = self.capability(purpose)?;
        Ok(chio_api_protect::ProtectRoleCustody {
            receipt_seed_file: receipt.file.to_path_buf(),
            dispatch_seed_file: dispatch.file.to_path_buf(),
            capability_seed_file: capability.file.to_path_buf(),
            receipt: receipt.key.clone(),
            dispatch: dispatch.key.clone(),
            capability: capability.key.clone(),
        })
    }
}
