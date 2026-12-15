//! The kernel's role seed files and enrolled keys: the one flag set for every
//! command that signs as the kernel it runs (the sidecar, compliance
//! certificates and evidence package commitments) and for strict MCP wrap.

use std::path::{Path, PathBuf};

use chio_control_plane::{RoleSeedDirectory, SeedBinding};
use chio_core::crypto::{AuthorityRole, PublicKey, RoleSigner, Signer};
use chio_kernel::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesError};

use crate::cert::parse_trusted_pk1;
use crate::CliError;

/// Where the kernel's role seed files live, and the keys the operator
/// enrolled for them. Each file is named for its role (`receipt.seed`,
/// `dispatch.seed`, `capability.seed`, ...) and is made by
/// `chio key generate --role <role> --out <dir>/<role>.seed`. Nothing here
/// creates a key, and a file is used only when it holds its enrolled key.
#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct KernelSeedDir {
    /// Directory of the kernel's role seed files (receipt.seed,
    /// dispatch.seed, capability.seed, ...), each made by
    /// `chio key generate --role <role>`.
    #[arg(long = "kernel-seed-dir", value_name = "DIR")]
    pub(crate) kernel_seed_dir: Option<PathBuf>,

    /// The kernel's enrolled Receipt key in pk1. text.
    #[arg(
        long = "kernel-receipt-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) kernel_receipt_key: Option<PublicKey>,

    /// The kernel's enrolled Dispatch key in pk1. text.
    #[arg(
        long = "kernel-dispatch-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) kernel_dispatch_key: Option<PublicKey>,

    /// The kernel's enrolled Capability key in pk1. text.
    #[arg(
        long = "kernel-capability-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) kernel_capability_key: Option<PublicKey>,
}

impl KernelSeedDir {
    /// Whether the operator supplied a directory.
    pub(crate) fn is_set(&self) -> bool {
        self.kernel_seed_dir.is_some()
    }

    fn directory(&self, purpose: &str) -> Result<&Path, CliError> {
        self.kernel_seed_dir
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or_else(|| {
                CliError::cli_other_error(format!("{purpose} requires --kernel-seed-dir"))
            })
    }

    fn pin<'a>(
        purpose: &str,
        flag: &str,
        pin: Option<&'a PublicKey>,
    ) -> Result<&'a PublicKey, CliError> {
        pin.ok_or_else(|| CliError::policy_error(format!("{purpose} requires {flag}")))
    }

    /// The local kernel authority set. A missing role file is the named
    /// MissingSeed error that points to `chio key generate`.
    pub(crate) fn authorities(&self, purpose: &str) -> Result<KernelAuthorities, CliError> {
        let directory = self.directory(purpose)?;
        RoleSeedDirectory::new(directory)
            .load(AuthorityProfile::Local)
            .map_err(|error| match error {
                KernelAuthoritiesError::MissingSeed { role } => CliError::MissingSeed {
                    binding: SeedBinding::Role(role),
                    path: directory.join(format!("{}.seed", role.as_str())),
                },
                other => CliError::cli_other_error(format!("kernel authority error: {other}")),
            })
    }

    /// The kernel's Receipt signer and its enrolled pin, for artifacts the
    /// kernel signs outside a running kernel: compliance certificates and
    /// evidence commitments. The role file must hold the enrolled key.
    pub(crate) fn receipt_signer(
        &self,
        purpose: &str,
    ) -> Result<(RoleSigner, PublicKey), CliError> {
        let pin = Self::pin(
            purpose,
            "--kernel-receipt-key",
            self.kernel_receipt_key.as_ref(),
        )?;
        let signer =
            RoleSeedDirectory::new(self.directory(purpose)?).load_role(AuthorityRole::Receipt)?;
        let key = signer.public_key()?;
        if key.id() != pin.id() || key.as_bytes() != pin.as_bytes() {
            return Err(chio_core::Error::SignerKeyMismatch.into());
        }
        Ok((signer, pin.clone()))
    }

    /// The sidecar's role custody: the directory plus the three enrolled
    /// kernel keys, all required.
    pub(crate) fn protect_custody(
        &self,
        purpose: &str,
    ) -> Result<chio_api_protect::ProtectRoleCustody, CliError> {
        Ok(chio_api_protect::ProtectRoleCustody {
            seed_dir: self.directory(purpose)?.to_path_buf(),
            receipt: Self::pin(
                purpose,
                "--kernel-receipt-key",
                self.kernel_receipt_key.as_ref(),
            )?
            .clone(),
            dispatch: Self::pin(
                purpose,
                "--kernel-dispatch-key",
                self.kernel_dispatch_key.as_ref(),
            )?
            .clone(),
            capability: Self::pin(
                purpose,
                "--kernel-capability-key",
                self.kernel_capability_key.as_ref(),
            )?
            .clone(),
        })
    }
}
