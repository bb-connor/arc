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

    /// The kernel's Checkpoint role seed file. Required by commands that
    /// checkpoint the receipt log.
    #[arg(long = "kernel-checkpoint-seed-file", value_name = "FILE")]
    pub(crate) checkpoint_seed_file: Option<PathBuf>,

    /// The kernel's enrolled Checkpoint key in pk1. text.
    #[arg(
        long = "kernel-checkpoint-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) checkpoint_key: Option<PublicKey>,

    /// The kernel's Swarm role seed file. Required when swarm admission is on.
    #[arg(long = "kernel-swarm-seed-file", value_name = "FILE")]
    pub(crate) swarm_seed_file: Option<PathBuf>,

    /// The kernel's enrolled Swarm key in pk1. text.
    #[arg(
        long = "kernel-swarm-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) swarm_key: Option<PublicKey>,

    /// The OperatorConfig pin file a process host's signed swarm profile
    /// verifies under. Not a flag here: only the process host sets it, from
    /// its own --trusted-operator-config-keys-file.
    #[arg(skip)]
    pub(crate) operator_config_pins: Option<PathBuf>,
}

/// Refusal when a swarm profile must verify without OperatorConfig pins.
pub(crate) const PROCESS_SWARM_OPERATOR_CONFIG_PINS_REQUIRED: &str =
    "PROCESS_SWARM_OPERATOR_CONFIG_PINS_REQUIRED";

/// Refusal when a checkpointing command has no Checkpoint role pair.
pub(crate) const KERNEL_CHECKPOINT_ROLE_REQUIRED: &str = "KERNEL_CHECKPOINT_ROLE_REQUIRED";

/// Refusal when swarm admission is on without a Swarm role pair.
pub(crate) const KERNEL_SWARM_ROLE_REQUIRED: &str = "KERNEL_SWARM_ROLE_REQUIRED";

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
            || self.checkpoint_seed_file.is_some()
            || self.checkpoint_key.is_some()
            || self.swarm_seed_file.is_some()
            || self.swarm_key.is_some()
    }

    /// One optional role pair as a pinned signer. Absent means the named
    /// refusal; a half-supplied pair is refused the same way.
    fn optional_signer(
        file: Option<&PathBuf>,
        key: Option<&PublicKey>,
        role: AuthorityRole,
        refusal: &str,
        purpose: &str,
    ) -> Result<RoleSigner, CliError> {
        let flag = role.as_str();
        let (Some(file), Some(key)) = (file, key) else {
            return Err(CliError::policy_error(format!(
                "{refusal}: {purpose} requires --kernel-{flag}-seed-file and --kernel-{flag}-key"
            )));
        };
        let enrolled = DisjointRoleKeys::from_pins([(role, key.clone())])?;
        load_pinned_role_seed_file(file, role, key, &enrolled)
    }

    /// The kernel's Checkpoint signer. Refuses with
    /// KERNEL_CHECKPOINT_ROLE_REQUIRED when the pair is absent.
    pub(crate) fn checkpoint_signer(&self, purpose: &str) -> Result<RoleSigner, CliError> {
        Self::optional_signer(
            self.checkpoint_seed_file.as_ref(),
            self.checkpoint_key.as_ref(),
            AuthorityRole::Checkpoint,
            KERNEL_CHECKPOINT_ROLE_REQUIRED,
            purpose,
        )
    }

    /// The kernel's enrolled Swarm key, the one swarm witness key. Refuses
    /// with KERNEL_SWARM_ROLE_REQUIRED when the pair is absent.
    pub(crate) fn swarm_key(&self, purpose: &str) -> Result<&PublicKey, CliError> {
        match (&self.swarm_seed_file, &self.swarm_key) {
            (Some(_), Some(key)) => Ok(key),
            _ => Err(CliError::cli_other_error(format!(
                "{KERNEL_SWARM_ROLE_REQUIRED}: {purpose} requires --kernel-swarm-seed-file and --kernel-swarm-key"
            ))),
        }
    }

    /// The pinned OperatorConfig keys a signed swarm profile verifies under.
    pub(crate) fn operator_config_keys(&self) -> Result<DisjointRoleKeys, CliError> {
        let path = self.operator_config_pins.as_deref().ok_or_else(|| {
            CliError::cli_other_error(format!(
                "{PROCESS_SWARM_OPERATOR_CONFIG_PINS_REQUIRED}: a swarm host requires --trusted-operator-config-keys-file"
            ))
        })?;
        let (_, keys) = crate::pinned_keys::pinned_role_keys_from_file(
            path,
            "--trusted-operator-config-keys-file",
            AuthorityRole::OperatorConfig,
        )?;
        Ok(keys)
    }

    /// The kernel's Swarm signer. Refuses with KERNEL_SWARM_ROLE_REQUIRED
    /// when the pair is absent.
    pub(crate) fn swarm_signer(&self, purpose: &str) -> Result<RoleSigner, CliError> {
        Self::optional_signer(
            self.swarm_seed_file.as_ref(),
            self.swarm_key.as_ref(),
            AuthorityRole::Swarm,
            KERNEL_SWARM_ROLE_REQUIRED,
            purpose,
        )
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

    /// The kernel's Capability signer and its enrolled key, for a host that
    /// signs delegated capabilities and pins its own trust root.
    pub(crate) fn capability_signer(&self, purpose: &str) -> Result<RoleSigner, CliError> {
        let slot = self.capability(purpose)?;
        let enrolled =
            DisjointRoleKeys::from_pins([(AuthorityRole::Capability, slot.key.clone())])?;
        load_pinned_role_seed_file(slot.file, AuthorityRole::Capability, slot.key, &enrolled)
    }

    /// The local kernel authority set: Receipt, Dispatch and Capability, each
    /// from its file and checked against its enrolled key, plus the
    /// Checkpoint slot when its pair is supplied (a checkpointing kernel).
    /// Half a Checkpoint pair is refused with KERNEL_CHECKPOINT_ROLE_REQUIRED.
    pub(crate) fn authorities(&self, purpose: &str) -> Result<KernelAuthorities, CliError> {
        let receipt = self.receipt(purpose)?;
        let dispatch = self.dispatch(purpose)?;
        let capability = self.capability(purpose)?;
        let checkpoint_slot = match (&self.checkpoint_seed_file, &self.checkpoint_key) {
            (None, None) => None,
            (Some(_), Some(_)) => Some(Self::slot(
                purpose,
                "checkpoint",
                self.checkpoint_seed_file.as_ref(),
                self.checkpoint_key.as_ref(),
            )?),
            _ => {
                return Err(CliError::policy_error(format!(
                    "{KERNEL_CHECKPOINT_ROLE_REQUIRED}: {purpose} requires --kernel-checkpoint-seed-file and --kernel-checkpoint-key"
                )))
            }
        };
        let mut pins = vec![
            (AuthorityRole::Receipt, receipt.key.clone()),
            (AuthorityRole::Dispatch, dispatch.key.clone()),
            (AuthorityRole::Capability, capability.key.clone()),
        ];
        pins.extend(
            checkpoint_slot
                .as_ref()
                .map(|slot| (AuthorityRole::Checkpoint, slot.key.clone())),
        );
        let enrolled = DisjointRoleKeys::from_pins(pins).map_err(|error| {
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
                checkpoint: checkpoint_slot
                    .as_ref()
                    .map(|slot| load(slot, AuthorityRole::Checkpoint))
                    .transpose()?,
                finding_pool: None,
                exempt_dsse: None,
            },
            if checkpoint_slot.is_some() {
                AuthorityProfile::Checkpointing
            } else {
                AuthorityProfile::Local
            },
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

#[cfg(test)]
impl KernelRoleSeedFiles {
    /// Fresh Receipt, Dispatch and Capability role seed files under `dir`
    /// with their enrolled keys, for tests.
    pub(crate) fn fresh_for_tests(dir: &Path) -> Self {
        let write = |role: AuthorityRole| {
            let path = dir.join(format!("kernel-{}.seed", role.as_str()));
            let seed = chio_keyring::write_new_seed_file(
                &path,
                chio_keyring::seed_file::SeedBinding::Role(role),
            )
            .expect("write kernel role seed");
            (Some(path), Some(seed.public_key()))
        };
        let (receipt_seed_file, receipt_key) = write(AuthorityRole::Receipt);
        let (dispatch_seed_file, dispatch_key) = write(AuthorityRole::Dispatch);
        let (capability_seed_file, capability_key) = write(AuthorityRole::Capability);
        Self {
            receipt_seed_file,
            receipt_key,
            dispatch_seed_file,
            dispatch_key,
            capability_seed_file,
            capability_key,
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(refusal: &str, flag: &str, purpose: &str) -> String {
        CliError::policy_error(format!(
            "{refusal}: {purpose} requires --kernel-{flag}-seed-file and --kernel-{flag}-key"
        ))
        .to_string()
    }

    #[test]
    fn checkpointing_without_the_checkpoint_pair_refuses_with_the_named_error() {
        let purpose = "receipt checkpointing";
        let Err(error) = KernelRoleSeedFiles::default().checkpoint_signer(purpose) else {
            panic!("checkpointing ran without a Checkpoint role file");
        };
        assert_eq!(
            error.to_string(),
            refusal(KERNEL_CHECKPOINT_ROLE_REQUIRED, "checkpoint", purpose)
        );
        let half = KernelRoleSeedFiles {
            checkpoint_seed_file: Some(PathBuf::from("checkpoint.seed")),
            ..KernelRoleSeedFiles::default()
        };
        let Err(error) = half.checkpoint_signer(purpose) else {
            panic!("a half-supplied Checkpoint pair was accepted");
        };
        assert_eq!(
            error.to_string(),
            refusal(KERNEL_CHECKPOINT_ROLE_REQUIRED, "checkpoint", purpose)
        );
    }

    #[test]
    fn the_checkpoint_pair_installs_the_checkpoint_slot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = KernelRoleSeedFiles::fresh_for_tests(dir.path());
        let local = base.authorities("chio check").expect("local authorities");
        assert_eq!(local.key_id(AuthorityRole::Checkpoint), None);

        let path = dir.path().join("kernel-checkpoint.seed");
        let seed = chio_keyring::write_new_seed_file(
            &path,
            chio_keyring::seed_file::SeedBinding::Role(AuthorityRole::Checkpoint),
        )
        .expect("checkpoint seed");
        let checkpointing = KernelRoleSeedFiles {
            checkpoint_seed_file: Some(path),
            checkpoint_key: Some(seed.public_key()),
            ..base.clone()
        };
        let authorities = checkpointing
            .authorities("chio check")
            .expect("checkpointing authorities");
        assert_eq!(
            authorities.key_id(AuthorityRole::Checkpoint),
            Some(seed.public_key().id())
        );

        let half = KernelRoleSeedFiles {
            checkpoint_key: Some(seed.public_key()),
            ..base
        };
        let Err(error) = half.authorities("chio check") else {
            panic!("half a Checkpoint pair was accepted");
        };
        assert_eq!(
            error.to_string(),
            refusal(KERNEL_CHECKPOINT_ROLE_REQUIRED, "checkpoint", "chio check")
        );
    }

    #[test]
    fn swarm_admission_without_the_swarm_pair_refuses_with_the_named_error() {
        let purpose = "swarm admission";
        let Err(error) = KernelRoleSeedFiles::default().swarm_signer(purpose) else {
            panic!("swarm admission ran without a Swarm role file");
        };
        assert_eq!(
            error.to_string(),
            refusal(KERNEL_SWARM_ROLE_REQUIRED, "swarm", purpose)
        );
    }
}
