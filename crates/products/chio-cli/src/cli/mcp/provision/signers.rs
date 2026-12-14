//! The operator supplies a public registration independently of seed custody.
//! Provisioning never recovers a missing pin from its output or from a signer.

use std::path::{Path, PathBuf};

use chio_control_plane::RoleSeedDirectory;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, RoleSigner, Signer};
use serde::Deserialize;

use super::CliError;

pub(super) struct PinnedSigner {
    pub(super) signer: RoleSigner,
    pub(super) pin: PublicKey,
}

pub(super) struct ProvisionSigners {
    pub(super) manifest: PinnedSigner,
    pub(super) policy: PinnedSigner,
    pub(super) migration: PinnedSigner,
    pub(super) receipt: PinnedSigner,
    pub(super) control_authority: PinnedSigner,
    pub(super) discovery: Option<PinnedSigner>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    server_id: String,
    manifest: PublicKey,
    policy: PublicKey,
    migration: PublicKey,
    receipt: PublicKey,
    control_authority: PublicKey,
    discovery: Option<PublicKey>,
}

impl Registration {
    fn parse(bytes: &[u8], server_id: &str) -> Result<Self, CliError> {
        // Reject positional records and explicit null. Only omission can
        // express that no discovery key was registered.
        let record: serde_json::Value = crate::input::json(bytes)?;
        if !record.is_object()
            || record
                .get("discovery")
                .is_some_and(serde_json::Value::is_null)
        {
            return Err(CliError::cli_other_error("invalid MCP signer registration"));
        }
        let pins: Self = crate::input::project(record)?;
        if server_id.trim().is_empty() || pins.server_id != server_id {
            return Err(CliError::cli_other_error(
                "MCP signer registration does not match the requested server",
            ));
        }
        Ok(pins)
    }

    fn enrollment(&self) -> Result<DisjointRoleKeys, CliError> {
        // Include every registered pin, even when a reviewed fixture means
        // that this invocation does not need the discovery signer.
        let required = [
            (AuthorityRole::Manifest, self.manifest.clone()),
            (AuthorityRole::OperatorConfig, self.policy.clone()),
            (AuthorityRole::OperatorConfig, self.migration.clone()),
            (AuthorityRole::Receipt, self.receipt.clone()),
            (AuthorityRole::Capability, self.control_authority.clone()),
        ];
        let discovery = self
            .discovery
            .clone()
            .map(|pin| (AuthorityRole::Manifest, pin));
        Ok(DisjointRoleKeys::from_pins(
            required.into_iter().chain(discovery),
        )?)
    }
}

impl ProvisionSigners {
    pub(super) fn load(
        root: &Path,
        pin_file: &Path,
        server_id: &str,
        discovery: bool,
    ) -> Result<Self, CliError> {
        let bytes =
            super::read_bounded_regular_file(pin_file, 32_768, false, "MCP signer registration")?;
        Self::load_registered(
            root,
            &bytes,
            server_id,
            discovery,
            super::require_exact_canonical_directory,
            |directory, role, pin, enrolled| {
                RoleSeedDirectory::new(directory).load_pinned(role, pin, enrolled)
            },
        )
    }

    fn load_registered(
        root: &Path,
        bytes: &[u8],
        server_id: &str,
        discovery: bool,
        mut check_directory: impl FnMut(&Path, &str) -> Result<PathBuf, CliError>,
        mut read: impl FnMut(
            &Path,
            AuthorityRole,
            &PublicKey,
            &DisjointRoleKeys,
        ) -> Result<RoleSigner, CliError>,
    ) -> Result<Self, CliError> {
        let pins = Registration::parse(bytes, server_id)?;
        let enrolled = pins.enrollment()?;
        let discovery = if discovery {
            let pin = pins.discovery.ok_or_else(|| {
                CliError::cli_other_error("live MCP discovery requires a separate Manifest pin")
            })?;
            let directory = check_directory(&root.join("discovery"), "discovery seed directory")?;
            Some((directory, pin))
        } else {
            None
        };
        let migration = check_directory(&root.join("migration"), "migration seed directory")?;

        let mut load = |directory: &Path, role, pin: PublicKey| -> Result<PinnedSigner, CliError> {
            let signer = read(directory, role, &pin, &enrolled)?;
            let current = signer.public_key()?;
            if signer.role() != role
                || current.id() != pin.id()
                || current.as_bytes() != pin.as_bytes()
            {
                return Err(chio_core::Error::SignerKeyMismatch.into());
            }
            Ok(PinnedSigner { signer, pin })
        };
        Ok(Self {
            manifest: load(root, AuthorityRole::Manifest, pins.manifest)?,
            policy: load(root, AuthorityRole::OperatorConfig, pins.policy)?,
            migration: load(&migration, AuthorityRole::OperatorConfig, pins.migration)?,
            receipt: load(root, AuthorityRole::Receipt, pins.receipt)?,
            control_authority: load(root, AuthorityRole::Capability, pins.control_authority)?,
            discovery: discovery
                .map(|(directory, pin)| load(&directory, AuthorityRole::Manifest, pin))
                .transpose()?,
        })
    }
}

#[cfg(test)]
#[path = "signers/tests.rs"]
mod tests;
