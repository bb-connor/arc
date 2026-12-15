//! Operator-provisioned signers for one control-path export. The public
//! registration is supplied independently of seed custody, so a seed file can
//! never choose its own role or trust pin.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use chio_control_plane::{CliError, RoleSeedDirectory};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, RoleSigner};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use serde::Deserialize;

const MAX_REGISTRATION_BYTES: u64 = 32 * 1024;

/// Public keys registered for the export, one per purpose.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    capability: PublicKey,
    subject: PublicKey,
    receipt: PublicKey,
    checkpoint: PublicKey,
}

/// Distinct Capability, Receipt and Checkpoint signers with their pins, and
/// the Subject identity named by the issued capability.
pub(crate) struct ExportAuthorities {
    pub(super) capability: RoleSigner,
    pub(super) receipt: Arc<RoleSigner>,
    pub(super) checkpoint: RoleSigner,
    pub(super) subject: PublicKey,
    pub(super) receipt_pin: PublicKey,
    pub(super) checkpoint_pin: PublicKey,
    pub(super) receipt_trust: ReceiptTrustSource,
}

impl ExportAuthorities {
    /// Load each signer from `seed_dir` against the registration in `pins`.
    /// A missing seed, a key reused across purposes or a seed that differs
    /// from its pin refuses the whole export before anything is signed.
    pub(crate) fn load(seed_dir: &Path, pins: &Path) -> Result<Self, CliError> {
        let mut bytes = Vec::new();
        std::fs::File::open(pins)?
            .take(MAX_REGISTRATION_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_REGISTRATION_BYTES {
            return Err(CliError::cli_other_error(
                "authority registration exceeds 32 KiB",
            ));
        }
        let registration: Registration = serde_json::from_slice(&bytes).map_err(|_| {
            CliError::cli_other_error(
                "authority registration must name exactly capability, subject, receipt and checkpoint pk1. keys",
            )
        })?;
        let directory = RoleSeedDirectory::new(seed_dir);
        Self::assemble(registration, |role, pin, enrolled| {
            directory.load_pinned(role, pin, enrolled)
        })
    }

    fn assemble(
        registration: Registration,
        mut load: impl FnMut(AuthorityRole, &PublicKey, &DisjointRoleKeys) -> Result<RoleSigner, CliError>,
    ) -> Result<Self, CliError> {
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, registration.capability.clone()),
            (AuthorityRole::Subject, registration.subject.clone()),
            (AuthorityRole::Receipt, registration.receipt.clone()),
            (AuthorityRole::Checkpoint, registration.checkpoint.clone()),
        ])?;
        let receipt_trust = ReceiptTrustSource::fixed(
            TrustedKernelKeys::new([registration.receipt.clone()], &enrolled)
                .map_err(chio_kernel::ReceiptStoreError::from)?,
        );
        Ok(Self {
            capability: load(AuthorityRole::Capability, &registration.capability, &enrolled)?,
            receipt: Arc::new(load(AuthorityRole::Receipt, &registration.receipt, &enrolled)?),
            checkpoint: load(AuthorityRole::Checkpoint, &registration.checkpoint, &enrolled)?,
            subject: registration.subject,
            receipt_pin: registration.receipt,
            checkpoint_pin: registration.checkpoint,
            receipt_trust,
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use chio_core::crypto::Keypair;

    pub(crate) const CAPABILITY: u8 = 11;
    pub(crate) const SUBJECT: u8 = 12;
    pub(crate) const RECEIPT: u8 = 13;
    pub(crate) const CHECKPOINT: u8 = 14;

    pub(crate) fn pin(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn registration(seeds: [u8; 4]) -> Registration {
        Registration {
            capability: pin(seeds[0]),
            subject: pin(seeds[1]),
            receipt: pin(seeds[2]),
            checkpoint: pin(seeds[3]),
        }
    }

    // Stands in for seed custody: returns the signer for `seeds[role]`.
    fn custody(
        seeds: [u8; 4],
    ) -> impl FnMut(AuthorityRole, &PublicKey, &DisjointRoleKeys) -> Result<RoleSigner, CliError> {
        move |role, expected, enrolled| {
            let seed = match role {
                AuthorityRole::Capability => seeds[0],
                AuthorityRole::Receipt => seeds[2],
                AuthorityRole::Checkpoint => seeds[3],
                _ => return Err(CliError::cli_other_error("unexpected role")),
            };
            let key = pin(seed);
            if enrolled.resolve(role, &expected.id()).is_none() || &key != expected {
                return Err(chio_core::Error::SignerKeyMismatch.into());
            }
            Ok(RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32]))))
        }
    }

    /// Independent test authorities, one key per purpose.
    pub(crate) fn authorities() -> ExportAuthorities {
        let seeds = [CAPABILITY, SUBJECT, RECEIPT, CHECKPOINT];
        ExportAuthorities::assemble(registration(seeds), custody(seeds)).expect("test authorities")
    }

    #[test]
    fn one_key_for_two_purposes_or_a_substituted_seed_refuses() {
        let good = [CAPABILITY, SUBJECT, RECEIPT, CHECKPOINT];
        for shared in [
            [RECEIPT, SUBJECT, RECEIPT, CHECKPOINT],
            [CAPABILITY, SUBJECT, CHECKPOINT, CHECKPOINT],
            [CAPABILITY, RECEIPT, RECEIPT, CHECKPOINT],
        ] {
            assert!(ExportAuthorities::assemble(registration(shared), custody(shared)).is_err());
        }
        let swapped = [CAPABILITY, SUBJECT, CHECKPOINT, RECEIPT];
        assert!(ExportAuthorities::assemble(registration(good), custody(swapped)).is_err());
    }

    #[test]
    fn registration_refuses_unknown_or_missing_members() {
        let complete = serde_json::json!({
            "capability": pin(CAPABILITY),
            "subject": pin(SUBJECT),
            "receipt": pin(RECEIPT),
            "checkpoint": pin(CHECKPOINT),
        });
        assert!(serde_json::from_value::<Registration>(complete.clone()).is_ok());
        let mut extra = complete.clone();
        extra["kernel"] = serde_json::json!(pin(RECEIPT));
        assert!(serde_json::from_value::<Registration>(extra).is_err());
        let mut missing = complete;
        if let Some(object) = missing.as_object_mut() {
            object.remove("checkpoint");
        }
        assert!(serde_json::from_value::<Registration>(missing).is_err());
    }
}
