//! Operator-provisioned signers and verifier pins. Seeds come from role
//! custody and the public registration is supplied separately, so an export
//! never chooses the keys it is later verified under.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use chio_control_plane::{CliError, RoleSeedDirectory};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, RoleSigner};
use chio_core::root_authority::VerifierTrust;
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use serde::Deserialize;

const MAX_REGISTRATION_BYTES: u64 = 32 * 1024;

/// Public keys registered for Mercury exports, one per purpose.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    capability: PublicKey,
    subject: PublicKey,
    receipt: PublicKey,
    checkpoint: PublicKey,
}

/// Independently pinned Receipt and Checkpoint keys for package verification.
pub(crate) struct MercuryPins {
    pub(crate) receipts: TrustedKernelKeys,
    pub(crate) checkpoints: DisjointRoleKeys,
}

impl MercuryPins {
    pub(crate) fn new(
        receipts: impl IntoIterator<Item = PublicKey>,
        checkpoints: impl IntoIterator<Item = PublicKey>,
    ) -> Result<Self, CliError> {
        let receipts: Vec<PublicKey> = receipts.into_iter().collect();
        let checkpoints: Vec<PublicKey> = checkpoints.into_iter().collect();
        if checkpoints.is_empty() {
            return Err(chio_bundle_verify::BundleVerifyError::unsupported(
                "Mercury verification requires a pinned Checkpoint key for every kernel",
            )
            .into());
        }
        let enrolled = DisjointRoleKeys::from_pins(
            receipts
                .iter()
                .cloned()
                .map(|key| (AuthorityRole::Receipt, key))
                .chain(
                    checkpoints
                        .iter()
                        .cloned()
                        .map(|key| (AuthorityRole::Checkpoint, key)),
                ),
        )?;
        let receipts = TrustedKernelKeys::new(receipts, &enrolled)
            .map_err(chio_kernel::ReceiptStoreError::from)?;
        let checkpoints = DisjointRoleKeys::from_pins(
            checkpoints
                .into_iter()
                .map(|key| (AuthorityRole::Checkpoint, key)),
        )?;
        Ok(Self {
            receipts,
            checkpoints,
        })
    }

    /// The pins a verifier-owned trust file supplies. Every kernel must pin
    /// its Checkpoint key, and a member Mercury does not enforce is refused,
    /// so a Mercury verdict never accepts what `chio-verify` refuses.
    pub(crate) fn from_trust(trust: &VerifierTrust) -> Result<Self, CliError> {
        let unenforced = [
            ("exchange_keys", !trust.exchange_keys.is_empty()),
            ("root_policy_keys", !trust.root_policy_keys.is_empty()),
            ("idp_keys", !trust.idp_keys.is_empty()),
            ("pep_keys", !trust.pep_keys.is_empty()),
            (
                "checkpoint_trust_anchor",
                trust.checkpoint_trust_anchor.is_some(),
            ),
            ("required_columns", !trust.required_columns.is_empty()),
        ];
        if let Some((member, _)) = unenforced.into_iter().find(|(_, set)| *set) {
            return Err(chio_bundle_verify::BundleVerifyError::unsupported(format!(
                "Mercury enforces only `kernels[].receipt` and `kernels[].checkpoint`; the trust file sets `{member}`"
            ))
            .into());
        }
        if trust
            .kernels
            .iter()
            .any(|kernel| kernel.checkpoint.is_none())
        {
            return Err(chio_bundle_verify::BundleVerifyError::unsupported(
                "Mercury verification requires `kernels[].checkpoint` for every pinned kernel",
            )
            .into());
        }
        Self::new(
            trust.receipt_keys().cloned(),
            trust.checkpoint_keys().cloned(),
        )
    }
}

/// Distinct Capability, Receipt and Checkpoint signers with their pins, and
/// the Subject identity the issued capability names.
pub(crate) struct MercuryAuthorities {
    pub(crate) capability: RoleSigner,
    pub(crate) receipt: Arc<RoleSigner>,
    pub(crate) checkpoint: RoleSigner,
    pub(crate) subject: PublicKey,
    pub(crate) receipt_pin: PublicKey,
    pub(crate) checkpoint_pin: PublicKey,
    pub(crate) receipt_trust: ReceiptTrustSource,
}

impl MercuryAuthorities {
    /// Load each signer from `seed_dir` against the registration in `pins`.
    /// A missing seed, a key reused across purposes or a seed that differs
    /// from its pin refuses the export before anything is signed.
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

    pub(crate) fn assemble(
        registration: Registration,
        mut load: impl FnMut(
            AuthorityRole,
            &PublicKey,
            &DisjointRoleKeys,
        ) -> Result<RoleSigner, CliError>,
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
            capability: load(
                AuthorityRole::Capability,
                &registration.capability,
                &enrolled,
            )?,
            receipt: Arc::new(load(
                AuthorityRole::Receipt,
                &registration.receipt,
                &enrolled,
            )?),
            checkpoint: load(
                AuthorityRole::Checkpoint,
                &registration.checkpoint,
                &enrolled,
            )?,
            subject: registration.subject,
            receipt_pin: registration.receipt,
            checkpoint_pin: registration.checkpoint,
            receipt_trust,
        })
    }

    /// The registered pins, never the keys a run signed with.
    pub(crate) fn pins(&self) -> Result<MercuryPins, CliError> {
        MercuryPins::new([self.receipt_pin.clone()], [self.checkpoint_pin.clone()])
    }

    /// The verifier trust an export hands the evidence verifier, built from
    /// the registered pins.
    pub(crate) fn verifier_trust(&self) -> VerifierTrust {
        VerifierTrust {
            schema: chio_core::root_authority::CHIO_VERIFIER_TRUST_SCHEMA.to_string(),
            kernels: vec![chio_core::root_authority::PinnedKernel {
                receipt: self.receipt_pin.clone(),
                checkpoint: Some(self.checkpoint_pin.clone()),
            }],
            exchange_keys: Vec::new(),
            root_policy_keys: Vec::new(),
            idp_keys: Default::default(),
            pep_keys: Default::default(),
            checkpoint_trust_anchor: None,
            required_columns: Vec::new(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use chio_core::crypto::Keypair;

    pub(crate) const CAPABILITY: u8 = 31;
    pub(crate) const SUBJECT: u8 = 32;
    pub(crate) const RECEIPT: u8 = 33;
    pub(crate) const CHECKPOINT: u8 = 34;

    pub(crate) fn pin(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    pub(crate) fn registration(seeds: [u8; 4]) -> Registration {
        Registration {
            capability: pin(seeds[0]),
            subject: pin(seeds[1]),
            receipt: pin(seeds[2]),
            checkpoint: pin(seeds[3]),
        }
    }

    // Stands in for seed custody: returns the signer for `seeds[role]`.
    pub(crate) fn custody(
        seeds: [u8; 4],
    ) -> impl FnMut(AuthorityRole, &PublicKey, &DisjointRoleKeys) -> Result<RoleSigner, CliError>
    {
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
            Ok(RoleSigner::new(
                role,
                Arc::new(Keypair::from_seed(&[seed; 32])),
            ))
        }
    }

    /// Independent test authorities, one key per purpose.
    pub(crate) fn authorities() -> MercuryAuthorities {
        let seeds = [CAPABILITY, SUBJECT, RECEIPT, CHECKPOINT];
        MercuryAuthorities::assemble(registration(seeds), custody(seeds)).expect("test authorities")
    }

    #[test]
    fn one_key_for_two_purposes_or_a_substituted_seed_refuses() {
        let good = [CAPABILITY, SUBJECT, RECEIPT, CHECKPOINT];
        for shared in [
            [RECEIPT, SUBJECT, RECEIPT, CHECKPOINT],
            [CAPABILITY, SUBJECT, CHECKPOINT, CHECKPOINT],
            [CAPABILITY, RECEIPT, RECEIPT, CHECKPOINT],
        ] {
            assert!(MercuryAuthorities::assemble(registration(shared), custody(shared)).is_err());
        }
        let swapped = [CAPABILITY, SUBJECT, CHECKPOINT, RECEIPT];
        assert!(MercuryAuthorities::assemble(registration(good), custody(swapped)).is_err());
    }

    #[test]
    fn trust_file_needs_checkpoint_pins_and_refuses_unenforced_members() {
        let mut trust = authorities().verifier_trust();
        assert!(MercuryPins::from_trust(&trust).is_ok());
        trust.kernels[0].checkpoint = None;
        assert!(MercuryPins::from_trust(&trust).is_err());
        let mut trust = authorities().verifier_trust();
        trust.root_policy_keys.push(pin(SUBJECT));
        assert!(MercuryPins::from_trust(&trust).is_err());
        let mut trust = authorities().verifier_trust();
        trust.kernels[0].checkpoint = Some(pin(RECEIPT));
        assert!(
            MercuryPins::from_trust(&trust).is_err(),
            "one key cannot pin both Receipt and Checkpoint"
        );
    }
}
