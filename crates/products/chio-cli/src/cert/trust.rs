//! Independently pinned keys for a certificate session read.
//!
//! The operator pins three disjoint role sets: Receipt signers, receipt-log
//! Checkpoint signers and Capability issuers. Each flag takes repeated
//! canonical `pk1.` values through one parser. A key pinned for two roles,
//! or twice for one role, is refused before any file is read.

use crate::CliError;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};

/// The one parser for trusted `pk1.` key flags. An empty value is refused.
pub(crate) fn parse_trusted_pk1(value: &str) -> Result<PublicKey, String> {
    if value.is_empty() {
        return Err("a trusted key flag must not be empty".to_string());
    }
    PublicKey::from_text(value)
        .map_err(|error| format!("expected a canonical pk1. public key: {error}"))
}

/// Receipt and certificate signer keys for `chio cert verify`.
#[derive(clap::Args, Clone)]
pub(crate) struct CertificateReceiptKeys {
    /// Canonical pk1. Receipt public key trusted for the certificate and its
    /// session receipts. Repeat for each signer.
    #[arg(
        long = "trusted-receipt-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1,
        required = true
    )]
    pub(crate) receipt: Vec<PublicKey>,
}

/// Checkpoint keys trusted for the receipt log: the one
/// `--trusted-checkpoint-key` definition.
#[derive(clap::Args, Clone, Default)]
pub(crate) struct CheckpointKeys {
    /// Canonical pk1. Checkpoint public key trusted for the receipt log.
    /// Repeat for each signer.
    #[arg(
        long = "trusted-checkpoint-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) checkpoint: Vec<PublicKey>,
}

/// Checkpoint and Capability keys for an authenticated session read.
#[derive(clap::Args, Clone)]
pub(crate) struct CertificateSessionKeys {
    /// Checkpoint keys. Required to read a retained session.
    #[command(flatten)]
    pub(crate) checkpoints: CheckpointKeys,

    /// Canonical pk1. Capability issuer public key trusted for capability
    /// lineage the session read consults. Repeat for each issuer. Without
    /// one, a read that consults lineage is refused.
    #[arg(
        long = "trusted-capability-key",
        value_name = "PK1_PUBLIC_KEY",
        value_parser = parse_trusted_pk1
    )]
    pub(crate) capability: Vec<PublicKey>,
}

/// The validated, disjoint role sets for one certificate command.
pub(crate) struct CertificateTrust {
    receipt: Vec<PublicKey>,
    checkpoint: Vec<PublicKey>,
    has_checkpoint_keys: bool,
    has_capability_keys: bool,
    roles: DisjointRoleKeys,
}

impl CertificateTrust {
    /// Validate the three sets as one disjoint enrolment.
    pub(crate) fn new(
        receipt: &[PublicKey],
        session: &CertificateSessionKeys,
    ) -> Result<Self, CliError> {
        if receipt.is_empty() {
            return Err(CliError::policy_error("supply --trusted-receipt-key"));
        }
        let pins = receipt
            .iter()
            .map(|key| (AuthorityRole::Receipt, key.clone()))
            .chain(
                session
                    .checkpoints
                    .checkpoint
                    .iter()
                    .map(|key| (AuthorityRole::Checkpoint, key.clone())),
            )
            .chain(
                session
                    .capability
                    .iter()
                    .map(|key| (AuthorityRole::Capability, key.clone())),
            );
        let roles = DisjointRoleKeys::from_pins(pins).map_err(|_| {
            CliError::policy_error(
                "a trusted key is repeated or pinned for more than one of --trusted-receipt-key, --trusted-checkpoint-key and --trusted-capability-key",
            )
        })?;
        Ok(Self {
            receipt: receipt.to_vec(),
            checkpoint: session.checkpoints.checkpoint.clone(),
            has_checkpoint_keys: !session.checkpoints.checkpoint.is_empty(),
            has_capability_keys: !session.capability.is_empty(),
            roles,
        })
    }

    /// The pinned Receipt keys.
    pub(crate) fn receipt_keys(&self) -> &[PublicKey] {
        &self.receipt
    }

    /// The pinned Checkpoint keys as a key set, `None` when none is pinned.
    pub(super) fn checkpoint_key_set(&self) -> Result<Option<chio_core::crypto::KeySet>, CliError> {
        if self.checkpoint.is_empty() {
            return Ok(None);
        }
        chio_core::crypto::KeySet::from_untrusted_keys(self.checkpoint.iter().cloned())
            .map(Some)
            .map_err(|error| CliError::policy_error(error.to_string()))
    }

    /// The pinned roles, resolved by role for Checkpoint and Capability.
    pub(super) fn roles(&self) -> &DisjointRoleKeys {
        &self.roles
    }

    /// Whether any Capability issuer key is pinned. Without one, a session
    /// read that consults capability lineage fails closed.
    pub(super) fn has_capability_keys(&self) -> bool {
        self.has_capability_keys
    }

    /// The Receipt selection for one store read. Refuses unless
    /// Checkpoint keys are pinned.
    pub(super) fn session_receipt_trust(&self) -> Result<ReceiptTrustSource, CliError> {
        if !self.has_checkpoint_keys {
            return Err(CliError::policy_error(
                "reading a retained session requires --trusted-checkpoint-key",
            ));
        }
        let selected = TrustedKernelKeys::new(self.receipt.iter().cloned(), &self.roles)
            .map_err(|error| CliError::policy_error(error.to_string()))?;
        Ok(ReceiptTrustSource::fixed(selected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> PublicKey {
        chio_core::Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn session(checkpoint: &[PublicKey], capability: &[PublicKey]) -> CertificateSessionKeys {
        CertificateSessionKeys {
            checkpoints: CheckpointKeys {
                checkpoint: checkpoint.to_vec(),
            },
            capability: capability.to_vec(),
        }
    }

    #[test]
    fn certificate_trust_refuses_a_key_pinned_for_two_roles() {
        let shared = key(1);
        for (receipt, session) in [
            (vec![shared.clone()], session(&[shared.clone()], &[key(2)])),
            (vec![shared.clone()], session(&[key(2)], &[shared.clone()])),
            (vec![key(2)], session(&[shared.clone()], &[shared.clone()])),
            (
                vec![shared.clone(), shared.clone()],
                session(&[key(2)], &[key(3)]),
            ),
        ] {
            assert!(CertificateTrust::new(&receipt, &session).is_err());
        }
        assert!(CertificateTrust::new(&[key(1)], &session(&[key(2)], &[key(3)])).is_ok());
    }

    #[test]
    fn certificate_trust_refuses_an_empty_receipt_set() {
        assert!(CertificateTrust::new(&[], &session(&[key(2)], &[key(3)])).is_err());
    }

    #[test]
    fn a_session_read_requires_checkpoint_keys() {
        for session in [session(&[], &[key(3)]), session(&[], &[])] {
            let trust = CertificateTrust::new(&[key(1)], &session);
            assert!(trust.is_ok_and(|trust| trust.session_receipt_trust().is_err()));
        }
        let trust = CertificateTrust::new(&[key(1)], &session(&[key(2)], &[]));
        assert!(trust.is_ok_and(|trust| trust.session_receipt_trust().is_ok()));
    }

    #[test]
    fn the_trusted_key_parser_refuses_empty_and_non_pk1_values() {
        assert!(parse_trusted_pk1("").is_err());
        assert!(parse_trusted_pk1("00").is_err());
        assert!(parse_trusted_pk1(&format!(" {}", key(1).to_text())).is_err());
        assert!(parse_trusted_pk1(&key(1).to_text()).is_ok_and(|parsed| parsed == key(1)));
    }
}
