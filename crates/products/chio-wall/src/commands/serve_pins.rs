//! The one pin source of `chio-wall siem-export`: the same authority
//! registration the export path pins (`--authority-pins`), read by the strict
//! control-plane loader. SIEM ingestion, paging and the receipt-log watchdog
//! verify under these Receipt and Checkpoint pins. Serve has no other pin
//! source and no degraded mode without them.

use std::path::Path;

use chio_control_plane::{CliError, ExportAuthorityRegistration};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};

/// Refusal when serve starts without the authority registration.
pub(crate) const SIEM_EXPORT_REQUIRES_AUTHORITY_REGISTRATION: &str =
    "SIEM_EXPORT_REQUIRES_AUTHORITY_REGISTRATION: chio-wall siem-export requires --authority-pins, the authority registration naming the Receipt and Checkpoint keys it verifies under";

/// Receipt trust and the Checkpoint resolver from one registration.
pub(crate) struct ServePins {
    pub(crate) receipt_trust: ReceiptTrustSource,
    pub(crate) checkpoints: DisjointRoleKeys,
}

impl ServePins {
    /// Load the registration at `path`. A missing flag refuses by name; an
    /// unreadable or malformed registration, or one key registered for two
    /// purposes, refuses through the loader.
    pub(crate) fn load(path: Option<&Path>) -> Result<Self, CliError> {
        let path = path.ok_or_else(|| {
            CliError::cli_other_error(SIEM_EXPORT_REQUIRES_AUTHORITY_REGISTRATION)
        })?;
        Self::from_registration(ExportAuthorityRegistration::load(path)?)
    }

    pub(crate) fn from_registration(
        registration: ExportAuthorityRegistration,
    ) -> Result<Self, CliError> {
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, registration.capability),
            (AuthorityRole::Subject, registration.subject),
            (AuthorityRole::Receipt, registration.receipt.clone()),
            (AuthorityRole::Checkpoint, registration.checkpoint),
        ])?;
        let receipt_trust = ReceiptTrustSource::fixed(
            TrustedKernelKeys::new([registration.receipt], &enrolled)
                .map_err(chio_kernel::ReceiptStoreError::from)?,
        );
        Ok(Self {
            receipt_trust,
            checkpoints: enrolled,
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use crate::commands::authorities::tests::{pin, CAPABILITY, CHECKPOINT, RECEIPT, SUBJECT};
    use chio_core::crypto::RoleKeyResolver;

    pub(crate) fn pins() -> ServePins {
        ServePins::from_registration(ExportAuthorityRegistration {
            capability: pin(CAPABILITY),
            subject: pin(SUBJECT),
            receipt: pin(RECEIPT),
            checkpoint: pin(CHECKPOINT),
        })
        .expect("serve pins")
    }

    #[test]
    fn serve_without_the_registration_refuses_by_name() {
        let error = ServePins::load(None)
            .err()
            .expect("missing registration refuses");
        assert!(error
            .to_string()
            .contains("SIEM_EXPORT_REQUIRES_AUTHORITY_REGISTRATION"));
    }

    #[test]
    fn registration_pins_receipts_and_checkpoints_by_role() {
        let pins = pins();
        let receipts: Vec<_> = pins
            .receipt_trust
            .snapshot()
            .expect("receipt trust")
            .keys()
            .cloned()
            .collect();
        assert_eq!(receipts, vec![pin(RECEIPT)]);
        let checkpoint = pin(CHECKPOINT);
        assert_eq!(
            pins.checkpoints
                .resolve(AuthorityRole::Checkpoint, &checkpoint.id()),
            Some(checkpoint.clone())
        );
        assert_eq!(
            pins.checkpoints
                .resolve(AuthorityRole::Receipt, &checkpoint.id()),
            None
        );
    }

    #[test]
    fn one_key_for_two_purposes_refuses() {
        assert!(ServePins::from_registration(ExportAuthorityRegistration {
            capability: pin(CAPABILITY),
            subject: pin(SUBJECT),
            receipt: pin(RECEIPT),
            checkpoint: pin(RECEIPT),
        })
        .is_err());
    }
}
