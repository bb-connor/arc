//! Receipt authority shared by the native evidence sink and dry-run simulator.

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, PublicKey, RoleSigner, Signer};
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::security::ActiveDefenseReceiptBody;
use chio_core::{canonical_json_bytes, Error};
use chio_kernel::response_simulation_report::ResponseSimulationReport;
use serde::Deserialize;

use super::NativeSecurityReceiptSink;

/// A Receipt-role backend enrolled against an independently supplied public key.
///
/// A backend rotation requires a new enrollment. Historical verification can
/// still use the original pin without consulting the current backend.
pub struct SecurityReceiptAuthority {
    signer: Arc<RoleSigner>,
    pinned: PublicKey,
}

impl SecurityReceiptAuthority {
    /// Enroll a dedicated signer only if its current key matches the trusted pin.
    pub fn new(signer: Arc<RoleSigner>, pinned: PublicKey) -> Result<Self, Error> {
        let authority = Self { signer, pinned };
        authority.check_ready()?;
        Ok(authority)
    }

    /// Return the enrolled Receipt key without querying the backend.
    #[must_use]
    pub fn pinned(&self) -> &PublicKey {
        &self.pinned
    }

    /// Check role and key availability without requesting a signature.
    pub(crate) fn check_ready(&self) -> Result<(), Error> {
        let role = self.signer.role();
        if role != AuthorityRole::Receipt {
            return Err(Error::RoleRefusedSchema { role });
        }
        let current = self.signer.public_key()?;
        if current.id() != self.pinned.id() || current.as_bytes() != self.pinned.as_bytes() {
            return Err(Error::SignerKeyMismatch);
        }
        Ok(())
    }

    /// Only the two subjectless system projections may reach this signer.
    pub(crate) fn sign_system_receipt(&self, body: ChioReceiptBody) -> Result<ChioReceipt, Error> {
        if body.signer != self.pinned.id() {
            return Err(Error::SignerKeyMismatch);
        }
        if body.subject.is_some() || !body.id.is_empty() || body.tool_server != "chio.kernel" {
            return Err(invalid_envelope());
        }

        // Rebuild every field from typed evidence. A matching tool name or
        // metadata tag alone cannot authorize arbitrary content or a decision.
        let metadata = body.metadata.as_ref().ok_or_else(invalid_envelope)?;
        let expected = match (
            metadata.get("active_defense_body"),
            metadata.get("response_simulation_report"),
        ) {
            (Some(value), None) => {
                let evidence =
                    ActiveDefenseReceiptBody::deserialize(value).map_err(|_| invalid_envelope())?;
                NativeSecurityReceiptSink::expected_system_receipt(&evidence, self.pinned.id())
            }
            (None, Some(value)) => {
                let report =
                    ResponseSimulationReport::deserialize(value).map_err(|_| invalid_envelope())?;
                report.receipt_body(self.pinned.clone())
            }
            _ => return Err(invalid_envelope()),
        }
        .map_err(|_| invalid_envelope())?;
        if canonical_json_bytes(&body)? != canonical_json_bytes(&expected)? {
            return Err(invalid_envelope());
        }

        self.check_ready()?;
        let receipt = ChioReceipt::sign(expected, self.signer.as_ref())?;
        if !receipt.verify_signature(&self.pinned)? {
            return Err(Error::SignatureRejected);
        }
        self.check_ready()?;
        Ok(receipt)
    }
}

fn invalid_envelope() -> Error {
    Error::SigningFailed("invalid system receipt envelope".into())
}

#[cfg(test)]
mod tests;
