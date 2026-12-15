use chio_core::crypto::{AuthorityRole, KeyId, RoleKeyResolver, RoleSigner, Signature};
use chio_core::economic_continuity::EconomicTerminalResultV1;
use chio_core::receipt::body::ChioReceipt;
use chio_core::receipt::receipt_body_ref;
use serde::{Deserialize, Serialize};

use super::signed::{resolve_signer, sign_as_key_id, signer_key_id, verify_resolved};
use super::validation::{validate_digest, validate_positive};
use super::{ChannelError, VerifiedAdmittedChannelReservationV1};

pub const CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA: &str =
    "chio.channel.terminal-outcome-commitment.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChannelTerminalOutcomeCommitmentBodyV1 {
    pub schema: String,
    pub operation_id: String,
    pub reservation_id: String,
    pub reservation_digest: String,
    pub receipt_id: String,
    pub receipt_digest: String,
    pub terminal_result: EconomicTerminalResultV1,
    pub outcome_recorded_at_unix_ms: u64,
    pub terminalized_at_unix_ms: u64,
}

impl ChannelTerminalOutcomeCommitmentBodyV1 {
    pub fn validate(&self) -> Result<(), ChannelError> {
        if self.schema != CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA {
            return Err(ChannelError::InvalidField(
                "channel_terminal_outcome_schema",
            ));
        }
        validate_digest("channel_terminal_outcome_operation_id", &self.operation_id)?;
        validate_digest(
            "channel_terminal_outcome_reservation_id",
            &self.reservation_id,
        )?;
        validate_digest(
            "channel_terminal_outcome_reservation_digest",
            &self.reservation_digest,
        )?;
        super::validation::validate_text("channel_terminal_outcome_receipt_id", &self.receipt_id)?;
        validate_digest(
            "channel_terminal_outcome_receipt_digest",
            &self.receipt_digest,
        )?;
        self.terminal_result
            .validate()
            .map_err(|_| ChannelError::AuthorityVerification)?;
        validate_positive(
            "channel_terminal_outcome_recorded_at",
            self.outcome_recorded_at_unix_ms,
        )?;
        validate_positive(
            "channel_terminal_outcome_terminalized_at",
            self.terminalized_at_unix_ms,
        )?;
        if self.outcome_recorded_at_unix_ms > self.terminalized_at_unix_ms {
            return Err(ChannelError::AuthorityVerification);
        }
        Ok(())
    }

}

/// The signed bytes: the kernel's `KeyId` bound to the body.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TerminalOutcomeSigningPayloadV1<'a> {
    signer: KeyId,
    body: &'a ChannelTerminalOutcomeCommitmentBodyV1,
}

/// The kernel signs the commitment under the Receipt role. The key comes
/// from the verifier's role resolver, never from the artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedChannelTerminalOutcomeCommitmentV1 {
    pub body: ChannelTerminalOutcomeCommitmentBodyV1,
    pub signer: KeyId,
    pub kernel_signature: Signature,
}

impl SignedChannelTerminalOutcomeCommitmentV1 {
    /// Sign `body` with the kernel's Receipt-role signer.
    pub fn sign(
        body: ChannelTerminalOutcomeCommitmentBodyV1,
        kernel: &RoleSigner,
    ) -> Result<Self, ChannelError> {
        body.validate()?;
        let signer = signer_key_id(kernel)?;
        let kernel_signature = sign_as_key_id(
            CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA,
            &TerminalOutcomeSigningPayloadV1 {
                signer,
                body: &body,
            },
            signer,
            kernel,
        )?;
        Ok(Self {
            body,
            signer,
            kernel_signature,
        })
    }

    fn verify_signature(&self, keys: &dyn RoleKeyResolver) -> Result<(), ChannelError> {
        self.body.validate()?;
        verify_resolved(
            CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA,
            AuthorityRole::Receipt,
            &self.signer,
            &TerminalOutcomeSigningPayloadV1 {
                signer: self.signer,
                body: &self.body,
            },
            &self.kernel_signature,
            keys,
        )
    }

    #[cfg(test)]
    pub(crate) fn sign_for_test(
        reservation: &VerifiedAdmittedChannelReservationV1,
        receipt: &ChioReceipt,
        terminal_result: EconomicTerminalResultV1,
        outcome_recorded_at_unix_ms: u64,
        terminalized_at_unix_ms: u64,
        kernel: &RoleSigner,
    ) -> Result<Self, ChannelError> {
        let artifact = reservation.artifact();
        let body = ChannelTerminalOutcomeCommitmentBodyV1 {
            schema: CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA.to_owned(),
            operation_id: artifact.body.operation_id.clone(),
            reservation_id: artifact.body.reservation_id.clone(),
            reservation_digest: artifact.digest()?,
            receipt_id: receipt.id.clone(),
            receipt_digest: receipt_digest(receipt)?,
            terminal_result,
            outcome_recorded_at_unix_ms,
            terminalized_at_unix_ms,
        };
        Self::sign(body, kernel)
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedChannelTerminalOutcomeCommitmentV1 {
    artifact: SignedChannelTerminalOutcomeCommitmentV1,
}

impl VerifiedChannelTerminalOutcomeCommitmentV1 {
    #[must_use]
    pub const fn artifact(&self) -> &SignedChannelTerminalOutcomeCommitmentV1 {
        &self.artifact
    }

    #[must_use]
    pub const fn terminal_result(&self) -> &EconomicTerminalResultV1 {
        &self.artifact.body.terminal_result
    }

    #[must_use]
    pub const fn outcome_recorded_at_unix_ms(&self) -> u64 {
        self.artifact.body.outcome_recorded_at_unix_ms
    }

    #[must_use]
    pub const fn terminalized_at_unix_ms(&self) -> u64 {
        self.artifact.body.terminalized_at_unix_ms
    }
}

/// Verify the commitment and its receipt against the pinned kernel `KeyId`,
/// resolved under the Receipt role.
pub fn verify_channel_terminal_outcome_commitment(
    artifact: &SignedChannelTerminalOutcomeCommitmentV1,
    trusted_kernel_key_id: &KeyId,
    reservation: &VerifiedAdmittedChannelReservationV1,
    receipt: &ChioReceipt,
    keys: &dyn RoleKeyResolver,
) -> Result<VerifiedChannelTerminalOutcomeCommitmentV1, ChannelError> {
    if &artifact.signer != trusted_kernel_key_id {
        return Err(ChannelError::AuthorityVerification);
    }
    artifact.verify_signature(keys)?;
    let kernel_key = resolve_signer(AuthorityRole::Receipt, trusted_kernel_key_id, keys)?;
    let reservation = reservation.artifact();
    if &receipt.signer != trusted_kernel_key_id
        || !receipt
            .verify_signature(&kernel_key)
            .map_err(|_| ChannelError::AuthorityVerification)?
        || artifact.body.operation_id != reservation.body.operation_id
        || artifact.body.reservation_id != reservation.body.reservation_id
        || artifact.body.reservation_digest != reservation.digest()?
        || artifact.body.receipt_id != receipt.id
        || artifact.body.receipt_digest != receipt_digest(receipt)?
        || receipt.timestamp != artifact.body.terminalized_at_unix_ms / 1_000
    {
        return Err(ChannelError::AuthorityVerification);
    }
    Ok(VerifiedChannelTerminalOutcomeCommitmentV1 {
        artifact: artifact.clone(),
    })
}

/// The receipt body reference the kernel commits to: it names the signed
/// receipt body, so a re-signed receipt with the same body keeps its digest.
pub(super) fn receipt_digest(receipt: &ChioReceipt) -> Result<String, ChannelError> {
    receipt_body_ref(receipt)
        .map(|body_ref| body_ref.to_hex())
        .map_err(|error| ChannelError::Canonicalization(error.to_string()))
}
