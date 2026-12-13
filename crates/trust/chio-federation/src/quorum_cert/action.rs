use super::{wire, Digest32};
use chio_core_types::capability::scope::MonetaryAmount;
use serde::{Deserialize, Serialize};

use super::registry::quorum_registration;
use super::types::{
    validate_base_units, validate_digest, validate_identifier, validate_positive_base_units,
    validate_positive_safe_integer, validate_safe_integer, validate_text,
    QuorumAuthorizationDomain, QuorumAuthorizationError,
};

pub const CHIO_QUORUM_SETTLE_COMMITMENT_ACTION_SCHEMA: &str =
    "chio.quorum.action.settle-commitment.v1";
pub const CHIO_QUORUM_CLEARING_ROUND_FINALIZE_ACTION_SCHEMA: &str =
    "chio.quorum.action.clearing-round-finalize.v1";
pub const CHIO_QUORUM_CHANNEL_CLOSE_ACTION_SCHEMA: &str = "chio.quorum.action.channel-close.v1";
pub const CHIO_QUORUM_POUNCER_REVOKE_CREDENTIAL_ACTION_SCHEMA: &str =
    "chio.quorum.action.pouncer-revoke-credential.v1";
pub const CHIO_QUORUM_GOVERNANCE_CASE_ENFORCE_SANCTION_ACTION_SCHEMA: &str =
    "chio.quorum.action.governance-case-enforce-sanction.v1";
pub const CHIO_QUORUM_CREDENTIALS_PASSPORT_REVOKE_ACTION_SCHEMA: &str =
    "chio.quorum.action.credentials-passport-revoke.v1";
pub const CHIO_QUORUM_ROSTER_ROTATE_ACTION_SCHEMA: &str = "chio.quorum.action.roster-rotate.v1";

wire_record! { QuorumSettleCommitmentActionV1 {
    schema: String,
    settlement_body_digest: String,
    payer_id: String,
    payee_id: String,
    amount_base_units: String,
    asset_id: String,
    operation_id: String,
    rail_idempotency_key: String,
    resource_version: u64,
    resource_fence: u64,
} }

wire_record! { QuorumClearingRoundFinalizeActionV1 {
    schema: String,
    round_finalization_body_digest: String,
    output_manifest_root: String,
    acceptance_root: String,
    round_id: String,
    resource_version: u64,
    resource_fence: u64,
} }

wire_record! { QuorumChannelCloseActionV1 {
    schema: String,
    close_body_digest: String,
    effective_close_digest: String,
    channel_id: String,
    final_state_digest: String,
    final_state_sequence: u64,
    final_cumulative_owed: MonetaryAmount,
    channel_state_version: u64,
    escrow_reservation_version: u64,
    token_base_unit_release: String,
    publisher_fence: u64,
    lifecycle_fence: u64,
} }

wire_record! { QuorumPouncerRevokeCredentialActionV1 {
    schema: String,
    credential_body_digest: String,
    credential_id: String,
    issuer_id: String,
    subject_id: String,
    registry_epoch: u64,
    anchor_epoch: u64,
    reason: String,
    evidence_root: String,
    resource_version: u64,
    resource_fence: u64,
} }

wire_record! { QuorumGovernanceCaseEnforceSanctionActionV1 {
    schema: String,
    case_body_digest: String,
    case_id: String,
    subject_operator_id: String,
    sanction_body_digest: String,
    evidence_root: String,
    enforcement_target: String,
    resource_version: u64,
    resource_fence: u64,
} }

wire_record! { QuorumCredentialsPassportRevokeActionV1 {
    schema: String,
    passport_body_digest: String,
    passport_id: String,
    issuer_id: String,
    subject_id: String,
    revocation_generation: u64,
    reason: String,
    evidence_root: String,
    resource_version: u64,
    resource_fence: u64,
} }

wire_record! { QuorumRosterRotateActionV1 {
    schema: String,
    predecessor_roster_digest: String,
    new_roster_digest: String,
    scope_id: String,
    current_key_epoch: u64,
    new_key_epoch: u64,
    current_checkpoint_sequence: u64,
    current_checkpoint_digest: String,
    activation_fence: u64,
    old_session_burn_root: String,
} }

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "domain", content = "action", deny_unknown_fields)]
pub enum QuorumActionPreimageV1 {
    #[serde(rename = "chio.quorum.settle-commitment.v1")]
    SettleCommitment(QuorumSettleCommitmentActionV1),
    #[serde(rename = "chio.quorum.clearing-round-finalize.v1")]
    ClearingRoundFinalize(QuorumClearingRoundFinalizeActionV1),
    #[serde(rename = "chio.quorum.channel-close.v1")]
    ChannelClose(QuorumChannelCloseActionV1),
    #[serde(rename = "chio.quorum.pouncer-revoke-credential.v1")]
    PouncerRevokeCredential(QuorumPouncerRevokeCredentialActionV1),
    #[serde(rename = "chio.quorum.governance-case-enforce-sanction.v1")]
    GovernanceCaseEnforceSanction(QuorumGovernanceCaseEnforceSanctionActionV1),
    #[serde(rename = "chio.quorum.credentials-passport-revoke.v1")]
    CredentialsPassportRevoke(QuorumCredentialsPassportRevokeActionV1),
    #[serde(rename = "chio.quorum.roster-rotate.v1")]
    RosterRotate(QuorumRosterRotateActionV1),
}

impl<'de> Deserialize<'de> for QuorumActionPreimageV1 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "domain", content = "action", deny_unknown_fields)]
        enum Wire {
            #[serde(rename = "chio.quorum.settle-commitment.v1")]
            SettleCommitment(QuorumSettleCommitmentActionV1),
            #[serde(rename = "chio.quorum.clearing-round-finalize.v1")]
            ClearingRoundFinalize(QuorumClearingRoundFinalizeActionV1),
            #[serde(rename = "chio.quorum.channel-close.v1")]
            ChannelClose(QuorumChannelCloseActionV1),
            #[serde(rename = "chio.quorum.pouncer-revoke-credential.v1")]
            PouncerRevokeCredential(QuorumPouncerRevokeCredentialActionV1),
            #[serde(rename = "chio.quorum.governance-case-enforce-sanction.v1")]
            GovernanceCaseEnforceSanction(QuorumGovernanceCaseEnforceSanctionActionV1),
            #[serde(rename = "chio.quorum.credentials-passport-revoke.v1")]
            CredentialsPassportRevoke(QuorumCredentialsPassportRevokeActionV1),
            #[serde(rename = "chio.quorum.roster-rotate.v1")]
            RosterRotate(QuorumRosterRotateActionV1),
        }

        let chio_core_types::canonical::JsonObject(action) =
            chio_core_types::canonical::JsonObject::<Wire>::deserialize(d)?;
        let action = match action {
            Wire::SettleCommitment(a) => Self::SettleCommitment(a),
            Wire::ClearingRoundFinalize(a) => Self::ClearingRoundFinalize(a),
            Wire::ChannelClose(a) => Self::ChannelClose(a),
            Wire::PouncerRevokeCredential(a) => Self::PouncerRevokeCredential(a),
            Wire::GovernanceCaseEnforceSanction(a) => Self::GovernanceCaseEnforceSanction(a),
            Wire::CredentialsPassportRevoke(a) => Self::CredentialsPassportRevoke(a),
            Wire::RosterRotate(a) => Self::RosterRotate(a),
        };
        action.validate().map_err(serde::de::Error::custom)?;
        Ok(action)
    }
}
impl QuorumActionPreimageV1 {
    #[must_use]
    pub const fn domain(&self) -> QuorumAuthorizationDomain {
        match self {
            Self::SettleCommitment(_) => QuorumAuthorizationDomain::SettleCommitment,
            Self::ClearingRoundFinalize(_) => QuorumAuthorizationDomain::ClearingRoundFinalize,
            Self::ChannelClose(_) => QuorumAuthorizationDomain::ChannelClose,
            Self::PouncerRevokeCredential(_) => QuorumAuthorizationDomain::PouncerRevokeCredential,
            Self::GovernanceCaseEnforceSanction(_) => {
                QuorumAuthorizationDomain::GovernanceCaseEnforceSanction
            }
            Self::CredentialsPassportRevoke(_) => {
                QuorumAuthorizationDomain::CredentialsPassportRevoke
            }
            Self::RosterRotate(_) => QuorumAuthorizationDomain::RosterRotate,
        }
    }

    #[must_use]
    pub fn resource_id(&self) -> &str {
        match self {
            Self::SettleCommitment(action) => &action.operation_id,
            Self::ClearingRoundFinalize(action) => &action.round_id,
            Self::ChannelClose(action) => &action.channel_id,
            Self::PouncerRevokeCredential(action) => &action.credential_id,
            Self::GovernanceCaseEnforceSanction(action) => &action.case_id,
            Self::CredentialsPassportRevoke(action) => &action.passport_id,
            Self::RosterRotate(action) => &action.scope_id,
        }
    }

    #[must_use]
    pub const fn resource_version(&self) -> u64 {
        match self {
            Self::SettleCommitment(action) => action.resource_version,
            Self::ClearingRoundFinalize(action) => action.resource_version,
            Self::ChannelClose(action) => action.channel_state_version,
            Self::PouncerRevokeCredential(action) => action.resource_version,
            Self::GovernanceCaseEnforceSanction(action) => action.resource_version,
            Self::CredentialsPassportRevoke(action) => action.resource_version,
            Self::RosterRotate(action) => action.current_key_epoch,
        }
    }

    #[must_use]
    pub const fn resource_fence(&self) -> u64 {
        match self {
            Self::SettleCommitment(action) => action.resource_fence,
            Self::ClearingRoundFinalize(action) => action.resource_fence,
            Self::ChannelClose(action) => action.lifecycle_fence,
            Self::PouncerRevokeCredential(action) => action.resource_fence,
            Self::GovernanceCaseEnforceSanction(action) => action.resource_fence,
            Self::CredentialsPassportRevoke(action) => action.resource_fence,
            Self::RosterRotate(action) => action.activation_fence,
        }
    }

    pub fn action_digest(&self) -> Result<Digest32, QuorumAuthorizationError> {
        self.validate()?;
        Ok(Digest32::hash(&wire::canonical(self)?))
    }

    pub fn validate(&self) -> Result<(), QuorumAuthorizationError> {
        let registration = quorum_registration(self.domain());
        if self.schema() != registration.action_preimage_schema {
            return Err(QuorumAuthorizationError::UnsupportedSchema(
                self.schema().to_string(),
            ));
        }
        match self {
            Self::SettleCommitment(action) => validate_settlement(action),
            Self::ClearingRoundFinalize(action) => validate_clearing(action),
            Self::ChannelClose(action) => validate_channel_close(action),
            Self::PouncerRevokeCredential(action) => validate_credential_revocation(action),
            Self::GovernanceCaseEnforceSanction(action) => validate_sanction(action),
            Self::CredentialsPassportRevoke(action) => validate_passport_revocation(action),
            Self::RosterRotate(action) => validate_roster_rotation(action),
        }
    }

    fn schema(&self) -> &str {
        match self {
            Self::SettleCommitment(action) => &action.schema,
            Self::ClearingRoundFinalize(action) => &action.schema,
            Self::ChannelClose(action) => &action.schema,
            Self::PouncerRevokeCredential(action) => &action.schema,
            Self::GovernanceCaseEnforceSanction(action) => &action.schema,
            Self::CredentialsPassportRevoke(action) => &action.schema,
            Self::RosterRotate(action) => &action.schema,
        }
    }
}

fn validate_settlement(
    action: &QuorumSettleCommitmentActionV1,
) -> Result<(), QuorumAuthorizationError> {
    validate_digest(&action.settlement_body_digest, "settlement_body_digest")?;
    validate_identifier(&action.payer_id, "payer_id")?;
    validate_identifier(&action.payee_id, "payee_id")?;
    if action.payer_id == action.payee_id {
        return Err(QuorumAuthorizationError::InvalidField {
            field: "payee_id",
            detail: "must differ from payer_id",
        });
    }
    validate_positive_base_units(&action.amount_base_units, "amount_base_units")?;
    validate_identifier(&action.asset_id, "asset_id")?;
    validate_identifier(&action.operation_id, "operation_id")?;
    validate_identifier(&action.rail_idempotency_key, "rail_idempotency_key")?;
    validate_positive_safe_integer(action.resource_version, "resource_version")?;
    validate_positive_safe_integer(action.resource_fence, "resource_fence")
}

fn validate_clearing(
    action: &QuorumClearingRoundFinalizeActionV1,
) -> Result<(), QuorumAuthorizationError> {
    validate_digest(
        &action.round_finalization_body_digest,
        "round_finalization_body_digest",
    )?;
    validate_digest(&action.output_manifest_root, "output_manifest_root")?;
    validate_digest(&action.acceptance_root, "acceptance_root")?;
    validate_identifier(&action.round_id, "round_id")?;
    validate_positive_safe_integer(action.resource_version, "resource_version")?;
    validate_positive_safe_integer(action.resource_fence, "resource_fence")
}

fn validate_channel_close(
    action: &QuorumChannelCloseActionV1,
) -> Result<(), QuorumAuthorizationError> {
    validate_digest(&action.close_body_digest, "close_body_digest")?;
    validate_digest(&action.effective_close_digest, "effective_close_digest")?;
    validate_identifier(&action.channel_id, "channel_id")?;
    validate_digest(&action.final_state_digest, "final_state_digest")?;
    validate_safe_integer(action.final_state_sequence, "final_state_sequence")?;
    validate_safe_integer(action.final_cumulative_owed.units, "final_cumulative_owed")?;
    if action.final_cumulative_owed.currency.len() != 3
        || !action
            .final_cumulative_owed
            .currency
            .bytes()
            .all(|byte| byte.is_ascii_uppercase())
    {
        return Err(QuorumAuthorizationError::InvalidField {
            field: "final_cumulative_owed",
            detail: "currency must be a 3-letter uppercase code",
        });
    }
    validate_positive_safe_integer(action.channel_state_version, "channel_state_version")?;
    validate_positive_safe_integer(
        action.escrow_reservation_version,
        "escrow_reservation_version",
    )?;
    validate_base_units(&action.token_base_unit_release, "token_base_unit_release")?;
    validate_positive_safe_integer(action.publisher_fence, "publisher_fence")?;
    validate_positive_safe_integer(action.lifecycle_fence, "lifecycle_fence")
}

fn validate_credential_revocation(
    action: &QuorumPouncerRevokeCredentialActionV1,
) -> Result<(), QuorumAuthorizationError> {
    validate_digest(&action.credential_body_digest, "credential_body_digest")?;
    validate_identifier(&action.credential_id, "credential_id")?;
    validate_identifier(&action.issuer_id, "issuer_id")?;
    validate_identifier(&action.subject_id, "subject_id")?;
    validate_positive_safe_integer(action.registry_epoch, "registry_epoch")?;
    validate_positive_safe_integer(action.anchor_epoch, "anchor_epoch")?;
    validate_text(&action.reason, "reason")?;
    validate_digest(&action.evidence_root, "evidence_root")?;
    validate_positive_safe_integer(action.resource_version, "resource_version")?;
    validate_positive_safe_integer(action.resource_fence, "resource_fence")
}

fn validate_sanction(
    action: &QuorumGovernanceCaseEnforceSanctionActionV1,
) -> Result<(), QuorumAuthorizationError> {
    validate_digest(&action.case_body_digest, "case_body_digest")?;
    validate_identifier(&action.case_id, "case_id")?;
    validate_identifier(&action.subject_operator_id, "subject_operator_id")?;
    validate_digest(&action.sanction_body_digest, "sanction_body_digest")?;
    validate_digest(&action.evidence_root, "evidence_root")?;
    validate_identifier(&action.enforcement_target, "enforcement_target")?;
    validate_positive_safe_integer(action.resource_version, "resource_version")?;
    validate_positive_safe_integer(action.resource_fence, "resource_fence")
}

fn validate_passport_revocation(
    action: &QuorumCredentialsPassportRevokeActionV1,
) -> Result<(), QuorumAuthorizationError> {
    validate_digest(&action.passport_body_digest, "passport_body_digest")?;
    validate_identifier(&action.passport_id, "passport_id")?;
    validate_identifier(&action.issuer_id, "issuer_id")?;
    validate_identifier(&action.subject_id, "subject_id")?;
    validate_positive_safe_integer(action.revocation_generation, "revocation_generation")?;
    validate_text(&action.reason, "reason")?;
    validate_digest(&action.evidence_root, "evidence_root")?;
    validate_positive_safe_integer(action.resource_version, "resource_version")?;
    validate_positive_safe_integer(action.resource_fence, "resource_fence")
}

fn validate_roster_rotation(
    action: &QuorumRosterRotateActionV1,
) -> Result<(), QuorumAuthorizationError> {
    validate_digest(
        &action.predecessor_roster_digest,
        "predecessor_roster_digest",
    )?;
    validate_digest(&action.new_roster_digest, "new_roster_digest")?;
    if action.predecessor_roster_digest == action.new_roster_digest {
        return Err(QuorumAuthorizationError::InvalidField {
            field: "new_roster_digest",
            detail: "must differ from predecessor_roster_digest",
        });
    }
    validate_identifier(&action.scope_id, "scope_id")?;
    validate_positive_safe_integer(action.current_key_epoch, "current_key_epoch")?;
    validate_positive_safe_integer(action.new_key_epoch, "new_key_epoch")?;
    if action.current_key_epoch.checked_add(1) != Some(action.new_key_epoch) {
        return Err(QuorumAuthorizationError::InvalidField {
            field: "new_key_epoch",
            detail: "must be current_key_epoch plus one",
        });
    }
    validate_positive_safe_integer(
        action.current_checkpoint_sequence,
        "current_checkpoint_sequence",
    )?;
    validate_digest(
        &action.current_checkpoint_digest,
        "current_checkpoint_digest",
    )?;
    validate_positive_safe_integer(action.activation_fence, "activation_fence")?;
    validate_digest(&action.old_session_burn_root, "old_session_burn_root")
}
