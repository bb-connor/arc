use super::{wire, Digest32, CHIO_QUORUM_AUTHORIZATION_SCHEMA};
use chio_core_types::canonical::CanonicalBytes;
use chio_core_types::crypto::SigningWrapper;
use serde::{Deserialize, Serialize};

use super::action::QuorumActionPreimageV1;
use super::registry::quorum_registration;

pub const CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA: &str = "chio.quorum.authorization-body.v1";
const CHIO_QUORUM_AUTHORIZATION_ID_PREFIX: &[u8] = b"chio.quorum.authorization.id.v1\0";
const IJSON_MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub enum QuorumAuthorizationDomain {
    #[serde(rename = "chio.quorum.settle-commitment.v1")]
    SettleCommitment,
    #[serde(rename = "chio.quorum.clearing-round-finalize.v1")]
    ClearingRoundFinalize,
    #[serde(rename = "chio.quorum.channel-close.v1")]
    ChannelClose,
    #[serde(rename = "chio.quorum.pouncer-revoke-credential.v1")]
    PouncerRevokeCredential,
    #[serde(rename = "chio.quorum.governance-case-enforce-sanction.v1")]
    GovernanceCaseEnforceSanction,
    #[serde(rename = "chio.quorum.credentials-passport-revoke.v1")]
    CredentialsPassportRevoke,
    #[serde(rename = "chio.quorum.roster-rotate.v1")]
    RosterRotate,
}

impl QuorumAuthorizationDomain {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SettleCommitment => "chio.quorum.settle-commitment.v1",
            Self::ClearingRoundFinalize => "chio.quorum.clearing-round-finalize.v1",
            Self::ChannelClose => "chio.quorum.channel-close.v1",
            Self::PouncerRevokeCredential => "chio.quorum.pouncer-revoke-credential.v1",
            Self::GovernanceCaseEnforceSanction => {
                "chio.quorum.governance-case-enforce-sanction.v1"
            }
            Self::CredentialsPassportRevoke => "chio.quorum.credentials-passport-revoke.v1",
            Self::RosterRotate => "chio.quorum.roster-rotate.v1",
        }
    }
}

impl TryFrom<String> for QuorumAuthorizationDomain {
    type Error = QuorumAuthorizationError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        super::registered_quorum_actions()
            .iter()
            .map(|row| row.domain)
            .find(|domain| domain.as_str() == value)
            .ok_or(QuorumAuthorizationError::ContractMismatch(
                "unregistered domain",
            ))
    }
}

impl Ord for QuorumAuthorizationDomain {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}
impl PartialOrd for QuorumAuthorizationDomain {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum QuorumAuthorizationError {
    #[error("unsupported quorum authorization schema {0:?}")]
    UnsupportedSchema(String),
    #[error("invalid quorum authorization field {field}: {detail}")]
    InvalidField {
        field: &'static str,
        detail: &'static str,
    },
    #[error("quorum authorization contract mismatch: {0}")]
    ContractMismatch(&'static str),
    #[error("quorum authorization id does not match its canonical body")]
    AuthorizationIdMismatch,
    #[error("quorum action digest does not match its canonical preimage")]
    ActionDigestMismatch,
    #[error("quorum canonical JSON failed: {0}")]
    Canonical(String),
}

wire_record! { QuorumAuthorizationBodyV1 {
    schema: String,
    authorization_id: Digest32,
    domain: QuorumAuthorizationDomain,
    ladder_action_class: String,
    ladder_contract_digest: Digest32,
    quorum_n: u16,
    quorum_m: u16,
    quorum_scope: String,
    scope_id: String,
    resource_id: String,
    resource_version: u64,
    resource_fence: u64,
    action_digest: Digest32,
    roster_digest: Digest32,
    key_epoch: u64,
    issued_at: u64,
    expires_at: u64,
} => validate }

impl QuorumAuthorizationBodyV1 {
    pub fn recompute_authorization_id(&self) -> Result<Digest32, QuorumAuthorizationError> {
        wire::identity(CHIO_QUORUM_AUTHORIZATION_ID_PREFIX, self, "authorizationId")
    }

    /// The message every member signs: the signing wrapper over this
    /// body's canonical JSON under `chio.quorum.authorization.v1`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, QuorumAuthorizationError> {
        self.validate()?;
        let canonical = CanonicalBytes::from_serializable(self)
            .map_err(|error| QuorumAuthorizationError::Canonical(error.to_string()))?;
        let wrapper = SigningWrapper::new(CHIO_QUORUM_AUTHORIZATION_SCHEMA, &canonical)
            .map_err(|error| QuorumAuthorizationError::Canonical(error.to_string()))?;
        Ok(wrapper.as_bytes().to_vec())
    }

    pub fn validate(&self) -> Result<(), QuorumAuthorizationError> {
        if self.schema != CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA {
            return Err(QuorumAuthorizationError::UnsupportedSchema(
                self.schema.clone(),
            ));
        }
        validate_identifier(&self.ladder_action_class, "ladder_action_class")?;
        validate_identifier(&self.quorum_scope, "quorum_scope")?;
        validate_identifier(&self.scope_id, "scope_id")?;
        validate_identifier(&self.resource_id, "resource_id")?;
        validate_positive_safe_integer(self.resource_version, "resource_version")?;
        validate_positive_safe_integer(self.resource_fence, "resource_fence")?;
        validate_positive_safe_integer(self.key_epoch, "key_epoch")?;
        validate_safe_integer(self.issued_at, "issued_at")?;
        validate_safe_integer(self.expires_at, "expires_at")?;
        if self.issued_at >= self.expires_at {
            return Err(QuorumAuthorizationError::InvalidField {
                field: "expires_at",
                detail: "must be greater than issued_at",
            });
        }

        let registration = quorum_registration(self.domain);
        if self.ladder_action_class != registration.ladder_action_class {
            return Err(QuorumAuthorizationError::ContractMismatch(
                "domain and ladder_action_class",
            ));
        }
        let expected_ladder_digest = registration.ladder_contract_digest()?;
        if self.ladder_contract_digest != expected_ladder_digest {
            return Err(QuorumAuthorizationError::ContractMismatch(
                "ladder_contract_digest",
            ));
        }
        if self.quorum_n != registration.size.threshold()
            || self.quorum_m != registration.size.members()
            || self.quorum_scope != registration.quorum_scope
        {
            return Err(QuorumAuthorizationError::ContractMismatch(
                "registered quorum",
            ));
        }
        if self.recompute_authorization_id()? != self.authorization_id {
            return Err(QuorumAuthorizationError::AuthorizationIdMismatch);
        }
        Ok(())
    }

    pub fn validate_action_preimage(
        &self,
        preimage: &QuorumActionPreimageV1,
    ) -> Result<(), QuorumAuthorizationError> {
        self.validate()?;
        preimage.validate()?;
        if preimage.domain() != self.domain {
            return Err(QuorumAuthorizationError::ContractMismatch(
                "action preimage domain",
            ));
        }
        if preimage.resource_id() != self.resource_id {
            return Err(QuorumAuthorizationError::ContractMismatch(
                "action preimage resource_id",
            ));
        }
        if preimage.resource_version() != self.resource_version {
            return Err(QuorumAuthorizationError::ContractMismatch(
                "action preimage resource_version",
            ));
        }
        if preimage.resource_fence() != self.resource_fence {
            return Err(QuorumAuthorizationError::ContractMismatch(
                "action preimage resource_fence",
            ));
        }
        if preimage.action_digest()? != self.action_digest {
            return Err(QuorumAuthorizationError::ActionDigestMismatch);
        }
        Ok(())
    }
}

pub(super) fn validate_identifier(
    value: &str,
    field: &'static str,
) -> Result<(), QuorumAuthorizationError> {
    if value.is_empty()
        || value.len() > 128
        || value.trim() != value
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(QuorumAuthorizationError::InvalidField {
            field,
            detail: "must contain 1 to 128 bytes of unpadded printable ASCII",
        });
    }
    Ok(())
}

pub(super) fn validate_text(
    value: &str,
    field: &'static str,
) -> Result<(), QuorumAuthorizationError> {
    if value.is_empty()
        || value.trim() != value
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || !byte.is_ascii())
    {
        return Err(QuorumAuthorizationError::InvalidField {
            field,
            detail: "must be non-empty, unpadded ASCII text without controls",
        });
    }
    Ok(())
}

pub(super) fn validate_digest(
    value: &str,
    field: &'static str,
) -> Result<(), QuorumAuthorizationError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(QuorumAuthorizationError::InvalidField {
            field,
            detail: "must be 64 lowercase hexadecimal characters",
        });
    }
    Ok(())
}

pub(super) fn validate_positive_safe_integer(
    value: u64,
    field: &'static str,
) -> Result<(), QuorumAuthorizationError> {
    if value == 0 || value > IJSON_MAX_SAFE_INTEGER {
        return Err(QuorumAuthorizationError::InvalidField {
            field,
            detail: "must be a positive I-JSON safe integer",
        });
    }
    Ok(())
}

pub(super) fn validate_safe_integer(
    value: u64,
    field: &'static str,
) -> Result<(), QuorumAuthorizationError> {
    if value > IJSON_MAX_SAFE_INTEGER {
        return Err(QuorumAuthorizationError::InvalidField {
            field,
            detail: "must be an I-JSON safe integer",
        });
    }
    Ok(())
}

pub(super) fn validate_positive_base_units(
    value: &str,
    field: &'static str,
) -> Result<(), QuorumAuthorizationError> {
    validate_identifier(value, field)?;
    if value == "0" || value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(QuorumAuthorizationError::InvalidField {
            field,
            detail: "must be a canonical positive base-unit integer",
        });
    }
    Ok(())
}

pub(super) fn validate_base_units(
    value: &str,
    field: &'static str,
) -> Result<(), QuorumAuthorizationError> {
    validate_identifier(value, field)?;
    if value.len() > 1 && value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(QuorumAuthorizationError::InvalidField {
            field,
            detail: "must be a canonical base-unit integer",
        });
    }
    Ok(())
}
