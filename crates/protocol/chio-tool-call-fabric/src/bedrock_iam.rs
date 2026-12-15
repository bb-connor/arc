//! Signed Bedrock IAM principal mapping body.
//!
//! The body lives here so the CLI signs through the same Rust type the
//! Bedrock adapter verifies with, without taking the AWS SDK.

use chio_core::receipt::lineage::{SignedExportEnvelope, SignedExportPayload};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Schema id the signing wrapper binds the IAM principal mapping to.
pub const CHIO_BEDROCK_IAM_PRINCIPALS_SCHEMA: &str = "chio.bedrock.iam-principals.v1";

const SUPPORTED_CONFIG_VERSION: u8 = 1;
const DENY_ACTION: &str = "deny";

/// Signed IAM principal mapping body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IamPrincipalsConfig {
    /// Schema version. v1 is the only accepted schema.
    pub config_version: u8,
    /// Fail-closed default action. v1 accepts only `deny`.
    pub default_action: String,
    /// Ordered mapping list. First match wins. The member is required.
    pub mapping: Vec<IamPrincipalMapping>,
}

/// One ordered IAM ARN mapping entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IamPrincipalMapping {
    /// Exact ARN or `*` wildcard pattern.
    #[serde(rename = "match")]
    pub match_pattern: String,
    /// Chio owner/team label for the matching caller.
    pub owner: String,
    /// Optional operator notes. Absent notes serialise as no member, so the
    /// signed canonical body carries none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// A semantically invalid IAM principal mapping body.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct IamPrincipalsInvalid(pub String);

impl IamPrincipalsConfig {
    /// Check the version, the deny default and every mapping entry.
    pub fn validate(&self) -> Result<(), IamPrincipalsInvalid> {
        if self.config_version != SUPPORTED_CONFIG_VERSION {
            return Err(IamPrincipalsInvalid(format!(
                "config_version must be {SUPPORTED_CONFIG_VERSION}"
            )));
        }
        if self.default_action != DENY_ACTION {
            return Err(IamPrincipalsInvalid(
                "default_action must be \"deny\"".to_string(),
            ));
        }
        if self.mapping.is_empty() {
            return Err(IamPrincipalsInvalid(
                "at least one mapping is required".to_string(),
            ));
        }
        for (index, mapping) in self.mapping.iter().enumerate() {
            if mapping.match_pattern.trim().is_empty() {
                return Err(IamPrincipalsInvalid(format!(
                    "mapping {index} has an empty match pattern"
                )));
            }
            if mapping.owner.trim().is_empty() {
                return Err(IamPrincipalsInvalid(format!(
                    "mapping {index} has an empty owner"
                )));
            }
        }
        Ok(())
    }
}

impl SignedExportPayload for IamPrincipalsConfig {
    const SCHEMA_ID: &'static str = CHIO_BEDROCK_IAM_PRINCIPALS_SCHEMA;
}

/// The IAM principal mapping as signed on disk.
pub type SignedIamPrincipalsConfig = SignedExportEnvelope<IamPrincipalsConfig>;
