//! Body of the operator-signed Bedrock IAM principals file.
//!
//! The operator signs this body with `chio runtime bedrock-iam-principals
//! sign`; the Bedrock Converse adapter verifies the resulting
//! [`SignedIamPrincipalsConfig`] against its configured trusted signer keys.
//! Both sides use these types, so the signed canonical bytes and the
//! verified canonical bytes come from one definition.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Signing-wrapper schema id of the IAM principals file.
pub const CHIO_BEDROCK_IAM_PRINCIPALS_SCHEMA: &str =
    chio_core::signed_artifact::CHIO_BEDROCK_IAM_PRINCIPALS_V1_SCHEMA;

const SUPPORTED_CONFIG_VERSION: u8 = 1;
const DENY_ACTION: &str = "deny";

/// Signed IAM principal map: ordered ARN patterns to Chio owner labels.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IamPrincipalsConfig {
    /// Schema version. v1 is the only accepted schema.
    pub config_version: u8,
    /// Fail-closed default action. v1 accepts only `deny`.
    pub default_action: String,
    /// Ordered mapping list. First match wins.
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
    /// Optional operator notes. An absent value serializes with no member,
    /// so the signed canonical body carries no `notes` member either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// A body that parsed but breaks a v1 rule.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct IamPrincipalsInvalid(pub String);

impl IamPrincipalsConfig {
    /// Check the v1 rules: version 1, default action `deny`, at least one
    /// mapping, and a non-blank pattern and owner in every mapping.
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

impl chio_core::receipt::lineage::SignedExportPayload for IamPrincipalsConfig {
    const SCHEMA_ID: &'static str = CHIO_BEDROCK_IAM_PRINCIPALS_SCHEMA;
}

/// The signed IAM principals file: body, signer key and signature.
pub type SignedIamPrincipalsConfig =
    chio_core::receipt::lineage::SignedExportEnvelope<IamPrincipalsConfig>;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn valid() -> IamPrincipalsConfig {
        IamPrincipalsConfig {
            config_version: 1,
            default_action: "deny".to_string(),
            mapping: vec![IamPrincipalMapping {
                match_pattern: "arn:aws:iam::123456789012:role/ChioAgentRole".to_string(),
                owner: "team-alpha".to_string(),
                notes: None,
            }],
        }
    }

    #[test]
    fn bedrock_iam_valid_body_passes() {
        assert_eq!(valid().validate(), Ok(()));
    }

    #[test]
    fn bedrock_iam_rejects_unsupported_config_version() {
        let mut config = valid();
        config.config_version = 2;
        let error = config.validate().unwrap_err();
        assert!(error.0.contains("config_version"), "{error}");
    }

    #[test]
    fn bedrock_iam_rejects_non_deny_default_action() {
        let mut config = valid();
        config.default_action = "allow".to_string();
        let error = config.validate().unwrap_err();
        assert!(error.0.contains("default_action"), "{error}");
    }

    #[test]
    fn bedrock_iam_rejects_empty_mapping_list() {
        let mut config = valid();
        config.mapping.clear();
        let error = config.validate().unwrap_err();
        assert!(error.0.contains("at least one mapping"), "{error}");
    }

    #[test]
    fn bedrock_iam_rejects_blank_match_pattern() {
        let mut config = valid();
        config.mapping[0].match_pattern = "  ".to_string();
        let error = config.validate().unwrap_err();
        assert!(error.0.contains("empty match pattern"), "{error}");
    }

    #[test]
    fn bedrock_iam_rejects_blank_owner() {
        let mut config = valid();
        config.mapping[0].owner = String::new();
        let error = config.validate().unwrap_err();
        assert!(error.0.contains("empty owner"), "{error}");
    }

    #[test]
    fn bedrock_iam_missing_mapping_member_is_a_parse_error() {
        let error = serde_json::from_str::<IamPrincipalsConfig>(
            r#"{"config_version":1,"default_action":"deny"}"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("mapping"), "{error}");
    }

    #[test]
    fn bedrock_iam_absent_notes_serializes_without_member() {
        let json = serde_json::to_string(&valid()).unwrap();
        assert!(!json.contains("notes"), "{json}");
    }

    #[test]
    fn bedrock_iam_schema_id_is_registered() {
        assert!(chio_core::registered_wrapper_schema(
            CHIO_BEDROCK_IAM_PRINCIPALS_SCHEMA
        ));
    }
}
