//! Decision receipts for HushSpec evaluation.
//!
//! Wraps `evaluate()` with timing, policy hashing, and a structured receipt.

use chio_core::canonical::canonical_json_bytes;
use chio_security_types::clock::{Clock, ClockError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::evaluate::{evaluate, Decision, EvaluationAction, PostureResult};
use crate::models::HushSpec;
use crate::version::HUSHSPEC_VERSION;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionReceipt {
    pub receipt_id: String,
    pub timestamp: String,
    pub hushspec_version: String,
    pub action: ActionSummary,
    pub decision: Decision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub policy: PolicySummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture: Option<PostureResult>,
    pub evaluation_duration_us: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSummary {
    #[serde(rename = "type")]
    pub action_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub content_redacted: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub version: String,
    /// SHA-256 hex digest of the canonical JSON serialization.
    pub content_hash: String,
}

#[derive(Clone, Debug)]
pub struct AuditConfig {
    pub enabled: bool,
    pub redact_content: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            redact_content: true,
        }
    }
}

/// Why a policy has no content hash. Hashing fails closed: a caller never
/// receives a placeholder digest.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyHashError {
    /// The policy did not serialize to RFC 8785 canonical JSON.
    #[error("policy did not canonicalize: {0}")]
    Canonical(String),
    /// The serialized policy carries a number that is not an integer.
    /// Hashed policy fields are integers (`_ppm`, `_millis`, counts), so a
    /// float here means a field escaped the integer encoding.
    #[error("policy field {path} serialized a non-integer number")]
    NonIntegerNumber { path: String },
}

/// Why an audited evaluation produced no receipt.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum AuditError {
    #[error(transparent)]
    Clock(#[from] ClockError),
    #[error(transparent)]
    PolicyHash(#[from] PolicyHashError),
}

/// Wrap `evaluate()` with timing and policy hashing.
pub fn evaluate_audited(
    spec: &HushSpec,
    action: &EvaluationAction,
    config: &AuditConfig,
    clock: &dyn Clock,
) -> Result<DecisionReceipt, AuditError> {
    let start = clock.read()?;
    let millis = i64::try_from(start.unix_millis().get()).map_err(|_| ClockError::Overflow)?;
    let timestamp = chrono::DateTime::from_timestamp_millis(millis)
        .ok_or(ClockError::Overflow)?
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let result = evaluate(spec, action);
    let duration_us = if config.enabled {
        let end = clock.read()?;
        end.unix_millis().duration_since(start.unix_millis())?;
        u64::try_from(
            end.monotonic()
                .duration_since(start.monotonic())?
                .as_micros(),
        )
        .map_err(|_| ClockError::Overflow)?
    } else {
        0
    };

    let policy = if config.enabled {
        build_policy_summary(spec)?
    } else {
        PolicySummary {
            name: spec.name.clone(),
            version: spec.hushspec.clone(),
            content_hash: String::new(),
        }
    };

    let action_summary = ActionSummary {
        action_type: action.action_type.clone(),
        target: action.target.clone(),
        content_redacted: config.redact_content && action.content.is_some(),
    };

    Ok(DecisionReceipt {
        receipt_id: Uuid::new_v4().to_string(),
        timestamp,
        hushspec_version: HUSHSPEC_VERSION.to_string(),
        action: action_summary,
        decision: result.decision,
        matched_rule: result.matched_rule,
        reason: result.reason,
        policy,
        origin_profile: result.origin_profile,
        posture: result.posture,
        evaluation_duration_us: duration_us,
    })
}

fn build_policy_summary(spec: &HushSpec) -> Result<PolicySummary, PolicyHashError> {
    let content_hash = compute_policy_hash(spec)?;
    Ok(PolicySummary {
        name: spec.name.clone(),
        version: spec.hushspec.clone(),
        content_hash,
    })
}

/// SHA-256 hex digest of the policy's RFC 8785 canonical JSON.
///
/// Refuses a policy whose serialized form carries any non-integer number,
/// and any policy that does not canonicalize. There is no fallback digest.
pub fn compute_policy_hash(spec: &HushSpec) -> Result<String, PolicyHashError> {
    let value =
        serde_json::to_value(spec).map_err(|e| PolicyHashError::Canonical(e.to_string()))?;
    refuse_non_integer_numbers(&value, "$")?;
    let bytes =
        canonical_json_bytes(&value).map_err(|e| PolicyHashError::Canonical(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

fn refuse_non_integer_numbers(
    value: &serde_json::Value,
    path: &str,
) -> Result<(), PolicyHashError> {
    match value {
        serde_json::Value::Number(number) if !(number.is_i64() || number.is_u64()) => {
            Err(PolicyHashError::NonIntegerNumber {
                path: path.to_string(),
            })
        }
        serde_json::Value::Array(items) => {
            items.iter().enumerate().try_for_each(|(index, item)| {
                refuse_non_integer_numbers(item, &format!("{path}[{index}]"))
            })
        }
        serde_json::Value::Object(fields) => fields
            .iter()
            .try_for_each(|(key, item)| refuse_non_integer_numbers(item, &format!("{path}.{key}"))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DefaultAction, HushSpec, Rules, ToolAccessRule};

    fn allow_spec() -> HushSpec {
        HushSpec {
            hushspec: "1.0".to_string(),
            name: Some("receipt-tests".to_string()),
            description: None,
            extends: None,
            merge_strategy: None,
            rules: Some(Rules {
                tool_access: Some(ToolAccessRule {
                    dpop_required: None,
                    enabled: true,
                    allow: vec!["mail.send".to_string()],
                    block: Vec::new(),
                    require_confirmation: Vec::new(),
                    default: DefaultAction::Block,
                    max_args_size: None,
                    require_runtime_assurance_tier: None,
                    prefer_runtime_assurance_tier: None,
                    require_workload_identity: None,
                    prefer_workload_identity: None,
                }),
                ..Rules::default()
            }),
            extensions: None,
            metadata: None,
        }
    }

    #[test]
    fn audited_receipts_hash_policies_and_redact_content() {
        let spec = allow_spec();
        let receipt = evaluate_audited(
            &spec,
            &EvaluationAction {
                action_type: "tool_call".to_string(),
                target: Some("mail.send".to_string()),
                content: Some("secret payload".to_string()),
                origin: None,
                posture: None,
                args_size: None,
                runtime_attestation: None,
            },
            &AuditConfig::default(),
            &chio_security_types::clock::FixedClock::new(1_776_254_400),
        )
        .unwrap();

        assert_eq!(receipt.decision, Decision::Allow);
        assert!(receipt.action.content_redacted);
        assert_eq!(
            receipt.policy.content_hash,
            compute_policy_hash(&spec).unwrap()
        );
        assert!(!receipt.receipt_id.is_empty());
        assert!(receipt.timestamp.ends_with('Z'));
    }

    #[test]
    fn disabled_audit_skips_timing_and_policy_hashes() {
        let receipt = evaluate_audited(
            &allow_spec(),
            &EvaluationAction {
                action_type: "tool_call".to_string(),
                target: Some("mail.send".to_string()),
                content: Some("visible payload".to_string()),
                origin: None,
                posture: None,
                args_size: None,
                runtime_attestation: None,
            },
            &AuditConfig {
                enabled: false,
                redact_content: false,
            },
            &chio_security_types::clock::FixedClock::new(1_776_254_400),
        )
        .unwrap();

        assert_eq!(receipt.evaluation_duration_us, 0);
        assert!(receipt.policy.content_hash.is_empty());
        assert!(!receipt.action.content_redacted);
    }

    #[test]
    fn policy_summary_helpers_are_stable_and_defaults_are_enabled() {
        let spec = allow_spec();
        let summary = build_policy_summary(&spec).unwrap();

        assert!(AuditConfig::default().enabled);
        assert!(AuditConfig::default().redact_content);
        assert_eq!(summary.name.as_deref(), Some("receipt-tests"));
        assert_eq!(summary.version, "1.0");
        assert_eq!(summary.content_hash, compute_policy_hash(&spec).unwrap());
        assert_eq!(compute_policy_hash(&spec), compute_policy_hash(&spec));
    }

    #[test]
    fn policy_hash_refuses_any_non_integer_number() {
        let value = serde_json::json!({"rules": {"limits": [1, {"ratio": 0.5}]}});
        assert_eq!(
            refuse_non_integer_numbers(&value, "$"),
            Err(PolicyHashError::NonIntegerNumber {
                path: "$.rules.limits[1].ratio".to_string()
            })
        );
        let integers = serde_json::json!({"rules": {"limits": [1, {"ratio_millis": 500}]}});
        assert_eq!(refuse_non_integer_numbers(&integers, "$"), Ok(()));
    }

    #[test]
    fn disabled_audit_still_preserves_policy_metadata_and_targets() {
        let receipt = evaluate_audited(
            &allow_spec(),
            &EvaluationAction {
                action_type: "tool_call".to_string(),
                target: Some("mail.send".to_string()),
                content: None,
                origin: None,
                posture: None,
                args_size: None,
                runtime_attestation: None,
            },
            &AuditConfig {
                enabled: false,
                redact_content: true,
            },
            &chio_security_types::clock::FixedClock::new(1_776_254_400),
        )
        .unwrap();

        assert_eq!(receipt.action.target.as_deref(), Some("mail.send"));
        assert!(!receipt.action.content_redacted);
        assert_eq!(receipt.policy.name.as_deref(), Some("receipt-tests"));
        assert_eq!(receipt.policy.version, "1.0");
        assert!(receipt.policy.content_hash.is_empty());
    }

    #[test]
    fn audited_receipts_preserve_policy_denials() {
        let spec = HushSpec {
            hushspec: "1.0".to_string(),
            name: Some("deny-tests".to_string()),
            description: None,
            extends: None,
            merge_strategy: None,
            rules: Some(Rules {
                tool_access: Some(ToolAccessRule {
                    dpop_required: None,
                    enabled: true,
                    allow: Vec::new(),
                    block: Vec::new(),
                    require_confirmation: Vec::new(),
                    default: DefaultAction::Block,
                    max_args_size: None,
                    require_runtime_assurance_tier: None,
                    prefer_runtime_assurance_tier: None,
                    require_workload_identity: None,
                    prefer_workload_identity: None,
                }),
                ..Rules::default()
            }),
            extensions: None,
            metadata: None,
        };

        let receipt = evaluate_audited(
            &spec,
            &EvaluationAction {
                action_type: "tool_call".to_string(),
                target: Some("mail.send".to_string()),
                content: None,
                origin: None,
                posture: None,
                args_size: None,
                runtime_attestation: None,
            },
            &AuditConfig::default(),
            &chio_security_types::clock::FixedClock::new(1_776_254_400),
        )
        .unwrap();

        assert_eq!(receipt.decision, Decision::Deny);
        assert_eq!(
            receipt.matched_rule.as_deref(),
            Some("rules.tool_access.default")
        );
        assert!(receipt
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("default block")));
    }
}
