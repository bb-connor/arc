//! Operator policy for signed model cards at provider bind.
//!
//! The default, `disabled`, requires no card and accepts no publisher pins.
//! In `required` mode, the operator must list one or more distinct publisher
//! public keys in `trusted_model_card_keys`. Deserialization checks this
//! before returning the policy. A card's issuer text grants no authority.

use chio_core::{canonical::JsonObject, crypto::KeySet, PublicKey};
use serde::{de, Deserialize, Deserializer, Serialize};

/// Whether the kernel enforces signed model-card binding at provider bind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WeightsCardRequired {
    /// No model-card check.
    #[default]
    Disabled,
    /// Require a card signed by a pinned publisher for the loaded weights.
    Required,
}

// Accept only a mode string. An externally tagged enum object must not
// switch off binding.
impl<'de> Deserialize<'de> for WeightsCardRequired {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "disabled" => Ok(Self::Disabled),
            "required" => Ok(Self::Required),
            other => Err(de::Error::unknown_variant(other, &["disabled", "required"])),
        }
    }
}

/// The validated `policy.weights_card_required` block. Both fields stay
/// private so the mode and its publisher keys change together.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct WeightsCardConfig {
    mode: WeightsCardRequired,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    trusted_model_card_keys: Vec<PublicKey>,
}

// YAML can otherwise decode an omitted scalar as an empty map or sequence.
// Defaults apply to missing fields only.
fn non_null<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    Option::<T>::deserialize(deserializer)?
        .ok_or_else(|| de::Error::custom("model-card policy and publisher list cannot be null"))
}

impl<'de> Deserialize<'de> for WeightsCardConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            mode: WeightsCardRequired,
            #[serde(default, deserialize_with = "non_null")]
            trusted_model_card_keys: Vec<PublicKey>,
        }

        // A named policy block must be a mapping. Preserve duplicate fields
        // for Serde to reject instead of collecting into an intermediate map.
        let JsonObject(wire) = non_null::<_, JsonObject<Wire>>(deserializer)?;
        Self::checked(wire.mode, wire.trusted_model_card_keys).map_err(de::Error::custom)
    }
}

/// Reasons a model-card configuration cannot be loaded.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum WeightsCardLoadError {
    /// Required binding has no trusted publisher.
    #[error(
        "model_card_trusted_signers_unconfigured policy.weights_card_required.trusted_model_card_keys must be non-empty in required mode"
    )]
    TrustedSignersUnconfigured,
    /// Each publisher key ID must appear exactly once.
    #[error("policy.weights_card_required.trusted_model_card_keys repeats a publisher key ID")]
    DuplicateTrustedSigner,
    /// Configured keys would be silently ignored without enforcement.
    #[error("policy.weights_card_required.trusted_model_card_keys requires mode = required")]
    TrustedSignersWhileDisabled,
}

impl WeightsCardConfig {
    /// Disable model-card binding and configure no trusted publishers.
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Require a signed card from one of the supplied publishers.
    pub fn required(
        trusted_model_card_keys: impl IntoIterator<Item = PublicKey>,
    ) -> Result<Self, WeightsCardLoadError> {
        Self::checked(
            WeightsCardRequired::Required,
            trusted_model_card_keys.into_iter().collect(),
        )
    }

    fn checked(
        mode: WeightsCardRequired,
        trusted_model_card_keys: Vec<PublicKey>,
    ) -> Result<Self, WeightsCardLoadError> {
        let config = Self {
            mode,
            trusted_model_card_keys,
        };
        config.validate()?;
        Ok(config)
    }

    /// Reject missing or repeated publisher pins and unused trust settings.
    pub fn validate(&self) -> Result<(), WeightsCardLoadError> {
        match self.mode {
            WeightsCardRequired::Disabled if self.trusted_model_card_keys.is_empty() => Ok(()),
            WeightsCardRequired::Disabled => Err(WeightsCardLoadError::TrustedSignersWhileDisabled),
            WeightsCardRequired::Required if self.trusted_model_card_keys.is_empty() => {
                Err(WeightsCardLoadError::TrustedSignersUnconfigured)
            }
            WeightsCardRequired::Required => {
                KeySet::from_untrusted_keys(self.trusted_model_card_keys.iter().cloned())
                    .map(|_| ())
                    .map_err(|_| WeightsCardLoadError::DuplicateTrustedSigner)
            }
        }
    }

    /// The configured enforcement mode.
    #[must_use]
    pub fn mode(&self) -> WeightsCardRequired {
        self.mode
    }

    /// The operator's trusted publisher keys in configuration order.
    #[must_use]
    pub fn trusted_model_card_keys(&self) -> &[PublicKey] {
        &self.trusted_model_card_keys
    }

    /// Whether provider bind must verify a signed model card.
    #[must_use]
    pub fn enforces_card_binding(&self) -> bool {
        self.mode == WeightsCardRequired::Required
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::Keypair;

    fn publisher(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    #[test]
    fn default_is_disabled() {
        let cfg = WeightsCardConfig::default();
        assert_eq!(cfg.mode(), WeightsCardRequired::Disabled);
        assert!(cfg.trusted_model_card_keys().is_empty());
        assert!(cfg.validate().is_ok());
        assert!(!cfg.enforces_card_binding());
    }

    #[test]
    fn required_rejects_an_empty_publisher_list() {
        let error = WeightsCardLoadError::TrustedSignersUnconfigured;
        assert_eq!(
            error.to_string().split_whitespace().next(),
            Some("model_card_trusted_signers_unconfigured")
        );
        assert_eq!(WeightsCardConfig::required([]), Err(error));
    }

    #[test]
    fn repeated_publisher_rejects_the_entire_list() {
        assert_eq!(
            WeightsCardConfig::required([publisher(1), publisher(2), publisher(1)]),
            Err(WeightsCardLoadError::DuplicateTrustedSigner)
        );
    }

    #[test]
    fn disabled_does_not_ignore_publishers() {
        let cfg = WeightsCardConfig {
            mode: WeightsCardRequired::Disabled,
            trusted_model_card_keys: vec![publisher(1)],
        };
        assert_eq!(
            cfg.validate(),
            Err(WeightsCardLoadError::TrustedSignersWhileDisabled)
        );
    }

    #[test]
    fn required_preserves_publisher_keys() -> Result<(), WeightsCardLoadError> {
        let keys = [publisher(1), publisher(2)];
        let cfg = WeightsCardConfig::required(keys.iter().cloned())?;
        assert_eq!(cfg.mode(), WeightsCardRequired::Required);
        assert_eq!(cfg.trusted_model_card_keys(), keys.as_slice());
        assert!(cfg.enforces_card_binding());
        cfg.validate()
    }

    #[test]
    fn yaml_round_trip_disabled() -> Result<(), yaml_serde::Error> {
        let cfg = WeightsCardConfig::disabled();
        let yaml = yaml_serde::to_string(&cfg)?;
        assert!(!yaml.contains("trusted_model_card_keys"));
        assert_eq!(yaml_serde::from_str::<WeightsCardConfig>(&yaml)?, cfg);
        Ok(())
    }

    #[test]
    fn json_round_trip_preserves_canonical_keys() -> Result<(), Box<dyn std::error::Error>> {
        let key = publisher(1);
        let cfg = WeightsCardConfig::required([key.clone()])?;
        let wire = serde_json::to_value(&cfg)?;
        assert_eq!(
            wire,
            serde_json::json!({"mode": "required", "trusted_model_card_keys": [key.to_text()]})
        );
        assert_eq!(serde_json::from_value::<WeightsCardConfig>(wire)?, cfg);
        Ok(())
    }

    #[test]
    fn variant_serialization_matches_snake_case() -> Result<(), yaml_serde::Error> {
        for (mode, text) in [
            (WeightsCardRequired::Disabled, "disabled"),
            (WeightsCardRequired::Required, "required"),
        ] {
            assert_eq!(yaml_serde::to_string(&mode)?.trim(), text);
            assert_eq!(yaml_serde::from_str::<WeightsCardRequired>(text)?, mode);
        }
        Ok(())
    }

    #[test]
    fn json_requires_an_unambiguous_named_policy_block() {
        for invalid in [
            r#"{"mode":"required"}"#,
            r#"{"mode":"required","trusted_model_card_keys":[]}"#,
            r#"{"mode":"required","mode":"disabled"}"#,
            r#"{"mode":{"disabled":null}}"#,
            r#"{"mode":"disabled","trusted_model_card_keys":[],"trusted_model_card_keys":[]}"#,
            r#"{"mode":"disabled","issuer_san_regex":null}"#,
            r#"{"mode":"required_with_pin"}"#,
            r#"{"mode":"disabled","trusted_model_card_key":[]}"#,
            r#"["disabled",[]]"#,
        ] {
            assert!(
                serde_json::from_str::<WeightsCardConfig>(invalid).is_err(),
                "{invalid}"
            );
        }
    }
}
