//! Load the actual model-card policy block. Invalid policies must fail
//! deserialization even when the caller never invokes `validate` explicitly.

use chio_core::{Keypair, PublicKey};
use chio_policy::{WeightsCardConfig, WeightsCardRequired};

fn publisher(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

fn load(yaml: &str) -> Result<WeightsCardConfig, yaml_serde::Error> {
    yaml_serde::from_str(yaml)
}

#[test]
fn parse_disabled_yaml_block() -> Result<(), yaml_serde::Error> {
    let cfg = load("mode: disabled")?;
    assert_eq!(cfg.mode(), WeightsCardRequired::Disabled);
    assert!(cfg.trusted_model_card_keys().is_empty());
    assert!(cfg.validate().is_ok());
    assert!(!cfg.enforces_card_binding());
    Ok(())
}

#[test]
fn weights_policy_required_with_an_empty_key_list_fails_to_load() {
    for yaml in [
        "mode: required",
        "mode: required\ntrusted_model_card_keys: []",
    ] {
        let Err(error) = load(yaml) else {
            panic!("required mode accepted an unconfigured publisher list");
        };
        assert!(
            error
                .to_string()
                .contains("model_card_trusted_signers_unconfigured"),
            "{error}"
        );
    }
}

#[test]
fn parse_required_yaml_block_with_canonical_publisher_keys() -> Result<(), yaml_serde::Error> {
    let first = publisher(7);
    let second = publisher(8);
    let cfg = load(&format!(
        "mode: required\ntrusted_model_card_keys:\n  - {first}\n  - {second}\n"
    ))?;
    assert_eq!(cfg.mode(), WeightsCardRequired::Required);
    assert_eq!(cfg.trusted_model_card_keys(), &[first, second]);
    assert!(cfg.enforces_card_binding());
    assert!(cfg.validate().is_ok());
    Ok(())
}

#[test]
fn weights_policy_duplicate_key_fails_to_load() {
    let key = publisher(7);
    let yaml = format!("mode: required\ntrusted_model_card_keys: [{key}, {key}]");
    assert!(load(&yaml).is_err());
}

#[test]
fn malformed_or_noncanonical_publisher_fails_policy_load_even_beside_a_valid_key() {
    let valid = publisher(7);
    let other = publisher(8);
    for invalid in [
        String::new(),
        "pk1.short".to_owned(),
        format!(
            "pk1.{}",
            "+".repeat(chio_core::crypto::PUBLIC_KEY_TEXT_LEN - 4)
        ),
        "ff".repeat(32),
        other.id().to_hex(),
        other.to_text().replacen("pk1.", "PK1.", 1),
        other.to_text().replacen("pk1.", "", 1),
        format!("{other}="),
        format!("{other} "),
    ] {
        let yaml =
            format!("mode: required\ntrusted_model_card_keys:\n  - '{valid}'\n  - '{invalid}'\n");
        assert!(load(&yaml).is_err());
    }
}

#[test]
fn required_rejects_null_scalar_and_non_text_publishers() {
    let key = publisher(7);
    for invalid in ["null", "{}", "[null]", "[42]", "[[]]", "[{}]"] {
        let yaml = format!("mode: required\ntrusted_model_card_keys: {invalid}");
        assert!(load(&yaml).is_err());
    }
    assert!(load(&format!("mode: required\ntrusted_model_card_keys: '{key}'")).is_err());
}

#[test]
fn legacy_mode_and_issuer_fields_are_refused_even_with_valid_keys() {
    let key = publisher(7);
    let required = format!("mode: required\ntrusted_model_card_keys: ['{key}']");
    assert!(load("mode: required_with_pin").is_err());
    let retired = format!("mode: required_with_pin\ntrusted_model_card_keys: ['{key}']");
    assert!(load(&retired).is_err());
    for expression in ["null", "''", "'[unbalanced'", "'https://example.com/.*'"] {
        for block in ["mode: disabled", required.as_str()] {
            assert!(load(&format!("{block}\nissuer_san_regex: {expression}")).is_err());
        }
    }
}

#[test]
fn yaml_round_trip_through_serialize_and_deserialize() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = WeightsCardConfig::required([publisher(7), publisher(8)])?;
    let again = load(&yaml_serde::to_string(&cfg)?)?;
    assert_eq!(cfg, again);
    again.validate()?;
    Ok(())
}

#[test]
fn invalid_variant_rejects_at_yaml_parse() {
    assert!(load("mode: required_yes_please").is_err());
}

#[test]
fn empty_yaml_block_falls_back_to_default_disabled() -> Result<(), yaml_serde::Error> {
    let cfg = load("{}")?;
    assert_eq!(cfg, WeightsCardConfig::disabled());
    assert_eq!(cfg, load("mode: disabled\ntrusted_model_card_keys: []")?);
    Ok(())
}

#[test]
fn publisher_keys_cannot_silently_load_with_binding_disabled() {
    let pins = format!("trusted_model_card_keys: ['{}']", publisher(7));
    assert!(load(&pins).is_err());
    assert!(load(&format!("mode: disabled\n{pins}")).is_err());
}

#[test]
fn ambiguous_or_unrecognized_policy_fields_fail_load() {
    for invalid in [
        "",
        "null",
        "mode: disabled\ntrusted_model_card_keys:",
        "mode: disabled\ntrusted_model_card_keys: null",
        "[disabled, []]",
        "mode: required\nmode: disabled",
        "mode: disabled\ntrusted_model_card_keys: []\ntrusted_model_card_keys: []",
        "mode: disabled\ntrusted_model_card_key: []",
        "mode: disabled\ntrusted_model_card_keys: [pk1.short]",
    ] {
        assert!(load(invalid).is_err(), "{invalid}");
    }
}
