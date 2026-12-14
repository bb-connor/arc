use super::*;
use crate::subject_proof::MAX_PORTABLE_NONCE_CAPACITY;
use crate::FixedClock;
use alloc::{format, string::ToString};
use chio_core_types::{Keypair, RoleKeyResolver};
use serde_json::{json, Value};

fn key(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

fn config() -> Value {
    json!({
        "capability_issuers": [key(1).to_text()],
        "proof_replay_authority": {
            "destination_store_uuid": "demo-store",
            "dpop_authority_id": "demo-device",
            "expectation_id": "portable",
            "proof_ttl_secs": 300,
            "max_clock_skew_secs": 30
        }
    })
}

fn set(mut value: Value, member: &str, data: Value) -> Value {
    value.as_object_mut().unwrap().insert(member.into(), data);
    value
}

fn parts(data: &Value) -> Result<PortableConfigParts, PortableConfigError> {
    KernelConfigJson::decode(&data.to_string())?.into_parts(&FixedClock::new(10))
}

fn refused(data: &Value, expected: PortableConfigError) {
    assert_eq!(parts(data).err(), Some(expected));
}

#[test]
fn key_resolves_only_under_its_listed_role() {
    let issuer = key(1);
    let signer = key(2);
    let no_signers = parts(&config()).unwrap();
    assert!(!no_signers.has_receipt_signers);
    assert!(no_signers.nonces.is_empty());
    assert_eq!(
        no_signers.policy.authority().destination_store_uuid,
        "demo-store"
    );
    let result = parts(&set(config(), "receipt_signers", json!([signer.to_text()]))).unwrap();
    assert!(result.has_receipt_signers);
    for (public_key, assigned, other) in [
        (issuer, AuthorityRole::Capability, AuthorityRole::Receipt),
        (signer, AuthorityRole::Receipt, AuthorityRole::Capability),
    ] {
        let id = public_key.id();
        assert_eq!(result.keys.resolve(assigned, &id), Some(public_key));
        assert!(result.keys.resolve(other, &id).is_none());
        assert!(result.keys.resolve(AuthorityRole::Subject, &id).is_none());
    }
}

#[test]
fn one_key_under_two_roles_is_refused() {
    refused(
        &set(config(), "receipt_signers", json!([key(1).to_text()])),
        PortableConfigError::DuplicateKey,
    );
}

#[test]
fn empty_role_set_is_refused() {
    for field in ["capability_issuers", "receipt_signers"] {
        refused(
            &set(config(), field, json!([])),
            PortableConfigError::EmptyRole,
        );
    }
}

#[test]
fn duplicate_key_is_refused() {
    for field in ["capability_issuers", "receipt_signers"] {
        let text = key(3).to_text();
        refused(
            &set(config(), field, json!([text, text])),
            PortableConfigError::DuplicateKey,
        );
    }
}

#[test]
fn malformed_pk1_is_refused_without_panicking() {
    let public_key = key(3);
    let text = public_key.to_text();
    let short = text.get(..text.len() - 1).unwrap();
    let multibyte = format!("{}é", text.get(..text.len() - 2).unwrap());
    assert_eq!(multibyte.len(), text.len());
    let valid = config();
    for value in [
        short.to_string(),
        text.replacen("pk1.", "pk2.", 1),
        text.replacen("pk1.", "PK1.", 1),
        public_key.id().to_hex(),
        format!(" {text}"),
        format!("{text}\n"),
        format!("{short}="),
        multibyte,
        format!("{short}\0"),
    ] {
        for field in ["capability_issuers", "receipt_signers"] {
            refused(
                &set(valid.clone(), field, json!([value])),
                PortableConfigError::InvalidKey,
            );
        }
    }
}

#[test]
fn config_requires_unique_object_members_and_absent_or_typed_options() {
    let valid = config();
    let text = valid.to_string();
    let repeated = text.replacen(
        "\"expectation_id\":",
        "\"expectation_id\":\"first\",\"expectation_id\":",
        1,
    );
    for malformed in [
        repeated,
        format!(
            "{{\"capability_issuers\":[],{}",
            text.strip_prefix('{').unwrap()
        ),
        json!([[key(1).to_text()], null, null, null]).to_string(),
        " ".repeat(MAX_CONFIG_BYTES + 1),
    ] {
        assert!(matches!(
            KernelConfigJson::decode(&malformed),
            Err(PortableConfigError::Malformed)
        ));
    }
    for field in [
        "capability_issuers",
        "receipt_signers",
        "proof_nonce_capacity",
        "trusted_issuers",
        "trusted_issuers_hex",
        "now_secs",
        "clock_override_unix_secs",
    ] {
        refused(
            &set(valid.clone(), field, Value::Null),
            PortableConfigError::Malformed,
        );
    }
    refused(
        &set(
            valid,
            "proof_replay_authority",
            json!(["demo-store", "demo-device", "portable", 300, 30]),
        ),
        PortableConfigError::Malformed,
    );
}

#[test]
fn config_enforces_nonce_capacity_and_uses_the_host_clock() {
    let valid = config();
    for capacity in [1, MAX_PORTABLE_NONCE_CAPACITY] {
        assert!(parts(&set(valid.clone(), "proof_nonce_capacity", json!(capacity))).is_ok());
    }
    for capacity in [0, MAX_PORTABLE_NONCE_CAPACITY + 1] {
        refused(
            &set(valid.clone(), "proof_nonce_capacity", json!(capacity)),
            PortableConfigError::Capacity,
        );
    }
    let error = KernelConfigJson::decode(&valid.to_string())
        .unwrap()
        .into_parts(&FixedClock::new(u64::MAX))
        .err();
    assert_eq!(error, Some(PortableConfigError::Clock));
}
