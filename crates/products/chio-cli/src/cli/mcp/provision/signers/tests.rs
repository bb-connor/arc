use std::sync::Arc;

use chio_control_plane::SeedBinding;
use chio_core::crypto::{RoleKeyResolver, SigningMessage, SigningOutcome, PUBLIC_KEY_LEN};
use serde_json::{json, Value};

use super::*;

const ROOT: &str = "/operator";
const SERVER: &str = "reviewed-server";
const SLOTS: [(&str, AuthorityRole, u8); 6] = [
    (ROOT, AuthorityRole::Manifest, 1),
    (ROOT, AuthorityRole::OperatorConfig, 2),
    ("/operator/migration", AuthorityRole::OperatorConfig, 3),
    (ROOT, AuthorityRole::Receipt, 4),
    (ROOT, AuthorityRole::Capability, 5),
    ("/operator/discovery", AuthorityRole::Manifest, 6),
];

struct Identity(PublicKey);

impl Signer for Identity {
    fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
        Ok(self.0.clone())
    }

    fn sign(&self, _: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
        panic!("provisioning must not sign while loading custody")
    }
}

fn key(byte: u8) -> PublicKey {
    PublicKey::from_bytes(&[byte; PUBLIC_KEY_LEN]).expect("synthetic public identity")
}

fn registration() -> Value {
    json!({
        "server_id": SERVER,
        "manifest": key(1),
        "policy": key(2),
        "migration": key(3),
        "receipt": key(4),
        "control_authority": key(5),
        "discovery": key(6),
    })
}

fn without_discovery() -> Value {
    let mut pins = registration();
    pins.as_object_mut()
        .expect("registration object")
        .remove("discovery");
    pins
}

#[test]
fn provision_reference_runtime_without_seeds_refuses() {
    for (missing, (directory, role, _)) in SLOTS.into_iter().enumerate() {
        let mut calls = 0;
        let result = ProvisionSigners::load_registered(
            Path::new(ROOT),
            registration().to_string().as_bytes(),
            SERVER,
            true,
            |path, _| Ok(path.to_owned()),
            |dir, requested, pin, _| {
                calls += 1;
                if calls == missing + 1 {
                    return Err(CliError::MissingSeed {
                        binding: SeedBinding::Role(requested),
                        path: dir.join(format!("{}.seed", requested.as_str())),
                    });
                }
                Ok(RoleSigner::new(requested, Arc::new(Identity(pin.clone()))))
            },
        );
        let expected = Path::new(directory).join(format!("{}.seed", role.as_str()));
        assert!(
            matches!(result, Err(CliError::MissingSeed { binding, path })
            if binding == SeedBinding::Role(role) && path == expected)
        );
        assert_eq!(calls, missing + 1);
    }
}

#[test]
fn registration_and_custody_are_bound_to_each_operator_slot() -> Result<(), CliError> {
    for (pins, discovery) in [
        (without_discovery(), false),
        (registration(), false),
        (registration(), true),
    ] {
        let mut slots = SLOTS.into_iter();
        let loaded = ProvisionSigners::load_registered(
            Path::new(ROOT),
            pins.to_string().as_bytes(),
            SERVER,
            discovery,
            |path, _| {
                assert!(discovery || path == Path::new("/operator/migration"));
                Ok(path.to_owned())
            },
            |dir, role, pin, enrolled| {
                let (directory, expected, byte) = slots.next().expect("unexpected seed read");
                assert_eq!(dir, Path::new(directory));
                assert_eq!(role, expected);
                assert_eq!(pin.as_bytes(), key(byte).as_bytes());
                assert_eq!(enrolled.resolve(role, &pin.id()).as_ref(), Some(pin));
                Ok(RoleSigner::new(role, Arc::new(Identity(pin.clone()))))
            },
        )?;
        assert_eq!(slots.len(), usize::from(!discovery));
        assert_eq!(loaded.discovery.is_some(), discovery);
        let required = [
            loaded.manifest,
            loaded.policy,
            loaded.migration,
            loaded.receipt,
            loaded.control_authority,
        ];
        for (slot, (_, role, byte)) in required.into_iter().chain(loaded.discovery).zip(SLOTS) {
            assert_eq!(slot.signer.role(), role);
            assert_eq!(slot.pin.as_bytes(), key(byte).as_bytes());
            assert_eq!(slot.signer.public_key()?.as_bytes(), slot.pin.as_bytes());
        }
    }
    Ok(())
}

#[test]
fn swapped_custody_is_refused_even_within_one_role() {
    for (slot, replacement_role, replacement_byte) in [
        (3, AuthorityRole::OperatorConfig, 2),
        (6, AuthorityRole::Manifest, 1),
        (4, AuthorityRole::Capability, 4),
    ] {
        let result = ProvisionSigners::load_registered(
            Path::new(ROOT),
            registration().to_string().as_bytes(),
            SERVER,
            true,
            |path, _| Ok(path.to_owned()),
            |_, role, pin, _| {
                let (role, actual) = if pin == &key(slot) {
                    (replacement_role, key(replacement_byte))
                } else {
                    (role, pin.clone())
                };
                Ok(RoleSigner::new(role, Arc::new(Identity(actual))))
            },
        );
        assert!(matches!(
            result,
            Err(CliError::Core(chio_core::Error::SignerKeyMismatch))
        ));
    }
}

fn assert_registration_refused(bytes: &[u8], discovery: bool) {
    let result = ProvisionSigners::load_registered(
        Path::new(ROOT),
        bytes,
        SERVER,
        discovery,
        |_, _| panic!("invalid registration reached a custody directory"),
        |_, _, _, _| panic!("invalid registration reached a seed"),
    );
    assert!(result.is_err());
}

#[test]
fn validate_the_entire_registration_before_reading_custody() {
    assert_registration_refused(without_discovery().to_string().as_bytes(), true);
    let mut missing = registration();
    missing
        .as_object_mut()
        .expect("registration object")
        .remove("policy");
    assert_registration_refused(missing.to_string().as_bytes(), false);
    for (field, value) in [
        ("server_id", json!("reviewed-server ")),
        ("extra", json!(key(7))),
        ("manifest", json!("00".repeat(PUBLIC_KEY_LEN))),
        ("policy", json!("pk1.AA==")),
        ("receipt", json!(key(5))),
        ("migration", json!(key(2))),
        ("discovery", json!(key(1))),
        ("discovery", Value::Null),
    ] {
        let mut pins = registration();
        pins[field] = value;
        assert_registration_refused(pins.to_string().as_bytes(), false);
    }
    let duplicate =
        registration()
            .to_string()
            .replacen('{', r#"{"server_id":"reviewed-server","#, 1);
    assert_registration_refused(duplicate.as_bytes(), false);
    let positional = json!([SERVER, key(1), key(2), key(3), key(4), key(5), key(6)]);
    assert_registration_refused(positional.to_string().as_bytes(), true);
}

#[test]
fn reject_noncanonical_nested_directories_before_any_seed_read() {
    for rejected in ["/operator/migration", "/operator/discovery"] {
        let result = ProvisionSigners::load_registered(
            Path::new(ROOT),
            registration().to_string().as_bytes(),
            SERVER,
            true,
            |dir, _| {
                if dir == Path::new(rejected) {
                    return Err(CliError::cli_other_error("noncanonical directory"));
                }
                Ok(dir.to_owned())
            },
            |_, _, _, _| panic!("unvalidated directories reached custody"),
        );
        assert!(result.is_err());
    }
}
