use chio_core_types::root_authority::{ReportColumn, VerifierTrust, VerifierTrustError};
use chio_core_types::Keypair;
use chio_test_support::prelude::*;

const EXAMPLES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-wire/v1/root_authority/examples"
);

fn example(path: &str) -> serde_json::Value {
    let bytes = std::fs::read(format!("{EXAMPLES}/{path}")).test_unwrap();
    with_pq_keys(serde_json::from_slice(&bytes).test_unwrap())
}

/// The committed examples pin Ed25519 hex keys until the schema freeze
/// regenerates them. Swap each pinned key for a distinct ML-DSA-87 key so the
/// rest of each example is still exercised.
fn with_pq_keys(mut value: serde_json::Value) -> serde_json::Value {
    let mut seed = 0_u8;
    let mut next_key = || {
        seed += 1;
        serde_json::Value::String(Keypair::from_seed(&[seed; 32]).public_key().to_text())
    };
    if let Some(kernels) = value
        .get_mut("kernels")
        .and_then(serde_json::Value::as_array_mut)
    {
        for kernel in kernels
            .iter_mut()
            .filter_map(serde_json::Value::as_object_mut)
        {
            kernel.values_mut().for_each(|key| *key = next_key());
        }
    }
    for role in ["exchange_keys", "root_policy_keys"] {
        if let Some(keys) = value
            .get_mut(role)
            .and_then(serde_json::Value::as_array_mut)
        {
            keys.iter_mut().for_each(|key| *key = next_key());
        }
    }
    if let Some(keys) = value
        .get_mut("pep_keys")
        .and_then(serde_json::Value::as_object_mut)
    {
        keys.values_mut().for_each(|key| *key = next_key());
    }
    value
}

fn load(value: &serde_json::Value) -> Result<VerifierTrust, VerifierTrustError> {
    VerifierTrust::load(&serde_json::to_vec(value).test_unwrap())
}

fn kernel_key(value: &serde_json::Value) -> serde_json::Value {
    value["kernels"][0]["receipt"].clone()
}

#[test]
fn staged_valid_example_loads() {
    let trust = load(&example("valid/verifier-trust.json")).test_unwrap();
    assert_eq!(trust.kernels.len(), 1);
    assert_eq!(
        trust.required_columns,
        vec![
            ReportColumn::IdentityRoot,
            ReportColumn::DelegationChain,
            ReportColumn::Decision,
            ReportColumn::Content,
        ]
    );
}

#[test]
fn staged_invalid_examples_refuse() {
    for path in [
        "invalid/verifier-trust.empty-kernel-keys.json",
        "invalid/verifier-trust.unknown-member.json",
    ] {
        assert!(load(&example(path)).is_err(), "{path} must refuse");
    }
}

#[test]
fn rootless_trust_with_only_kernels_loads() {
    let mut value = example("valid/verifier-trust.json");
    value["exchange_keys"] = serde_json::json!([]);
    value["root_policy_keys"] = serde_json::json!([]);
    load(&value).test_unwrap();
}

#[test]
fn padded_members_refuse_at_every_level() {
    let mut top = example("valid/verifier-trust.json");
    top["padding"] = serde_json::json!(true);
    assert!(load(&top).is_err());

    let mut nested = example("valid/verifier-trust.json");
    nested["idp_keys"]["https://acme.okta.com"][0]["padding"] = serde_json::json!("x");
    assert!(load(&nested).is_err());

    let mut anchor = example("valid/verifier-trust.json");
    anchor["checkpoint_trust_anchor"] = serde_json::json!({
        "publicationIdentity": {"kind": "local_log", "identity": "local-log-1"},
        "trustAnchorIdentity": {"kind": "transparency_root", "identity": "root-set-1"},
        "trustAnchorRef": "anchor-root-1",
        "signerCertRef": "cert-chain-1",
        "publicationProfileVersion": "profile-1",
        "padding": true
    });
    assert!(matches!(
        load(&anchor),
        Err(VerifierTrustError::DroppedInput)
    ));
}

#[test]
fn key_pinned_in_two_roles_refuses() {
    let mut value = example("valid/verifier-trust.json");
    value["exchange_keys"] = serde_json::json!([kernel_key(&value)]);
    assert!(matches!(
        load(&value),
        Err(VerifierTrustError::KeyInTwoRoles)
    ));
}

#[test]
fn kernel_keys_pin_one_role_each() {
    // One key as a kernel's Receipt and Checkpoint key.
    let mut same = example("valid/verifier-trust.json");
    same["kernels"][0]["checkpoint"] = kernel_key(&same);
    assert!(matches!(
        load(&same),
        Err(VerifierTrustError::KeyInTwoRoles)
    ));

    // A distinct Checkpoint key loads and pairs with its kernel.
    let mut paired = example("valid/verifier-trust.json");
    let checkpoint = Keypair::from_seed(&[200; 32]).public_key();
    paired["kernels"][0]["checkpoint"] = serde_json::json!(checkpoint.to_text());
    let trust = load(&paired).test_unwrap();
    assert_eq!(trust.checkpoint_keys().collect::<Vec<_>>(), [&checkpoint]);

    // One Checkpoint key shared by two kernels.
    let mut shared = paired.clone();
    let second = Keypair::from_seed(&[201; 32]).public_key().to_text();
    let kernel = serde_json::json!({"receipt": second, "checkpoint": checkpoint.to_text()});
    shared["kernels"].as_array_mut().test_unwrap().push(kernel);
    assert!(matches!(
        load(&shared),
        Err(VerifierTrustError::KeyInTwoRoles)
    ));
}

#[test]
fn kernels_hold_at_most_sixty_four() {
    let mut value = example("valid/verifier-trust.json");
    let kernels = |count: u8| {
        (0..count)
            .map(|index| {
                let key = Keypair::from_seed(&[100 + index; 32]).public_key();
                serde_json::json!({"receipt": key.to_text()})
            })
            .collect::<Vec<_>>()
    };
    value["kernels"] = serde_json::json!(kernels(64));
    assert_eq!(load(&value).test_unwrap().kernels.len(), 64);
    value["kernels"] = serde_json::json!(kernels(65));
    assert!(matches!(
        load(&value),
        Err(VerifierTrustError::Shape(
            chio_core_types::root_authority::RootAuthorityShapeError::Items {
                field: "kernels",
                max: 64,
                actual: 65,
                ..
            }
        ))
    ));
}

#[test]
fn duplicate_key_and_column_refuse() {
    let mut keys = example("valid/verifier-trust.json");
    let kernel = keys["kernels"][0].clone();
    keys["kernels"] = serde_json::json!([kernel, {"receipt": kernel_key(&keys)}]);
    assert!(matches!(
        load(&keys),
        Err(VerifierTrustError::Shape(
            chio_core_types::root_authority::RootAuthorityShapeError::Duplicate {
                field: "kernels"
            }
        ))
    ));

    let mut columns = example("valid/verifier-trust.json");
    columns["required_columns"] = serde_json::json!(["decision", "decision"]);
    assert!(load(&columns).is_err());
}

#[test]
fn checkpoint_trust_anchor_round_trips_and_requires_every_member() {
    let mut value = example("valid/verifier-trust.json");
    value["checkpoint_trust_anchor"] = serde_json::json!({
        "publicationIdentity": {"kind": "local_log", "identity": "local-log-1"},
        "trustAnchorIdentity": {"kind": "transparency_root", "identity": "root-set-1"},
        "trustAnchorRef": "anchor-root-1",
        "signerCertRef": "cert-chain-1",
        "publicationProfileVersion": "profile-1"
    });
    let trust = load(&value).test_unwrap();
    let anchor = trust.checkpoint_trust_anchor.test_unwrap();
    assert_eq!(anchor.trust_anchor_ref, "anchor-root-1");

    value["checkpoint_trust_anchor"]["trustAnchorRef"] = serde_json::json!("   ");
    assert!(matches!(
        load(&value),
        Err(VerifierTrustError::TrustAnchor(_))
    ));
}

#[test]
fn wrong_schema_refuses() {
    let mut value = example("valid/verifier-trust.json");
    value["schema"] = serde_json::json!("chio.verifier-trust.v2");
    assert!(matches!(load(&value), Err(VerifierTrustError::Shape(_))));
}

#[test]
fn nested_duplicate_key_refuses_as_signed_json() {
    let value = example("valid/verifier-trust.json");
    let text = serde_json::to_string(&value).test_unwrap();
    let tampered = text.replacen(
        "\"kid\":\"k-okta-1\"",
        "\"kid\":\"k-okta-1\",\"kid\":\"k-okta-0\"",
        1,
    );
    assert_ne!(tampered, text);
    match VerifierTrust::load(tampered.as_bytes()) {
        Err(VerifierTrustError::Decode(error)) => assert_eq!(
            error.code(),
            "urn:chio:error:attest:signed-json-invalid-input"
        ),
        other => panic!("nested duplicate key must refuse as signed JSON: {other:?}"),
    }
}
