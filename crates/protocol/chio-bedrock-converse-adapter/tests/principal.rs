#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chio_bedrock_converse_adapter::iam_principals::load_signed_from_path;
use chio_bedrock_converse_adapter::{
    transport, BedrockAdapter, BedrockAdapterConfig, BedrockAdapterError, BedrockCallerIdentity,
    IamPrincipalConfigError, IamPrincipalMapping, IamPrincipalsConfig, TrustedIamPrincipalsKeys,
};
use chio_core::{CanonicalBytes, Keypair};
use chio_tool_call_fabric::bedrock_iam::SignedIamPrincipalsConfig;
use chio_tool_call_fabric::Principal;
use serde_json::Value;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn operator_key() -> Keypair {
    Keypair::from_seed(&[11; 32])
}

fn other_key() -> Keypair {
    Keypair::from_seed(&[22; 32])
}

fn trusted(keys: &[&Keypair]) -> TrustedIamPrincipalsKeys {
    TrustedIamPrincipalsKeys::new(keys.iter().map(|key| key.public_key()).collect())
}

fn base_config() -> BedrockAdapterConfig {
    BedrockAdapterConfig::new(
        "bedrock-1",
        "Bedrock Converse",
        "0.1.0",
        "deadbeef",
        "arn:aws:iam::000000000000:role/placeholder",
        "000000000000",
    )
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "chio-bedrock-principal-{name}-{}-{nanos}-{counter}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn mapping(match_pattern: &str, owner: &str) -> IamPrincipalMapping {
    IamPrincipalMapping {
        match_pattern: match_pattern.to_string(),
        owner: owner.to_string(),
        notes: None,
    }
}

fn mapping_config(mappings: Vec<IamPrincipalMapping>) -> IamPrincipalsConfig {
    IamPrincipalsConfig {
        config_version: 1,
        default_action: "deny".to_string(),
        mapping: mappings,
    }
}

fn agent_role_config() -> IamPrincipalsConfig {
    mapping_config(vec![mapping(
        "arn:aws:iam::123456789012:role/ChioAgentRole",
        "team-alpha",
    )])
}

fn write_json(name: &str, value: &impl serde::Serialize) -> PathBuf {
    let path = temp_dir(name).join("iam_principals.json");
    fs::write(&path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    path
}

/// Sign `config` with `keypair` and write the envelope as the IAM
/// principals file.
fn write_signed_config(name: &str, config: &IamPrincipalsConfig, keypair: &Keypair) -> PathBuf {
    let signed = SignedIamPrincipalsConfig::sign(config.clone(), keypair).unwrap();
    write_json(name, &signed)
}

fn read_value(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn adapter_from_identity(
    config: &IamPrincipalsConfig,
    identity: BedrockCallerIdentity,
) -> Result<BedrockAdapter, BedrockAdapterError> {
    let keypair = operator_key();
    let path = write_signed_config("adapter", config, &keypair);
    BedrockAdapter::new_with_signed_iam_principals_config(
        base_config(),
        Arc::new(transport::MockTransport::new()),
        identity,
        path,
        &trusted(&[&keypair]),
    )
}

#[test]
fn exact_role_match_resolves_principal_owner() {
    let adapter = adapter_from_identity(
        &agent_role_config(),
        BedrockCallerIdentity::new(
            "arn:aws:iam::123456789012:role/ChioAgentRole",
            "123456789012",
        ),
    )
    .unwrap();

    assert_eq!(adapter.principal_owner(), Some("team-alpha"));
    assert_eq!(
        adapter.matched_iam_principal_pattern(),
        Some("arn:aws:iam::123456789012:role/ChioAgentRole")
    );
    assert_eq!(
        adapter.config().principal(),
        Principal::BedrockIam {
            caller_arn: "arn:aws:iam::123456789012:role/ChioAgentRole".to_string(),
            account_id: "123456789012".to_string(),
            assumed_role_session_arn: None,
        }
    );
}

#[test]
fn account_wildcard_match_resolves_caller() {
    let config = mapping_config(vec![mapping(
        "arn:aws:iam::987654321098:*",
        "team-providence",
    )]);
    let adapter = adapter_from_identity(
        &config,
        BedrockCallerIdentity::new("arn:aws:iam::987654321098:user/Alice", "987654321098"),
    )
    .unwrap();

    assert_eq!(adapter.principal_owner(), Some("team-providence"));
    assert_eq!(
        adapter.config().principal(),
        Principal::BedrockIam {
            caller_arn: "arn:aws:iam::987654321098:user/Alice".to_string(),
            account_id: "987654321098".to_string(),
            assumed_role_session_arn: None,
        }
    );
}

#[test]
fn assumed_role_session_match_preserves_role_and_session_arns() {
    let config = mapping_config(vec![mapping(
        "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/*",
        "team-alpha",
    )]);
    let adapter = adapter_from_identity(
        &config,
        BedrockCallerIdentity::new(
            "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1",
            "123456789012",
        ),
    )
    .unwrap();

    assert_eq!(adapter.principal_owner(), Some("team-alpha"));
    assert_eq!(
        adapter.config().principal(),
        Principal::BedrockIam {
            caller_arn: "arn:aws:iam::123456789012:role/ChioAgentRole".to_string(),
            account_id: "123456789012".to_string(),
            assumed_role_session_arn: Some(
                "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1".to_string()
            ),
        }
    );
}

#[test]
fn unmapped_caller_fails_closed() {
    let err = adapter_from_identity(
        &agent_role_config(),
        BedrockCallerIdentity::new("arn:aws:iam::123456789012:role/OtherRole", "123456789012"),
    )
    .err()
    .unwrap();

    assert!(matches!(
        err,
        BedrockAdapterError::IamPrincipals(IamPrincipalConfigError::PrincipalUnknown { .. })
    ));
    assert!(err.to_string().contains("unmapped"));
}

#[test]
fn missing_config_fails_closed() {
    let path = temp_dir("missing").join("iam_principals.json");
    let err = load_signed_from_path(&path, &trusted(&[&operator_key()]))
        .expect_err("missing config should fail");

    assert!(matches!(err, IamPrincipalConfigError::MissingConfig { .. }));
}

#[test]
fn invalid_config_fails_closed() {
    let keypair = operator_key();
    let mut config = agent_role_config();
    config.default_action = "allow".to_string();
    let path = write_signed_config("invalid", &config, &keypair);

    let err = load_signed_from_path(&path, &trusted(&[&keypair]))
        .expect_err("invalid default_action should fail");

    assert!(matches!(err, IamPrincipalConfigError::Invalid(_)));
}

#[test]
fn config_signed_by_trusted_key_loads() {
    let keypair = operator_key();
    let config = agent_role_config();
    let path = write_signed_config("trusted", &config, &keypair);

    let loaded = load_signed_from_path(&path, &trusted(&[&keypair])).unwrap();

    assert_eq!(loaded, config);
    let resolved = chio_bedrock_converse_adapter::iam_principals::resolve(
        &loaded,
        &BedrockCallerIdentity::new(
            "arn:aws:iam::123456789012:role/ChioAgentRole",
            "123456789012",
        ),
    )
    .unwrap();
    assert_eq!(resolved.owner, "team-alpha");
}

#[test]
fn empty_trusted_set_refuses_before_reading() {
    let path = temp_dir("empty-set").join("does-not-exist.json");
    assert!(!path.exists());

    let err = load_signed_from_path(&path, &TrustedIamPrincipalsKeys::new(Vec::new()))
        .expect_err("an empty trusted set refuses every file");

    assert!(matches!(
        err,
        IamPrincipalConfigError::TrustedSignerSetEmpty
    ));
}

#[test]
fn signer_outside_trusted_set_is_refused() {
    let path = write_signed_config("untrusted", &agent_role_config(), &other_key());

    let err = load_signed_from_path(&path, &trusted(&[&operator_key()]))
        .expect_err("a signer outside the trusted set is refused");

    assert!(matches!(
        err,
        IamPrincipalConfigError::SignerNotTrusted { .. }
    ));
}

#[test]
fn body_changed_after_signing_is_refused() {
    let keypair = operator_key();
    let path = write_signed_config("tampered", &agent_role_config(), &keypair);
    let mut value = read_value(&path);
    value["body"]["mapping"][0]["owner"] = Value::String("team-mallory".to_string());
    fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();

    let err =
        load_signed_from_path(&path, &trusted(&[&keypair])).expect_err("a changed body is refused");

    assert!(matches!(err, IamPrincipalConfigError::SignatureRejected));
}

#[test]
fn signer_key_swapped_to_trusted_key_is_refused() {
    let trusted_key = operator_key();
    let path = write_signed_config("swapped", &agent_role_config(), &other_key());
    let mut value = read_value(&path);
    value["signerKey"] = serde_json::to_value(trusted_key.public_key()).unwrap();
    fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();

    let err = load_signed_from_path(&path, &trusted(&[&trusted_key]))
        .expect_err("a signature by another key is refused");

    assert!(matches!(err, IamPrincipalConfigError::SignatureRejected));
}

#[test]
fn signature_under_another_schema_id_is_refused() {
    let keypair = operator_key();
    let body = agent_role_config();
    let signature = keypair
        .sign_wrapped(
            "chio.runtime.pheromone-policy.v1",
            &CanonicalBytes::from_serializable(&body).unwrap(),
        )
        .unwrap();
    let envelope = SignedIamPrincipalsConfig {
        body,
        signer_key: keypair.public_key(),
        signature,
    };
    let path = write_json("other-schema", &envelope);

    let err = load_signed_from_path(&path, &trusted(&[&keypair]))
        .expect_err("a signature under another schema id is refused");

    assert!(matches!(err, IamPrincipalConfigError::SignatureRejected));
}

#[test]
fn unknown_member_is_refused() {
    let keypair = operator_key();
    let signed_path = write_signed_config("unknown-member", &agent_role_config(), &keypair);
    let signed = read_value(&signed_path);

    let mut in_body = signed.clone();
    in_body["body"]["extra"] = Value::Bool(true);
    let mut in_mapping = signed;
    in_mapping["body"]["mapping"][0]["extra"] = Value::Bool(true);

    for (name, value) in [("in-body", in_body), ("in-mapping", in_mapping)] {
        let path = write_json(name, &value);
        let err = load_signed_from_path(&path, &trusted(&[&keypair]))
            .expect_err("an unknown member is refused");
        assert!(
            matches!(err, IamPrincipalConfigError::Envelope { .. }),
            "{name}: {err}"
        );
    }
}

#[test]
fn toml_file_is_refused() {
    let path = temp_dir("toml").join("iam_principals.json");
    fs::write(
        &path,
        r#"default_action = "deny"
config_version = 1

[[mapping]]
match = "arn:aws:iam::123456789012:role/ChioAgentRole"
owner = "team-alpha"
"#,
    )
    .unwrap();

    let err = load_signed_from_path(&path, &trusted(&[&operator_key()]))
        .expect_err("a TOML file is refused");

    assert!(matches!(err, IamPrincipalConfigError::Envelope { .. }));
}

#[test]
fn absent_notes_round_trips() {
    let keypair = operator_key();
    let config = agent_role_config();
    assert!(config.mapping[0].notes.is_none());
    let canonical = chio_core::canonical_json_bytes(&config).unwrap();
    assert!(
        !String::from_utf8(canonical).unwrap().contains("notes"),
        "the canonical body carries no notes member"
    );
    let path = write_signed_config("absent-notes", &config, &keypair);
    assert!(read_value(&path)["body"]["mapping"][0]
        .get("notes")
        .is_none());

    let loaded = load_signed_from_path(&path, &trusted(&[&keypair])).unwrap();

    assert_eq!(loaded, config);
}

#[test]
fn config_with_notes_round_trips() {
    let keypair = operator_key();
    let mut exact = mapping("arn:aws:iam::123456789012:role/ChioAgentRole", "team-alpha");
    exact.notes = Some("example exact role mapping".to_string());
    let config = mapping_config(vec![
        exact,
        mapping("arn:aws:iam::987654321098:*", "team-providence"),
        mapping(
            "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/*",
            "team-alpha",
        ),
    ]);
    let path = write_signed_config("with-notes", &config, &keypair);
    assert_eq!(
        read_value(&path)["body"]["mapping"][0]["notes"],
        Value::String("example exact role mapping".to_string())
    );

    let loaded = load_signed_from_path(&path, &trusted(&[&keypair])).unwrap();

    assert_eq!(loaded, config);
}
