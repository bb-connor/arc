#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chio_bedrock_converse_adapter::iam_principals::{self, MAX_IAM_PRINCIPALS_FILE_BYTES};
use chio_bedrock_converse_adapter::{
    transport, BedrockAdapter, BedrockAdapterConfig, BedrockCallerIdentity,
    IamPrincipalConfigError, IamPrincipalMapping, IamPrincipalsConfig, TrustedIamPrincipalsKeys,
};
use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner, Signature, SIGNATURE_LEN};
use chio_core::receipt::lineage::SignedExportEnvelope;
use chio_tool_call_fabric::bedrock_iam::SignedIamPrincipalsConfig;
use chio_tool_call_fabric::Principal;
use serde_json::json;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn base_config() -> BedrockAdapterConfig {
    BedrockAdapterConfig::new(
        "bedrock-1",
        "Bedrock Converse",
        "0.1.0",
        chio_core::Keypair::generate().public_key().id(),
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

fn operator_key() -> Keypair {
    Keypair::from_seed(&[41; 32])
}

fn trusted() -> TrustedIamPrincipalsKeys {
    TrustedIamPrincipalsKeys::new(vec![operator_key().public_key()]).unwrap()
}

fn config(pattern: &str, owner: &str) -> IamPrincipalsConfig {
    IamPrincipalsConfig {
        config_version: 1,
        default_action: "deny".to_string(),
        mapping: vec![IamPrincipalMapping {
            match_pattern: pattern.to_string(),
            owner: owner.to_string(),
            notes: None,
        }],
    }
}

fn write_file(name: &str, bytes: &[u8]) -> PathBuf {
    let path = temp_dir(name).join("iam_principals.json");
    fs::write(&path, bytes).unwrap();
    path
}

/// An envelope over `body` naming `signer` with signature bytes that verify
/// under no key.
fn unsigned_envelope(body: IamPrincipalsConfig, signer: &Keypair) -> SignedIamPrincipalsConfig {
    SignedExportEnvelope {
        body,
        signer: signer.public_key().id(),
        signature: Signature::from_bytes(&[7u8; SIGNATURE_LEN]).unwrap(),
    }
}

fn resolve(
    config: &IamPrincipalsConfig,
    arn: &str,
    account: &str,
) -> Result<iam_principals::ResolvedBedrockPrincipal, IamPrincipalConfigError> {
    iam_principals::resolve(config, &BedrockCallerIdentity::new(arn, account))
}

#[test]
fn exact_role_match_resolves_principal_owner() {
    let resolved = resolve(
        &config("arn:aws:iam::123456789012:role/ChioAgentRole", "team-alpha"),
        "arn:aws:iam::123456789012:role/ChioAgentRole",
        "123456789012",
    )
    .unwrap();

    assert_eq!(resolved.owner, "team-alpha");
    assert_eq!(
        resolved.matched_pattern,
        "arn:aws:iam::123456789012:role/ChioAgentRole"
    );
    assert_eq!(
        resolved.principal(),
        Principal::BedrockIam {
            caller_arn: "arn:aws:iam::123456789012:role/ChioAgentRole".to_string(),
            account_id: "123456789012".to_string(),
            assumed_role_session_arn: None,
        }
    );
}

#[test]
fn account_wildcard_match_resolves_caller() {
    let resolved = resolve(
        &config("arn:aws:iam::987654321098:*", "team-providence"),
        "arn:aws:iam::987654321098:user/Alice",
        "987654321098",
    )
    .unwrap();

    assert_eq!(resolved.owner, "team-providence");
    assert_eq!(resolved.caller_arn, "arn:aws:iam::987654321098:user/Alice");
}

#[test]
fn assumed_role_session_match_preserves_role_and_session_arns() {
    let resolved = resolve(
        &config(
            "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/*",
            "team-alpha",
        ),
        "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1",
        "123456789012",
    )
    .unwrap();

    assert_eq!(resolved.owner, "team-alpha");
    assert_eq!(
        resolved.principal(),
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
    let err = resolve(
        &config("arn:aws:iam::123456789012:role/ChioAgentRole", "team-alpha"),
        "arn:aws:iam::123456789012:role/OtherRole",
        "123456789012",
    )
    .expect_err("unmapped caller");

    assert!(matches!(
        err,
        IamPrincipalConfigError::PrincipalUnknown { .. }
    ));
    assert!(err.to_string().contains("unmapped"));
}

/// Needs `chio.bedrock.iam-principals.v1` registered under `OperatorConfig`.
#[test]
fn signed_mapping_round_trips_through_the_adapter() {
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(operator_key()));
    let envelope = SignedExportEnvelope::sign(
        config("arn:aws:iam::123456789012:role/ChioAgentRole", "team-alpha"),
        &signer,
    )
    .expect("OperatorConfig signs the registered IAM principals schema");
    let path = write_file("signed", &serde_json::to_vec(&envelope).unwrap());

    let adapter = BedrockAdapter::new_with_signed_iam_principals_config(
        base_config(),
        Arc::new(transport::MockTransport::new()),
        BedrockCallerIdentity::new(
            "arn:aws:iam::123456789012:role/ChioAgentRole",
            "123456789012",
        ),
        path,
        &trusted(),
    )
    .unwrap();

    assert_eq!(adapter.principal_owner(), Some("team-alpha"));
}

#[test]
fn empty_trusted_set_refuses_before_reading() {
    let empty = TrustedIamPrincipalsKeys::new(Vec::new()).unwrap();
    // The path does not exist; an empty set must refuse before any read.
    let path = temp_dir("empty").join("absent.json");
    let err = iam_principals::load_signed_from_path(&path, &empty).expect_err("empty set");

    assert!(matches!(
        err,
        IamPrincipalConfigError::TrustedSignerSetEmpty
    ));
    assert!(err
        .to_string()
        .starts_with("bedrock_iam_principals_trusted_signers_unconfigured"));
}

#[test]
fn missing_config_fails_closed() {
    let path = temp_dir("missing").join("iam_principals.json");
    let err = iam_principals::load_signed_from_path(&path, &trusted()).expect_err("missing");

    assert!(matches!(err, IamPrincipalConfigError::MissingConfig { .. }));
}

#[test]
fn untrusted_signer_refuses_without_evaluating_the_signature() {
    // The signature bytes verify under no key; the refusal must name the
    // signer, not the signature.
    let stranger = Keypair::from_seed(&[42; 32]);
    let envelope = unsigned_envelope(config("arn:aws:iam::1:*", "team"), &stranger);
    let path = write_file("untrusted", &serde_json::to_vec(&envelope).unwrap());
    let err = iam_principals::load_signed_from_path(&path, &trusted()).expect_err("untrusted");

    assert!(matches!(
        err,
        IamPrincipalConfigError::SignerNotTrusted { .. }
    ));
    assert!(err
        .to_string()
        .starts_with("bedrock_iam_principals_signer_untrusted"));
}

#[test]
fn bad_signature_from_a_trusted_signer_is_rejected() {
    let envelope = unsigned_envelope(
        config("arn:aws:iam::123456789012:*", "team"),
        &operator_key(),
    );
    let path = write_file("bad-signature", &serde_json::to_vec(&envelope).unwrap());
    let err = iam_principals::load_signed_from_path(&path, &trusted()).expect_err("bad sig");

    assert!(matches!(err, IamPrincipalConfigError::SignatureRejected));
}

#[test]
fn signer_outside_operator_config_cannot_sign_the_mapping() {
    let receipt = RoleSigner::new(AuthorityRole::Receipt, Arc::new(operator_key()));
    assert!(SignedExportEnvelope::sign(config("arn:aws:iam::1:*", "team"), &receipt).is_err());
}

#[test]
fn missing_mapping_member_is_not_an_envelope() {
    let envelope = serde_json::to_value(unsigned_envelope(
        config("arn:aws:iam::1:*", "team"),
        &operator_key(),
    ))
    .unwrap();
    let mut body = envelope["body"].clone();
    body.as_object_mut().unwrap().remove("mapping");
    let mut without = envelope.clone();
    without["body"] = body;
    let path = write_file("no-mapping", &serde_json::to_vec(&without).unwrap());
    let err = iam_principals::load_signed_from_path(&path, &trusted()).expect_err("no mapping");

    assert!(matches!(err, IamPrincipalConfigError::Envelope { .. }));
}

#[test]
fn unknown_body_fields_are_not_an_envelope() {
    let mut envelope = serde_json::to_value(unsigned_envelope(
        config("arn:aws:iam::1:*", "team"),
        &operator_key(),
    ))
    .unwrap();
    envelope["body"]["allow_all"] = json!(true);
    let path = write_file("unknown-field", &serde_json::to_vec(&envelope).unwrap());
    let err = iam_principals::load_signed_from_path(&path, &trusted()).expect_err("unknown");

    assert!(matches!(err, IamPrincipalConfigError::Envelope { .. }));
}

#[test]
fn a_duplicate_envelope_member_is_not_an_envelope() {
    let envelope = unsigned_envelope(
        config("arn:aws:iam::123456789012:*", "team"),
        &operator_key(),
    );
    let text = serde_json::to_string(&envelope).unwrap();
    let signer = serde_json::to_string(&envelope.signer).unwrap();
    // The first signer names a stranger; the last names the trusted operator.
    let stranger = serde_json::to_string(&Keypair::from_seed(&[42; 32]).public_key().id()).unwrap();
    let duplicated = format!("{{\"signer\":{stranger},{}", &text[1..]);
    assert!(duplicated.contains(&signer));
    let path = write_file("duplicate-member", duplicated.as_bytes());
    let err = iam_principals::load_signed_from_path(&path, &trusted()).expect_err("duplicate");

    assert!(matches!(err, IamPrincipalConfigError::Envelope { .. }));
}

#[test]
fn oversize_file_is_refused_before_parsing() {
    let len = usize::try_from(MAX_IAM_PRINCIPALS_FILE_BYTES).unwrap() + 1;
    let path = write_file("oversize", &vec![b' '; len]);
    let err = iam_principals::load_signed_from_path(&path, &trusted()).expect_err("oversize");

    assert!(matches!(err, IamPrincipalConfigError::TooLarge { .. }));
}

#[test]
fn invalid_default_action_fails_validation() {
    let mut body = config("arn:aws:iam::123456789012:role/ChioAgentRole", "team-alpha");
    body.default_action = "allow".to_string();

    assert!(body.validate().is_err());
}
