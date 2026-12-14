use super::{
    parse_keyring_public_key, Digest32, EnterpriseMigrationControl, EnterpriseMigrationHead,
    EnterpriseMigrationKey, EnterpriseMigrationScopeKind, KeyLogVerificationMigrationConfig,
    RecordId,
};
use chio_core::crypto::{PublicKey, PUBLIC_KEY_LEN};

fn public_key(byte: u8) -> Result<PublicKey, String> {
    PublicKey::from_bytes(&[byte; PUBLIC_KEY_LEN]).map_err(|error| error.to_string())
}

fn config(signers: Vec<PublicKey>) -> Result<KeyLogVerificationMigrationConfig, String> {
    let deployment_id = RecordId::new("keyring.public.inputs").map_err(|_| "invalid deployment")?;
    let key = EnterpriseMigrationKey {
        deployment_id: deployment_id.clone(),
        scope_kind: EnterpriseMigrationScopeKind::Deployment,
        scope_id: deployment_id.clone(),
        control: EnterpriseMigrationControl::KeyLogVerification,
    };
    Ok(KeyLogVerificationMigrationConfig {
        state_database_path: Default::default(),
        deployment_id,
        trusted_transition_signers: signers,
        heads: vec![EnterpriseMigrationHead {
            key,
            transition_digest: Digest32::new([1; 32]),
        }],
    })
}

#[test]
fn keyring_public_inputs_require_exact_pk1_text() -> Result<(), String> {
    let key = public_key(0xff)?;
    let text = key.to_text();
    let parsed = parse_keyring_public_key(&text).map_err(|error| error.to_string())?;
    assert_eq!(parsed.as_bytes(), key.as_bytes());
    for invalid in [
        "00".repeat(32),
        "00".repeat(PUBLIC_KEY_LEN),
        text.replacen("pk1.", "PK1.", 1),
        text.replacen("pk1.", "sk1.", 1),
        text.replacen('_', "/", 1),
        text.replacen('_', "+", 1),
        text.replacen('_', "=", 1),
        text.replacen('_', "", 1),
        format!(" {text}"),
        format!("{text}\n"),
        format!("{text}="),
    ] {
        assert!(parse_keyring_public_key(&invalid).is_err());
    }
    Ok(())
}

#[test]
fn migration_signers_require_strict_full_key_byte_order() -> Result<(), String> {
    let left = public_key(3)?;
    let right = public_key(208)?;
    assert!(left.as_bytes() < right.as_bytes());
    assert!(left.to_text() > right.to_text());
    assert!(left.id() > right.id());
    assert!(config(vec![left.clone(), right.clone()])?
        .validated_key()
        .is_ok());
    assert!(config(vec![right, left.clone()])?.validated_key().is_err());
    assert!(config(vec![left.clone(), left])?.validated_key().is_err());
    Ok(())
}

#[test]
fn migration_signers_still_require_bounds_and_one_exact_valid_head() -> Result<(), String> {
    assert!(config(vec![])?.validated_key().is_err());
    let keys = (0u8..16).map(public_key).collect::<Result<Vec<_>, _>>()?;
    let mut input = config(keys)?;
    assert!(input.validated_key().is_ok());
    input.trusted_transition_signers.push(public_key(17)?);
    assert!(input.validated_key().is_err());

    let mut input = config(vec![public_key(3)?])?;
    assert!(input.validated_key().is_ok());
    let mut head = input.heads.pop().ok_or("missing deployment head")?;
    input.heads.push(head.clone());
    input.heads.push(head.clone());
    assert!(input.validated_key().is_err());
    input.heads.clear();
    assert!(input.validated_key().is_err());
    head.key.scope_id = RecordId::new("other.deployment").map_err(|_| "invalid deployment")?;
    input.heads.push(head.clone());
    assert!(input.validated_key().is_err());
    head.key.scope_id = input.deployment_id.clone();
    head.transition_digest = Digest32::new([0; 32]);
    input.heads = vec![head];
    assert!(input.validated_key().is_err());
    Ok(())
}
