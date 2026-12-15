use super::{
    parse_keyring_public_key, Digest32, EnterpriseMigrationControl, EnterpriseMigrationHead,
    EnterpriseMigrationKey, EnterpriseMigrationScopeKind, KeyLogVerificationMigrationConfig,
    RecordId,
};
use chio_core::crypto::{PublicKey, PUBLIC_KEY_LEN};

const SIGNER_ORDER: &str =
    "key-log migration transition signers must be nonempty, bounded, sorted, and unique";
const ONE_HEAD: &str = "key-log migration requires one exact externally anchored deployment head";

/// The refusal text of a result that must fail.
fn refusal<T>(result: Result<T, crate::CliError>) -> Result<String, String> {
    match result {
        Ok(_) => Err("input was accepted".to_owned()),
        Err(error) => Ok(error.to_string()),
    }
}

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
        let parser = PublicKey::from_text(&invalid)
            .err()
            .ok_or("the pk1 parser accepted the input")?
            .to_string();
        assert!(refusal(parse_keyring_public_key(&invalid))?.contains(&parser));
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
    assert!(refusal(config(vec![right, left.clone()])?.validated_key())?.contains(SIGNER_ORDER));
    assert!(refusal(config(vec![left.clone(), left])?.validated_key())?.contains(SIGNER_ORDER));
    Ok(())
}

#[test]
fn migration_signers_still_require_bounds_and_one_exact_valid_head() -> Result<(), String> {
    assert!(refusal(config(vec![])?.validated_key())?.contains(SIGNER_ORDER));
    let keys = (0u8..16).map(public_key).collect::<Result<Vec<_>, _>>()?;
    let mut input = config(keys)?;
    assert!(input.validated_key().is_ok());
    input.trusted_transition_signers.push(public_key(17)?);
    assert!(refusal(input.validated_key())?.contains(SIGNER_ORDER));

    let mut input = config(vec![public_key(3)?])?;
    assert!(input.validated_key().is_ok());
    let mut head = input.heads.pop().ok_or("missing deployment head")?;
    input.heads.push(head.clone());
    input.heads.push(head.clone());
    assert!(refusal(input.validated_key())?.contains(ONE_HEAD));
    input.heads.clear();
    assert!(refusal(input.validated_key())?.contains(ONE_HEAD));
    head.key.scope_id = RecordId::new("other.deployment").map_err(|_| "invalid deployment")?;
    input.heads.push(head.clone());
    assert!(refusal(input.validated_key())?.contains(ONE_HEAD));
    head.key.scope_id = input.deployment_id.clone();
    head.transition_digest = Digest32::new([0; 32]);
    input.heads = vec![head];
    assert!(refusal(input.validated_key())?.contains(ONE_HEAD));
    Ok(())
}
