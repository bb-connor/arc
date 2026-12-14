use super::{matches_executor_subject, ActiveResponseExecutorAuthorityIdentity};
use chio_core_types::crypto::Keypair;

#[test]
fn plan_subject_must_name_the_configured_executor_key() -> Result<(), Box<dyn std::error::Error>> {
    let key = Keypair::from_seed(&[23; 32]).public_key();
    let other = Keypair::from_seed(&[24; 32]).public_key();
    let identity = ActiveResponseExecutorAuthorityIdentity::new(key.clone(), 9)?;

    assert!(matches_executor_subject(&key.id().to_hex(), &identity));
    assert!(!matches_executor_subject(&other.id().to_hex(), &identity));
    assert!(!matches_executor_subject(
        identity.authority_id(),
        &identity
    ));
    assert!(!matches_executor_subject(&key.to_text(), &identity));
    Ok(())
}

#[test]
fn executor_subject_rejects_noncanonical_key_ids() -> Result<(), Box<dyn std::error::Error>> {
    let key = Keypair::from_seed(&[25; 32]).public_key();
    let id = key.id().to_hex();
    let identity = ActiveResponseExecutorAuthorityIdentity::new(key, 9)?;

    for malformed in [
        id.to_ascii_uppercase(),
        format!("0x{id}"),
        format!(" {id}"),
        format!("{id}\n"),
        id[1..].to_owned(),
        format!("g{}", &id[1..]),
    ] {
        assert!(!matches_executor_subject(&malformed, &identity));
    }
    Ok(())
}
