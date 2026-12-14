use super::*;
use chio_core_types::crypto::PUBLIC_KEY_LEN;

#[test]
fn binding_must_be_the_exact_public_key_text() -> Result<(), CliError> {
    let key = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
    let canonical = key.to_text();
    let check = |bytes: &[u8]| verify_file_receipt_identity(&key, &key, Some(key.id()), bytes);
    check(canonical.as_bytes())?;
    for altered in [
        String::new(),
        key.id().to_hex(),
        format!(" {canonical}"),
        format!("{canonical} "),
        format!("{canonical}\n"),
        format!("{canonical}\r\n"),
        format!("{canonical}="),
    ] {
        assert!(check(altered.as_bytes()).is_err());
    }
    Ok(())
}

#[test]
fn matching_local_files_never_replace_an_independent_receipt_slot() -> Result<(), CliError> {
    let local = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
    let other = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
    let binding = local.to_text();
    let check = |installed: &PublicKey, id| {
        verify_file_receipt_identity(&local, installed, id, binding.as_bytes())
    };
    assert!(check(&local, None).is_err());
    assert!(check(&local, Some(other.id())).is_err());
    assert!(check(&other, Some(local.id())).is_err());
    assert!(check(&other, Some(other.id())).is_err());
    assert!(verify_file_receipt_identity(
        &local,
        &local,
        Some(local.id()),
        other.to_text().as_bytes(),
    )
    .is_err());
    Ok(())
}
