use super::*;
use chio_core_types::crypto::PUBLIC_KEY_LEN;

/// Every refusal here is the one invalid-identity error, not an earlier
/// unrelated failure.
fn assert_invalid_identity(result: Result<(), CliError>) {
    match result {
        Err(error) => assert_eq!(error.to_string(), invalid_identity().to_string()),
        Ok(()) => panic!("a mismatched Receipt identity was accepted"),
    }
}

#[test]
fn binding_must_be_the_exact_public_key_text() -> Result<(), CliError> {
    let key = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
    let canonical = key.to_text();
    let check = |bytes: &[u8]| verify_file_receipt_identity(&key, Some(key.id()), bytes);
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
        assert_invalid_identity(check(altered.as_bytes()));
    }
    Ok(())
}

#[test]
fn a_binding_file_never_replaces_an_independent_receipt_slot() -> Result<(), CliError> {
    let local = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
    let other = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
    let binding = local.to_text();
    let check =
        |installed: &PublicKey, id| verify_file_receipt_identity(installed, id, binding.as_bytes());
    assert_invalid_identity(check(&local, None));
    assert_invalid_identity(check(&local, Some(other.id())));
    assert_invalid_identity(check(&other, Some(local.id())));
    assert_invalid_identity(check(&other, Some(other.id())));
    assert_invalid_identity(verify_file_receipt_identity(
        &local,
        Some(local.id()),
        other.to_text().as_bytes(),
    ));
    Ok(())
}
