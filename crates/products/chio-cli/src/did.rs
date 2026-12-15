use std::str::FromStr;

use chio_core::crypto::{KeySet, PublicKey};
use chio_did::{DidChio, DidService, ResolveOptions};

use crate::CliError;

fn did_error(error: chio_did::DidError) -> CliError {
    CliError::cli_other_error(error.to_string())
}

/// The DID that `public_key` names, checked against an expected DID when
/// one is given. The key is resolved through a key set built from that one
/// key, so the DID binds only a key whose id it names.
fn bound_did(did: Option<&str>, public_key: &PublicKey) -> Result<chio_did::BoundDid, CliError> {
    let did = match did {
        Some(value) => DidChio::from_str(value).map_err(did_error)?,
        None => DidChio::for_public_key(public_key),
    };
    let keys = KeySet::from_untrusted_keys([public_key.clone()])?;
    did.resolve(&keys).map_err(did_error)
}

pub(crate) fn cmd_did_resolve(
    did: Option<&str>,
    public_key: &PublicKey,
    receipt_log_urls: &[String],
    passport_status_urls: &[String],
    _json_output: bool,
) -> Result<(), CliError> {
    let bound = bound_did(did, public_key)?;
    let mut options = ResolveOptions::default();
    for (index, url) in receipt_log_urls.iter().enumerate() {
        options = options
            .with_service(DidService::receipt_log(bound.did(), index, url).map_err(did_error)?);
    }
    for (index, url) in passport_status_urls.iter().enumerate() {
        options = options
            .with_service(DidService::passport_status(bound.did(), index, url).map_err(did_error)?);
    }
    let document = bound.document(&options).map_err(did_error)?;
    println!("{}", serde_json::to_string_pretty(&document)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::Keypair;

    #[test]
    fn the_did_binds_only_the_key_it_names() -> Result<(), CliError> {
        let key = Keypair::from_seed(&[61; 32]).public_key();
        let named = DidChio::for_public_key(&key);
        assert_eq!(bound_did(None, &key)?.did(), &named);
        assert_eq!(
            bound_did(Some(&named.to_string()), &key)?.public_key(),
            &key
        );

        let other = DidChio::for_public_key(&Keypair::from_seed(&[62; 32]).public_key());
        let refused = match bound_did(Some(&other.to_string()), &key) {
            Ok(_) => return Err(CliError::cli_other_error("a foreign DID was bound")),
            Err(error) => error.to_string(),
        };
        assert!(
            refused.contains(&chio_did::DidError::Unresolved.to_string()),
            "{refused}"
        );
        let malformed = match bound_did(Some("did:chio:ABC"), &key) {
            Ok(_) => return Err(CliError::cli_other_error("a malformed DID was bound")),
            Err(error) => error.to_string(),
        };
        assert!(
            malformed.contains(&chio_did::DidError::InvalidMethodSpecificId.to_string()),
            "{malformed}"
        );
        Ok(())
    }
}
