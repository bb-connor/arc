use std::sync::Arc;

use chio_core::crypto::{SigningMessage, SigningOutcome, PUBLIC_KEY_LEN};

use super::{with_discovery_authority, AuthorityRole, CliError, PublicKey, RoleSigner, Signer};

struct PublicIdentity(Option<PublicKey>);

impl Signer for PublicIdentity {
    fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
        self.0.clone().ok_or(chio_core::Error::UnresolvedSigner {
            role: AuthorityRole::Manifest,
        })
    }

    fn sign(&self, _: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
        panic!("checking discovery authority must not request a signature")
    }
}

#[test]
fn discovery_without_manifest_authority_refuses_before_launch() -> Result<(), chio_core::Error> {
    let pin = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
    let other = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
    let identity = Arc::new(PublicIdentity(Some(pin.clone())));
    let manifest = RoleSigner::new(AuthorityRole::Manifest, identity.clone());
    let wrong_role = RoleSigner::new(AuthorityRole::Receipt, identity);
    let unavailable = RoleSigner::new(AuthorityRole::Manifest, Arc::new(PublicIdentity(None)));
    let mut launches = 0;
    for authority in [
        Err(CliError::cli_other_error("missing discovery Manifest pin")),
        Ok((&wrong_role, &pin)),
        Ok((&manifest, &other)),
        Ok((&unavailable, &pin)),
    ] {
        let result = with_discovery_authority(authority, |_, _| {
            launches += 1;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(launches, 0);
    }

    let result = with_discovery_authority(Ok((&manifest, &pin)), |signer, pinned| {
        assert!(std::ptr::eq(signer, &manifest));
        assert!(std::ptr::eq(pinned, &pin));
        launches += 1;
        Ok(())
    });
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(launches, 1);
    Ok(())
}
