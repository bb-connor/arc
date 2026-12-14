use std::cell::Cell;
use std::str::FromStr;

use chio_core_types::crypto::{KeyId, KeyResolver, KeySet, PublicKey, PUBLIC_KEY_LEN};
use chio_core_types::Keypair;
use chio_did::{DidChio, DidError, DidService, ResolveOptions, RECEIPT_LOG_SERVICE_TYPE};

#[test]
fn did_chio_resolves_through_a_key_set_with_service_metadata(
) -> Result<(), Box<dyn std::error::Error>> {
    let key = Keypair::from_seed(&[9u8; 32]).public_key();
    let keys = KeySet::from_untrusted_keys([key.clone()])?;
    let did = DidChio::for_public_key(&key);
    let options = ResolveOptions::default().with_service(DidService::receipt_log(
        &did,
        0,
        "https://trust.example.com/v1/receipts",
    )?);

    let bound = DidChio::from_str(&did.to_string())?.resolve(&keys)?;

    assert_eq!(bound.did(), &did);
    assert_eq!(bound.public_key().as_bytes(), key.as_bytes());
    let service = &options.services()[0];
    assert_eq!(service.id, format!("{did}#receipt-log"));
    assert_eq!(service.service_type, RECEIPT_LOG_SERVICE_TYPE);
    assert_eq!(
        service.service_endpoint,
        "https://trust.example.com/v1/receipts"
    );
    Ok(())
}

#[test]
fn resolution_binds_the_checked_answer_and_rechecks_each_lookup(
) -> Result<(), Box<dyn std::error::Error>> {
    struct Directory {
        requested: KeyId,
        next: Cell<Option<PublicKey>>,
    }

    impl KeyResolver for Directory {
        fn resolve(&self, id: &KeyId) -> Option<PublicKey> {
            assert_eq!(id, &self.requested);
            self.next.take()
        }
    }

    let enrolled = Keypair::from_seed(&[9; 32]).public_key();
    let did = DidChio::for_public_key(&enrolled);
    let directory = Directory {
        requested: enrolled.id(),
        next: Cell::new(Some(enrolled.clone())),
    };
    let bound = did.resolve(&directory)?;
    assert_eq!(did.resolve(&directory), Err(DidError::Unresolved));

    // Keep the requested id fixed while changing only the final key byte.
    let mut bytes = *enrolled.as_bytes();
    bytes[PUBLIC_KEY_LEN - 1] ^= 1;
    let changed = PublicKey::from_bytes(&bytes)?;
    assert_ne!(changed.id(), enrolled.id());
    directory.next.set(Some(changed));
    assert_eq!(did.resolve(&directory), Err(DidError::KeyMismatch));

    // The original binding and its document keep the exact checked bytes.
    assert_eq!(bound.did(), &did);
    assert_eq!(bound.public_key().as_bytes(), enrolled.as_bytes());
    let document = serde_json::to_value(bound.document(&ResolveOptions::default())?)?;
    let encoded = document["verificationMethod"][0]["publicKeyJwk"]["pub"]
        .as_str()
        .ok_or("expected an AKP public key")?;
    let displayed = PublicKey::from_text(&format!("pk1.{encoded}"))?;
    assert_eq!(displayed.as_bytes(), enrolled.as_bytes());
    Ok(())
}
