use std::str::FromStr;

use chio_core_types::crypto::KeySet;
use chio_core_types::Keypair;
use chio_did::{DidChio, DidService, ResolveOptions, RECEIPT_LOG_SERVICE_TYPE};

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
