use super::execution_nonce_coordinator_id;
use chio_core::crypto::sha256_hex;

#[test]
fn durable_nonce_identity_matches_independent_derivation() -> Result<(), Box<dyn std::error::Error>>
{
    let key = chio_core::Keypair::from_seed(&[73; 32]).public_key();
    let mut key_id_preimage = b"chio.key-id.v1\0pk1\0".to_vec();
    key_id_preimage.extend_from_slice(key.as_bytes());
    let key_id_hex = sha256_hex(&key_id_preimage);
    assert_eq!(key.id().to_hex(), key_id_hex);

    let mut identity_preimage = b"chio.admission-coordinator-signing-identity.v1\0".to_vec();
    identity_preimage.extend_from_slice(key_id_hex.as_bytes());
    let expected = format!("kernel:{}", sha256_hex(&identity_preimage));

    let identity = execution_nonce_coordinator_id(&key)?;
    assert_eq!(identity.as_str(), expected);
    assert_eq!(execution_nonce_coordinator_id(&key)?, identity);
    assert_eq!(identity.as_str().len(), 71);
    Ok(())
}
