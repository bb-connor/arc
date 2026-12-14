use super::execution_nonce_coordinator_id;

#[test]
fn durable_nonce_identity_matches_independent_classical_vector(
) -> Result<(), Box<dyn std::error::Error>> {
    let key = chio_core::Keypair::from_seed(&[73; 32]).public_key();
    assert_eq!(
        key.to_hex(),
        "772c8a442b7db06e166cfbc1ccbcbcde6f3eba76a4e98ef3ffc519502237d6ef"
    );
    let identity = execution_nonce_coordinator_id(&key)?;
    assert_eq!(
        identity.as_str(),
        "kernel:a2766fcf82255578a2e29684bbe00d87e6bcc7d0336f3eb6cb7e73fd1e32926a"
    );
    assert_eq!(execution_nonce_coordinator_id(&key)?, identity);
    assert_eq!(identity.as_str().len(), 71);
    Ok(())
}
