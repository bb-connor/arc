//! The process default provider is process-wide, so this test has its own
//! binary.

use chio_tls::install_process_default;
use chio_tls::rustls::crypto::CryptoProvider;
use chio_tls::rustls::NamedGroup;

#[test]
fn install_process_default_is_idempotent_and_installs_external(
) -> Result<(), Box<dyn std::error::Error>> {
    install_process_default()?;
    install_process_default()?;
    let installed = CryptoProvider::get_default().ok_or("no process default provider")?;
    let groups: Vec<NamedGroup> = installed
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(
        groups,
        vec![NamedGroup::X25519MLKEM768, NamedGroup::secp384r1MLKEM1024]
    );
    Ok(())
}
