//! Test-only Local slots and a separate Manifest identity chosen before reading the fixture.
#[cfg(unix)]
#[path = "private_fixture.rs"]
mod private_fixture;

pub(super) fn manifest_pin() -> String {
    chio_core::Keypair::from_seed(&[0x74; 32])
        .public_key()
        .to_text()
}

#[cfg(unix)]
pub(super) fn install_local(
    directory: &std::path::Path,
    omit: Option<chio_core::crypto::AuthorityRole>,
) -> std::io::Result<()> {
    use chio_core::crypto::AuthorityRole;

    for (role, digit) in [
        (AuthorityRole::Receipt, b'1'),
        (AuthorityRole::Dispatch, b'2'),
        (AuthorityRole::Capability, b'3'),
    ] {
        if Some(role) == omit {
            continue;
        }
        let mut line = zeroize::Zeroizing::new(Vec::with_capacity(128));
        line.extend_from_slice(b"chio-seed.v1 ");
        line.extend_from_slice(role.as_str().as_bytes());
        line.push(b' ');
        line.extend_from_slice(&[digit; 64]);
        line.push(b'\n');
        let path = directory.join(format!("{}.seed", role.as_str()));
        private_fixture::write_private_file(&path, line.as_slice())?;
    }
    Ok(())
}

/// The kernel role flags for the Local slots under `directory`: each role's
/// seed file and its enrolled key (the seeds `install_local` writes).
pub(super) fn kernel_role_args(directory: &std::path::Path) -> Vec<std::ffi::OsString> {
    let mut args = Vec::new();
    for (role, seed) in [
        ("receipt", 0x11_u8),
        ("dispatch", 0x22),
        ("capability", 0x33),
    ] {
        args.push(format!("--kernel-{role}-seed-file").into());
        args.push(directory.join(format!("{role}.seed")).into_os_string());
        args.push(format!("--kernel-{role}-key").into());
        args.push(
            chio_core::Keypair::from_seed(&[seed; 32])
                .public_key()
                .to_text()
                .into(),
        );
    }
    args
}
