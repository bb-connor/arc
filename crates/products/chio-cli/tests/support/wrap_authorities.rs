//! Test-only Local slots and a separate Manifest identity chosen before reading the fixture.
#[cfg(unix)]
#[path = "role_seed.rs"]
mod role_seed;

pub(super) fn manifest_pin() -> String {
    chio_core::Keypair::from_seed(&[0x74; 32])
        .public_key()
        .to_text()
}

#[cfg(unix)]
pub(super) fn install_local(
    directory: &std::path::Path,
    omit: Option<chio_core::crypto::AuthorityRole>,
) {
    use chio_core::crypto::AuthorityRole;

    for (role, seed) in [
        (AuthorityRole::Receipt, 0x11_u8),
        (AuthorityRole::Dispatch, 0x22),
        (AuthorityRole::Capability, 0x33),
    ] {
        if Some(role) == omit {
            continue;
        }
        role_seed::write_role_seed_file(
            &directory.join(format!("{}.seed", role.as_str())),
            role,
            &[seed; 32],
        );
    }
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
