use super::*;
use zeroize::Zeroizing;

fn present(role: AuthorityRole, digit: u8) -> Result<RoleSeed, CliError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        chio_keyring::seed_file::SEED_FILE_MAX_BYTES,
    ));
    bytes.extend_from_slice(b"chio-seed.v1 ");
    bytes.extend_from_slice(role.as_str().as_bytes());
    bytes.push(b' ');
    bytes.extend_from_slice(&[digit; 64]);
    bytes.push(b'\n');
    Ok(RoleSeed::parse(&bytes)?)
}

#[test]
fn role_seed_directory_returns_none_for_an_absent_role_and_err_for_a_wrong_binding(
) -> Result<(), SeedSourceError> {
    let directory = RoleSeedDirectory::new("operator");
    let role = AuthorityRole::Dispatch;
    let absent = directory.read_slot(role, |path, binding| {
        assert_eq!(path, Path::new("operator/dispatch.seed"));
        assert_eq!(binding, SeedBinding::Role(role));
        Err(CliError::MissingSeed {
            binding,
            path: path.into(),
        })
    })?;
    assert!(absent.is_none());
    assert!(directory
        .read_slot(role, |_, _| present(AuthorityRole::Receipt, b'1'))
        .is_err());
    assert!(directory
        .read_slot(role, |_, _| Err(CliError::Io(
            std::io::ErrorKind::PermissionDenied.into()
        )))
        .is_err());
    assert!(directory
        .read_slot(role, |_, binding| Err(CliError::MissingSeed {
            binding,
            path: "other.seed".into()
        }))
        .is_err());
    Ok(())
}

#[test]
fn directory_cannot_read_unrelated_roles_or_implicitly_use_the_working_directory() {
    let directory = RoleSeedDirectory::new("operator");
    let empty = RoleSeedDirectory::new("");
    for role in AuthorityRole::ALL {
        if !AuthorityProfile::All.requires(role) {
            assert!(directory
                .read_slot(role, |_, _| panic!("unexpected read"))
                .is_err());
        }
        assert!(empty
            .read_slot(role, |_, _| panic!("unexpected read"))
            .is_err());
    }
}

#[test]
fn kernel_from_seeds_reports_missing_seed_from_the_directory() {
    struct Partial(RoleSeedDirectory);
    impl AuthoritySeedSource<RoleSigner> for Partial {
        fn seed(&self, role: AuthorityRole) -> Result<Option<RoleSigner>, SeedSourceError> {
            self.0.read_slot(role, |path, binding| {
                if role == AuthorityRole::Dispatch {
                    Err(CliError::MissingSeed {
                        binding,
                        path: path.into(),
                    })
                } else {
                    present(role, b'1')
                }
            })
        }
    }
    assert!(matches!(
        KernelAuthorities::from_role_seeds(
            &Partial(RoleSeedDirectory::new("operator")),
            AuthorityProfile::Local
        ),
        Err(KernelAuthoritiesError::MissingSeed {
            role: AuthorityRole::Dispatch
        })
    ));
}

#[test]
fn directory_preserves_every_requested_identity() -> Result<(), Box<dyn std::error::Error>> {
    use chio_core::crypto::Signer;
    let directory = RoleSeedDirectory::new("operator");
    for role in AuthorityRole::ALL {
        if !AuthorityProfile::All.requires(role) {
            continue;
        }
        let file = present(role, b'3')?;
        let expected = file.key_id();
        let signer = directory
            .read_slot(role, |path, binding| {
                assert_eq!(
                    path,
                    Path::new("operator").join(format!("{}.seed", role.as_str()))
                );
                assert_eq!(binding, SeedBinding::Role(role));
                Ok(file)
            })?
            .ok_or(SeedSourceError)?;
        assert_eq!(signer.role(), role);
        assert_eq!(signer.public_key()?.id(), expected);
        assert!(directory
            .read_slot(role, |path, _| Err(CliError::MissingSeed {
                binding: SeedBinding::KeyLogBootstrap,
                path: path.into()
            }))
            .is_err());
    }
    Ok(())
}
