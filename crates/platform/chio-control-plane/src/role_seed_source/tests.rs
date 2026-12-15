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
    assert!(matches!(
        directory.read_slot(role, |_, _| present(AuthorityRole::Receipt, b'1')),
        Err(SeedSourceError)
    ));
    assert!(matches!(
        directory.read_slot(role, |_, _| Err(CliError::Io(
            std::io::ErrorKind::PermissionDenied.into()
        ))),
        Err(SeedSourceError)
    ));
    assert!(matches!(
        directory.read_slot(role, |_, binding| Err(CliError::MissingSeed {
            binding,
            path: "other.seed".into()
        })),
        Err(SeedSourceError)
    ));
    Ok(())
}

#[test]
fn directory_cannot_read_unrelated_roles_or_implicitly_use_the_working_directory() {
    let directory = RoleSeedDirectory::new("operator");
    let empty = RoleSeedDirectory::new("");
    for role in AuthorityRole::ALL {
        if !AuthorityProfile::All.requires(role) {
            assert!(matches!(
                directory.read_slot(role, |_, _| panic!("unexpected read")),
                Err(SeedSourceError)
            ));
        }
        assert!(matches!(
            empty.read_slot(role, |_, _| panic!("unexpected read")),
            Err(SeedSourceError)
        ));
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
        assert!(matches!(
            directory.read_slot(role, |path, _| Err(CliError::MissingSeed {
                binding: SeedBinding::KeyLogBootstrap,
                path: path.into()
            })),
            Err(SeedSourceError)
        ));
    }
    Ok(())
}

#[test]
fn pinned_loader_uses_the_requested_role_filename_and_binding() -> Result<(), CliError> {
    let directory = RoleSeedDirectory::new("operator");
    for (role, digit, filename) in [
        (AuthorityRole::Manifest, b'1', "manifest.seed"),
        (AuthorityRole::Receipt, b'2', "receipt.seed"),
        (AuthorityRole::OperatorConfig, b'3', "operator_config.seed"),
        (AuthorityRole::Capability, b'4', "capability.seed"),
        (AuthorityRole::KeyLogOperator, b'5', "key_log_operator.seed"),
        (
            AuthorityRole::KeyLogTimeAnchor,
            b'6',
            "key_log_time_anchor.seed",
        ),
    ] {
        let expected = present(role, digit)?.public_key();
        let enrolled = DisjointRoleKeys::from_pins([(role, expected.clone())])?;
        let signer = directory.read_pinned(role, &expected, &enrolled, |path, binding| {
            assert_eq!(
                path.as_os_str(),
                Path::new("operator").join(filename).as_os_str()
            );
            assert_eq!(binding, SeedBinding::Role(role));
            present(role, digit)
        })?;
        let loaded = signer.public_key()?;
        assert_eq!(signer.role(), role);
        assert_eq!(loaded.id(), expected.id());
        assert!(loaded.as_bytes() == expected.as_bytes());
    }
    Ok(())
}

#[test]
fn empty_directory_and_exempt_roles_refuse_before_reading() -> Result<(), CliError> {
    for (dir, role, message) in [
        (
            "",
            AuthorityRole::OperatorConfig,
            "a role seed directory is required",
        ),
        (
            "operator",
            AuthorityRole::ExemptJws,
            "exempt signing roles cannot use the pinned wrapper loader",
        ),
        (
            "operator",
            AuthorityRole::ExemptDsse,
            "exempt signing roles cannot use the pinned wrapper loader",
        ),
    ] {
        let expected = present(role, b'7')?.public_key();
        let enrolled = DisjointRoleKeys::from_pins([(role, expected.clone())])?;
        match RoleSeedDirectory::new(dir)
            .read_pinned(role, &expected, &enrolled, |_, _| panic!("unexpected read"))
        {
            Ok(_) => return Err(CliError::cli_other_error(format!("{role:?} was loaded"))),
            Err(error) => assert!(error.to_string().contains(message), "{error}"),
        }
    }
    Ok(())
}

#[test]
fn absent_or_swapped_role_enrollment_refuses_before_reading() -> Result<(), CliError> {
    let role = AuthorityRole::Manifest;
    let expected = present(role, b'a')?.public_key();
    let other = present(AuthorityRole::Receipt, b'b')?.public_key();
    let directory = RoleSeedDirectory::new("operator");
    for enrollment in [
        DisjointRoleKeys::from_pins([])?,
        DisjointRoleKeys::from_pins([(role, other.clone())])?,
        DisjointRoleKeys::from_pins([(role, other), (AuthorityRole::Receipt, expected.clone())])?,
    ] {
        assert!(matches!(
            directory.read_pinned(role, &expected, &enrollment, |_, _| panic!(
                "unexpected read"
            )),
            Err(CliError::Core(chio_core::Error::SignerKeyMismatch))
        ));
    }
    Ok(())
}

#[test]
fn pinned_loader_rejects_a_swapped_label_and_another_enrolled_key() -> Result<(), CliError> {
    let role = AuthorityRole::KeyLogOperator;
    let expected = present(role, b'c')?.public_key();
    let alternate = present(role, b'd')?.public_key();
    let enrolled = DisjointRoleKeys::from_pins([(role, expected.clone()), (role, alternate)])?;
    let directory = RoleSeedDirectory::new("operator");
    assert!(matches!(
        directory.read_pinned(role, &expected, &enrolled, |_, _| present(
            AuthorityRole::KeyLogTimeAnchor,
            b'c'
        )),
        Err(CliError::SeedFile(
            chio_keyring::seed_file::SeedFileError::BindingMismatch {
                expected: SeedBinding::Role(AuthorityRole::KeyLogOperator),
                found: SeedBinding::Role(AuthorityRole::KeyLogTimeAnchor),
            }
        ))
    ));
    assert!(matches!(
        directory.read_pinned(role, &expected, &enrolled, |_, _| present(role, b'd')),
        Err(CliError::Core(chio_core::Error::SignerKeyMismatch))
    ));
    Ok(())
}

#[test]
fn pinned_loader_retains_typed_custody_failures() -> Result<(), CliError> {
    let role = AuthorityRole::OperatorConfig;
    let expected = present(role, b'e')?.public_key();
    let enrolled = DisjointRoleKeys::from_pins([(role, expected.clone())])?;
    let directory = RoleSeedDirectory::new("operator");
    let absent = directory.read_pinned(role, &expected, &enrolled, |path, binding| {
        Err(CliError::MissingSeed {
            binding,
            path: path.into(),
        })
    });
    assert!(matches!(
        absent,
        Err(CliError::MissingSeed { binding, path })
            if binding == SeedBinding::Role(role) && path == Path::new("operator/operator_config.seed")
    ));
    assert!(matches!(
        directory.read_pinned(role, &expected, &enrolled, |_, _| present(role, b'g')),
        Err(CliError::SeedFile(
            chio_keyring::seed_file::SeedFileError::Malformed
        ))
    ));
    let denied = directory.read_pinned(role, &expected, &enrolled, |_, _| {
        Err(CliError::Io(std::io::ErrorKind::PermissionDenied.into()))
    });
    assert!(matches!(
        denied,
        Err(CliError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied
    ));
    Ok(())
}
