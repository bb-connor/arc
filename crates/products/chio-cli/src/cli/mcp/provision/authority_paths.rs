//! Keep provisioning authority outside the grants of both discovery and tools.
use super::{CliError, ProvisionProfile, ProvisionedCeilings};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

fn require_disjoint(allowed: &Path, forbidden: &Path) -> Result<(), CliError> {
    if allowed.starts_with(forbidden) || forbidden.starts_with(allowed) {
        return Err(CliError::with_source(
            &chio_errors::_generated::error_codes::CAPABILITY_SCOPE_EXCEEDED,
            chio_cage::CageError::ForbiddenPathOverlap {
                allowed: allowed.to_owned(),
                forbidden: forbidden.to_owned(),
            },
        ));
    }
    Ok(())
}

pub(super) fn protect(
    profile: &mut ProvisionProfile,
    output: &Path,
    runtime: &Path,
    seed_dir: &Path,
    pin_file: &Path,
) -> Result<(), CliError> {
    // Check before inserting into the set, which would hide coincident paths.
    let anchor = profile.receipt_rollback_anchor_root.as_path();
    for location in [output, runtime, anchor] {
        require_disjoint(location, seed_dir)?;
        require_disjoint(location, pin_file)?;
    }
    // A distinct registration may live under the seed root. It cannot name
    // a seed or one of its containing directories, including the root itself.
    for name in [
        super::MANIFEST_SEED_FILE,
        super::CAGE_POLICY_SEED_FILE,
        super::MIGRATION_SEED_FILE,
        super::RECEIPT_SEED_FILE,
        super::CONTROL_AUTHORITY_SEED_FILE,
        super::DISCOVERY_SEED_FILE,
    ] {
        require_disjoint(pin_file, &seed_dir.join(name))?;
    }

    profile
        .ceilings
        .forbidden_paths
        .extend([output, runtime, anchor, seed_dir, pin_file].map(Path::to_path_buf));
    for grant in profile
        .ceilings
        .read_paths
        .iter()
        .chain(&profile.ceilings.write_paths)
    {
        for forbidden in &profile.ceilings.forbidden_paths {
            require_disjoint(grant, forbidden)?;
        }
    }
    Ok(())
}

pub(super) fn existing(profile: &ProvisionProfile) -> Result<BTreeSet<PathBuf>, CliError> {
    // Fresh provisioning has not published output/runtime directories yet.
    // Lexical overlap is rejected above even for those future authority paths.
    let mut existing = BTreeSet::new();
    for path in &profile.ceilings.forbidden_paths {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                existing.insert(path.clone());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(existing)
}

pub(super) fn runtime_ceilings(
    profile: &ProvisionProfile,
    runtime: &Path,
    seed_dir: &Path,
    pin_file: &Path,
) -> ProvisionedCeilings {
    // Staging output may be absent in the deployment filesystem. Its exclusion
    // is enforced before discovery; runtime admission retains deployed authority.
    let forbidden_paths = BTreeSet::from([
        runtime.to_owned(),
        profile.receipt_rollback_anchor_root.clone(),
        seed_dir.to_owned(),
        pin_file.to_owned(),
    ]);
    ProvisionedCeilings {
        forbidden_paths,
        ..profile.ceilings.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    fn profile(anchor: &Path) -> ProvisionProfile {
        ProvisionProfile {
            max_artifact_bytes: 1024 * 1024,
            receipt_rollback_anchor_root: anchor.to_owned(),
            report_schema: "chio.reference-runtime-provision-report.v1",
            warning: "",
            deployment_id_prefix: "chio.reference-runtime.",
            receipt_capability_id: "reference-runtime-launch",
            cage_init: PathBuf::from("/operator/chio-cage-init"),
            ceilings: ProvisionedCeilings::default(),
            broker: None,
            syscall_profile: chio_manifest::NativeSyscallProfile::NativeMinimalV1,
        }
    }

    #[test]
    fn authority_is_excluded_before_creation_and_on_restart() -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let output = directory.path().join("authority");
        let anchors = directory.path().join("anchors");
        std::fs::create_dir(&anchors)?;
        let seeds = tempfile::tempdir()?;
        let pins = tempfile::NamedTempFile::new_in(seeds.path())?;
        let mut profile = profile(&anchors);
        protect(&mut profile, &output, &output, seeds.path(), pins.path())?;
        let mut expected =
            BTreeSet::from([anchors, seeds.path().to_owned(), pins.path().to_owned()]);
        assert_eq!(existing(&profile)?, expected);
        std::fs::create_dir(&output)?;
        expected.insert(output.clone());
        assert_eq!(existing(&profile)?, expected);
        for grant in [
            directory.path().to_owned(),
            output.clone(),
            output.join("receipt-seed"),
        ] {
            profile.ceilings.read_paths = BTreeSet::from([grant]);
            let error = protect(&mut profile, &output, &output, seeds.path(), pins.path())
                .err()
                .ok_or("authority grant accepted")?;
            assert!(error
                .source()
                .and_then(Error::source)
                .is_some_and(|cause| cause.is::<chio_cage::CageError>()));
        }
        Ok(())
    }

    #[test]
    fn deployed_policy_does_not_require_the_staging_filesystem() -> Result<(), Box<dyn Error>> {
        let staging = tempfile::tempdir()?;
        let runtime = tempfile::tempdir()?;
        let anchor = tempfile::tempdir()?;
        let seeds = tempfile::tempdir()?;
        let pins = tempfile::NamedTempFile::new()?;
        let mut profile = profile(anchor.path());
        protect(
            &mut profile,
            staging.path(),
            runtime.path(),
            seeds.path(),
            pins.path(),
        )?;
        let deployed = runtime_ceilings(&profile, runtime.path(), seeds.path(), pins.path());
        assert!(!deployed.forbidden_paths.contains(staging.path()));
        drop(staging);
        profile.ceilings = deployed;
        assert_eq!(
            existing(&profile)?,
            BTreeSet::from(
                [runtime.path(), anchor.path(), seeds.path(), pins.path()].map(Path::to_path_buf)
            )
        );
        Ok(())
    }

    #[test]
    fn custody_cannot_overlap_authority_even_when_paths_coincide() -> Result<(), Box<dyn Error>> {
        let output = Path::new("/staging/out");
        let runtime = Path::new("/runtime/security");
        let anchor = Path::new("/receipts/anchor");
        for location in [output, runtime, anchor] {
            for path in [
                location.parent().ok_or("missing parent")?.to_owned(),
                location.to_owned(),
                location.join("child"),
            ] {
                for (seeds, pins) in [
                    (path.as_path(), Path::new("/registry/pins.json")),
                    (Path::new("/operator/seeds"), path.as_path()),
                ] {
                    let mut profile = profile(anchor);
                    assert!(protect(&mut profile, output, runtime, seeds, pins).is_err());
                    assert!(profile.ceilings.forbidden_paths.is_empty());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn registration_can_share_the_directory_but_never_a_seed() -> Result<(), Box<dyn Error>> {
        let mut profile = profile(Path::new("/anchors"));
        let output = Path::new("/output");
        let seeds = Path::new("/operator/seeds");
        assert!(protect(&mut profile, output, output, seeds, seeds).is_err());
        for name in [
            "manifest.seed",
            "operator_config.seed",
            "migration/operator_config.seed",
            "receipt.seed",
            "capability.seed",
            "discovery/manifest.seed",
        ] {
            assert!(protect(&mut profile, output, output, seeds, &seeds.join(name)).is_err());
        }
        let pins = seeds.join("manifest.seed.public");
        profile
            .ceilings
            .read_paths
            .insert(PathBuf::from("/operator/seeds-public"));
        protect(&mut profile, output, output, seeds, &pins)?;
        let deployed = runtime_ceilings(&profile, output, seeds, &pins);
        assert_eq!(deployed.read_paths, profile.ceilings.read_paths);
        assert_eq!(deployed.forbidden_paths, profile.ceilings.forbidden_paths);
        assert!(deployed.forbidden_paths.contains(seeds));
        assert!(deployed.forbidden_paths.contains(&pins));
        Ok(())
    }

    #[test]
    fn discovery_excludes_custody_from_read_and_write_grants() -> Result<(), Box<dyn Error>> {
        let output = Path::new("/staging");
        let runtime = Path::new("/runtime");
        let seeds = Path::new("/operator/seeds");
        let pins = Path::new("/registry/keys.json");
        for custody in [seeds, pins] {
            for grant in [
                custody.parent().ok_or("missing parent")?.to_owned(),
                custody.to_owned(),
                custody.join("child"),
            ] {
                for write in [false, true] {
                    let mut profile = profile(Path::new("/anchors"));
                    if write {
                        profile.ceilings.write_paths.insert(grant.clone());
                    } else {
                        profile.ceilings.read_paths.insert(grant.clone());
                    }
                    let error = protect(&mut profile, output, runtime, seeds, pins)
                        .err()
                        .ok_or("custody grant accepted")?;
                    assert!(profile.ceilings.forbidden_paths.contains(seeds));
                    assert!(profile.ceilings.forbidden_paths.contains(pins));
                    assert!(matches!(
                        error.source().and_then(Error::source)
                            .and_then(|cause| cause.downcast_ref::<chio_cage::CageError>()),
                        Some(chio_cage::CageError::ForbiddenPathOverlap { allowed, forbidden })
                            if allowed == &grant && forbidden.as_path() == custody
                    ));
                }
            }
        }
        Ok(())
    }
}
