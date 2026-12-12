use std::fs;
use std::path::Path;

use crate::CliError;

use super::types::SignedCertificationCheck;
use super::verify::{verify_signed_certification_check, TrustedCertificationKeys};

pub(crate) fn unix_now() -> Result<u64, chio_security_types::clock::ClockError> {
    use chio_security_types::clock::{Clock, SystemClock};
    SystemClock.unix_millis().map(|now| now.as_secs())
}

pub(crate) fn normalize_registry_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

pub(crate) fn require_certification_discovery_path(path: Option<&Path>) -> Result<&Path, CliError> {
    path.ok_or_else(|| {
        CliError::attest_error(
            "certification discovery requires --certification-discovery-file when not using --control-url"
                .to_string(),
        )
    })
}

pub(crate) fn require_existing_dir(path: &Path, label: &str) -> Result<(), CliError> {
    if !path.exists() {
        return Err(CliError::attest_error(format!(
            "{label} directory does not exist: {}",
            path.display()
        )));
    }
    if !path.is_dir() {
        return Err(CliError::attest_error(format!(
            "{label} path must be a directory: {}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn ensure_parent_dir(path: &Path) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Reads the check at `path` and accepts it only when its signer is one of
/// the `trusted` keys.
pub(crate) fn load_signed_certification_check(
    path: &Path,
    trusted: &TrustedCertificationKeys,
) -> Result<SignedCertificationCheck, CliError> {
    let artifact: SignedCertificationCheck = crate::signed_input::read(path)?;
    verify_signed_certification_check(&artifact, trusted)?;
    Ok(artifact)
}

#[cfg(test)]
mod tests {
    use super::super::registry::test_fixtures::{
        artifact, artifact_signed_by, trusted, untrusted_signer, Fallible,
    };
    use super::super::verify::{
        certification_pin_refusal, CERTIFICATION_SIGNER_UNTRUSTED,
        CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED,
    };
    use super::*;

    type TestResult = Fallible<()>;

    /// Writes `artifact` to a fresh file and loads it under `set`.
    fn load_under(
        artifact: &SignedCertificationCheck,
        set: &TrustedCertificationKeys,
    ) -> Fallible<Result<SignedCertificationCheck, CliError>> {
        let directory = chio_test_support::private_tempdir()?;
        let path = directory.path().join("certification.json");
        fs::write(&path, serde_json::to_vec(artifact)?)?;
        Ok(load_signed_certification_check(&path, set))
    }

    fn refusal_identifier(
        artifact: &SignedCertificationCheck,
        set: &TrustedCertificationKeys,
    ) -> Fallible<Option<&'static str>> {
        let error = load_under(artifact, set)?
            .err()
            .ok_or("an unpinned check must not load")?;
        Ok(certification_pin_refusal(&error))
    }

    #[test]
    fn file_load_accepts_trusted_certifier() -> TestResult {
        let pinned = artifact("tool-server-pinned", 0)?;
        assert_eq!(load_under(&pinned, &trusted())??, pinned);
        Ok(())
    }

    #[test]
    fn file_load_refuses_untrusted_certifier() -> TestResult {
        let unpinned = artifact_signed_by("tool-server-unpinned", 0, &untrusted_signer())?;
        assert_eq!(
            refusal_identifier(&unpinned, &trusted())?,
            Some(CERTIFICATION_SIGNER_UNTRUSTED)
        );
        Ok(())
    }

    #[test]
    fn file_load_refuses_when_no_certifier_is_trusted() -> TestResult {
        let pinned = artifact("tool-server-pinned", 0)?;
        assert_eq!(
            refusal_identifier(&pinned, &TrustedCertificationKeys::default())?,
            Some(CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED)
        );
        Ok(())
    }
}
