use chio_core::crypto::verify_wrapped;
use chio_core::{canonical_json_bytes, sha256_hex, PublicKey};

use crate::CliError;

use super::schema::CERTIFICATION_SCHEMA;
use super::types::{
    CertificationRegistryEntry, CertificationRegistryState, SignedCertificationCheck,
};
use super::validators::validate_certification_artifact_body;

/// First token of the refusal when the operator pinned no certifier key.
pub(crate) const CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED: &str =
    "certification_trusted_signers_unconfigured";
/// First token of the refusal when a check's signer is not a pinned key.
pub(crate) const CERTIFICATION_SIGNER_UNTRUSTED: &str = "certification_signer_untrusted";

/// The certifier public keys an operator trusts to sign certification
/// checks, from its repeated `--trusted-certification-key` flags. Duplicates are
/// dropped and the first-seen order is kept. An empty set trusts no one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedCertificationKeys(Vec<PublicKey>);

impl TrustedCertificationKeys {
    #[must_use]
    pub fn new(keys: Vec<PublicKey>) -> Self {
        let mut unique: Vec<PublicKey> = Vec::with_capacity(keys.len());
        for key in keys {
            if !unique.contains(&key) {
                unique.push(key);
            }
        }
        Self(unique)
    }

    /// Parses `--trusted-certification-key` values (hex public keys). A malformed
    /// key is an argument error; no keys yields the empty set.
    pub fn from_flag_values(keys: &[String]) -> Result<Self, CliError> {
        let parsed = keys
            .iter()
            .map(|key| {
                PublicKey::from_hex(key).map_err(|error| {
                    CliError::cli_other_error(format!(
                        "invalid --trusted-certification-key `{key}`: {error}"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(parsed))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn contains(&self, key: &PublicKey) -> bool {
        self.0.contains(key)
    }
}

/// Accepts `artifact` only when its signer is one of the `trusted` keys and
/// its signature verifies under that key. The pin runs first, so an
/// untrusted signer costs no signature verification. This is the only check
/// that may accept a certification check.
pub(crate) fn verify_signed_certification_check(
    artifact: &SignedCertificationCheck,
    trusted: &TrustedCertificationKeys,
) -> Result<(), CliError> {
    if trusted.is_empty() {
        return Err(CliError::attest_error(format!(
            "{CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED}: no --trusted-certification-key is configured; every certification check is refused"
        )));
    }
    if !trusted.contains(&artifact.signer_public_key) {
        return Err(CliError::attest_error(format!(
            "{CERTIFICATION_SIGNER_UNTRUSTED}: certification check signer {} is not a trusted certifier",
            artifact.signer_public_key.to_hex()
        )));
    }
    verify_certification_check_integrity(artifact)
}

/// The pin refusal identifier `error` opens with, if it is one of the two
/// refusals `verify_signed_certification_check` makes before any signature
/// work. Any other error, an invalid signature included, yields `None`.
pub(crate) fn certification_pin_refusal(error: &CliError) -> Option<&'static str> {
    let CliError::Chio(error) = error else {
        return None;
    };
    [
        CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED,
        CERTIFICATION_SIGNER_UNTRUSTED,
    ]
    .into_iter()
    .find(|identifier| {
        error
            .message()
            .strip_prefix(identifier)
            .is_some_and(|rest| rest.starts_with(':'))
    })
}

/// Proves only that the check was not altered after it was signed by the
/// key it carries. That key is the check's own claim, so this alone trusts
/// nothing; registry load uses it to keep existing entries readable.
fn verify_certification_check_integrity(
    artifact: &SignedCertificationCheck,
) -> Result<(), CliError> {
    validate_certification_artifact_body(&artifact.body)?;
    if verify_wrapped(
        &artifact.signer_public_key,
        CERTIFICATION_SCHEMA,
        &artifact.body,
        &artifact.signature,
    )
    .is_err()
    {
        return Err(CliError::attest_error(
            "certification artifact signature is invalid".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn certification_artifact_id(
    artifact: &SignedCertificationCheck,
) -> Result<String, CliError> {
    Ok(sha256_hex(&canonical_json_bytes(artifact)?))
}

pub(crate) fn verify_certification_registry_entry(
    entry: &CertificationRegistryEntry,
) -> Result<(), CliError> {
    verify_certification_check_integrity(&entry.artifact)?;
    let expected_artifact_id = certification_artifact_id(&entry.artifact)?;
    if entry.artifact_id != expected_artifact_id {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched artifact_id",
            entry.artifact_id
        )));
    }
    if entry.artifact_sha256 != expected_artifact_id {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched artifact digest",
            entry.artifact_id
        )));
    }
    if entry.tool_server_id != entry.artifact.body.target.tool_server_id {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched tool_server_id",
            entry.artifact_id
        )));
    }
    if entry.tool_server_name != entry.artifact.body.target.tool_server_name {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched tool_server_name",
            entry.artifact_id
        )));
    }
    if entry.checked_at != entry.artifact.body.checked_at {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched checked_at",
            entry.artifact_id
        )));
    }
    if entry.verdict != entry.artifact.body.verdict {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched verdict",
            entry.artifact_id
        )));
    }
    if entry.status == CertificationRegistryState::Superseded && entry.superseded_by.is_none() {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` is superseded without superseded_by",
            entry.artifact_id
        )));
    }
    if entry.status == CertificationRegistryState::Superseded && entry.superseded_at.is_none() {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` is superseded without superseded_at",
            entry.artifact_id
        )));
    }
    if entry.status == CertificationRegistryState::Revoked && entry.revoked_at.is_none() {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` is revoked without revoked_at",
            entry.artifact_id
        )));
    }
    if let Some(dispute) = entry.dispute.as_ref() {
        if dispute.updated_at == 0 {
            return Err(CliError::attest_error(format!(
                "certification registry entry `{}` has invalid dispute timestamp",
                entry.artifact_id
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::registry::test_fixtures::{
        artifact, artifact_signed_by, signer, trusted, untrusted_signer, Fallible,
    };
    use super::*;

    type TestResult = Fallible<()>;

    fn refusal(result: Result<(), CliError>) -> Fallible<CliError> {
        result
            .err()
            .ok_or_else(|| "the pinned check must refuse".into())
    }

    #[test]
    fn pin_is_checked_before_signature() -> TestResult {
        let mut tampered = artifact_signed_by("tool-server-unpinned", 0, &untrusted_signer())?;
        tampered.body.checked_at += 1;
        assert!(verify_certification_check_integrity(&tampered).is_err());
        let error = refusal(verify_signed_certification_check(&tampered, &trusted()))?;
        assert_eq!(
            certification_pin_refusal(&error),
            Some(CERTIFICATION_SIGNER_UNTRUSTED),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn integrity_check_alone_does_not_trust() -> TestResult {
        let unpinned = artifact_signed_by("tool-server-unpinned", 0, &untrusted_signer())?;
        verify_certification_check_integrity(&unpinned)?;
        let error = refusal(verify_signed_certification_check(&unpinned, &trusted()))?;
        assert_eq!(
            certification_pin_refusal(&error),
            Some(CERTIFICATION_SIGNER_UNTRUSTED),
            "{error}"
        );
        let pinned = artifact("tool-server-pinned", 0)?;
        verify_signed_certification_check(&pinned, &trusted())?;
        Ok(())
    }

    #[test]
    fn empty_set_refuses_every_signer() -> TestResult {
        let pinned = artifact("tool-server-pinned", 0)?;
        let none_trusted = TrustedCertificationKeys::default();
        let error = refusal(verify_signed_certification_check(&pinned, &none_trusted))?;
        assert_eq!(
            certification_pin_refusal(&error),
            Some(CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED),
            "{error}"
        );
        assert!(error
            .to_string()
            .contains("no --trusted-certification-key is configured"));
        Ok(())
    }

    #[test]
    fn invalid_signature_from_a_pinned_signer_is_not_a_pin_refusal() -> TestResult {
        let mut tampered = artifact("tool-server-pinned", 0)?;
        tampered.body.checked_at += 1;
        let error = refusal(verify_signed_certification_check(&tampered, &trusted()))?;
        assert_eq!(certification_pin_refusal(&error), None, "{error}");
        assert!(
            error.to_string().contains("signature is invalid"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn trusted_set_drops_duplicates_and_parses_flag_values() -> TestResult {
        let key = signer().public_key();
        let set = TrustedCertificationKeys::new(vec![key.clone(), key.clone()]);
        assert_eq!(set, TrustedCertificationKeys::new(vec![key.clone()]));
        assert_eq!(
            TrustedCertificationKeys::from_flag_values(&[key.to_hex()])?,
            trusted()
        );
        assert!(TrustedCertificationKeys::from_flag_values(&[])?.is_empty());
        let error = TrustedCertificationKeys::from_flag_values(&["not-a-key".to_string()])
            .err()
            .ok_or("a malformed key must be refused")?;
        assert!(error
            .to_string()
            .contains("invalid --trusted-certification-key `not-a-key`"));
        Ok(())
    }
}
