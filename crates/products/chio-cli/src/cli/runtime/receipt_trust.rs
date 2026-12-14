use crate::CliError;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};
use chio_kernel::receipt_store::{ReceiptTrustController, ReceiptTrustSource, TrustedKernelKeys};
use chio_reputation::TrustedKernelKeys as OperatorReceiptKeys;
use std::path::Path;

/// Local reports pin an explicit Receipt set for a single command. Remote
/// queries always use the service's independently enrolled set.
#[derive(clap::Args)]
pub(crate) struct ReportReceiptKeys {
    /// Canonical pk1. Receipt public key. Repeat for each signer. Required for local reports.
    #[arg(
        long = "trusted-kernel-key",
        value_name = "PK1_PUBLIC_KEY",
        global = true
    )]
    trusted_kernel_keys: Vec<String>,
}

pub(crate) struct ReportReceiptTrust(Option<ReceiptTrustSource>);

impl ReportReceiptKeys {
    pub(crate) fn select_for_explanation(
        self,
        control_url: Option<&str>,
        input_file: Option<&Path>,
    ) -> Result<ReportReceiptTrust, CliError> {
        if input_file.is_none() {
            return self.select(control_url);
        }
        if !self.trusted_kernel_keys.is_empty() {
            return Err(CliError::policy_error(
                "--trusted-kernel-key selects a local receipt database, use --trusted-kernel-pubkey for file explanations",
            ));
        }
        Ok(ReportReceiptTrust(None))
    }

    pub(crate) fn select(self, control_url: Option<&str>) -> Result<ReportReceiptTrust, CliError> {
        if control_url.is_some() {
            if !self.trusted_kernel_keys.is_empty() {
                return Err(CliError::policy_error(
                    "--trusted-kernel-key applies only to local reports",
                ));
            }
            return Ok(ReportReceiptTrust(None));
        }
        if self.trusted_kernel_keys.is_empty() {
            return Err(CliError::policy_error(
                "local reports require --trusted-kernel-key",
            ));
        }
        let initial = operator_receipt_keys(&self.trusted_kernel_keys, None)?;
        Ok(ReportReceiptTrust(Some(ReceiptTrustSource::fixed(initial))))
    }
}

impl ReportReceiptTrust {
    pub(crate) fn local(&self) -> Result<&ReceiptTrustSource, CliError> {
        self.source()
            .ok_or_else(|| CliError::policy_error("local reports require --trusted-kernel-key"))
    }

    pub(crate) fn source(&self) -> Option<&ReceiptTrustSource> {
        self.0.as_ref()
    }
}

pub(crate) fn operator_receipt_trust(
    keys: &[String],
    file: Option<&Path>,
) -> Result<(ReceiptTrustController, ReceiptTrustSource), CliError> {
    operator_receipt_keys(keys, file).map(ReceiptTrustController::new)
}

fn operator_receipt_keys(
    keys: &[String],
    file: Option<&Path>,
) -> Result<TrustedKernelKeys, CliError> {
    let pins = match (keys.is_empty(), file) {
        (false, Some(_)) => {
            return Err(CliError::policy_error(
                "choose either --trusted-kernel-key or --trusted-kernel-keys-file",
            ))
        }
        (true, None) => {
            return Err(CliError::policy_error(
                "supply --trusted-kernel-key or --trusted-kernel-keys-file",
            ))
        }
        (true, Some(path)) => receipt_keys_from_json(&crate::input::read(path)?)?,
        (false, None) => {
            let keys = keys
                .iter()
                .map(|text| {
                    PublicKey::from_text(text).map_err(|_| {
                        CliError::policy_error(
                            "invalid --trusted-kernel-key, expected a canonical pk1. public key",
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            OperatorReceiptKeys::new(keys)
                .map_err(|_| CliError::policy_error("duplicate --trusted-kernel-key"))?
        }
    };
    let enrolled = DisjointRoleKeys::from_pins(
        pins.iter()
            .cloned()
            .map(|key| (AuthorityRole::Receipt, key)),
    )
    .map_err(|_| CliError::policy_error("invalid operator Receipt enrollment"))?;
    TrustedKernelKeys::new(pins.iter().cloned(), &enrolled)
        .map_err(|error| CliError::policy_error(error.to_string()))
}

fn receipt_keys_from_json(bytes: &[u8]) -> Result<OperatorReceiptKeys, CliError> {
    let pins: OperatorReceiptKeys = crate::input::json(bytes).map_err(|_| {
        CliError::policy_error("invalid --trusted-kernel-keys-file, expected a JSON list of distinct canonical pk1. public keys")
    })?;
    if pins.is_empty() {
        return Err(CliError::policy_error("empty --trusted-kernel-keys-file"));
    }
    Ok(pins)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::PUBLIC_KEY_LEN;

    fn report_keys(trusted_kernel_keys: Vec<String>) -> ReportReceiptKeys {
        ReportReceiptKeys {
            trusted_kernel_keys,
        }
    }

    #[test]
    fn local_report_without_a_trusted_kernel_key_is_refused() {
        assert!(matches!(
            report_keys(vec![]).select(None),
            Err(CliError::Chio(_))
        ));
    }

    #[test]
    fn offline_explanation_never_selects_a_store() -> Result<(), Box<dyn std::error::Error>> {
        let input = Some(Path::new("unused"));
        let selection = report_keys(vec![]).select_for_explanation(None, input)?;
        assert!(selection.source().is_none());
        assert!(selection.local().is_err());
        let key = PublicKey::from_bytes(&[5; PUBLIC_KEY_LEN])?.to_text();
        assert!(report_keys(vec![key])
            .select_for_explanation(None, input)
            .is_err());
        assert!(report_keys(vec![])
            .select_for_explanation(None, None)
            .is_err());
        Ok(())
    }

    #[test]
    fn remote_report_cannot_replace_service_enrollment() -> Result<(), Box<dyn std::error::Error>> {
        let remote = Some("https://service.invalid");
        assert!(report_keys(vec![]).select(remote)?.source().is_none());
        let key = PublicKey::from_bytes(&[4; PUBLIC_KEY_LEN])?.to_text();
        assert!(report_keys(vec![key]).select(remote).is_err());
        Ok(())
    }

    #[test]
    fn local_report_uses_exactly_the_supplied_signers() -> Result<(), Box<dyn std::error::Error>> {
        let first = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
        let second = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
        let selection = report_keys(vec![first.to_text(), second.to_text()]).select(None)?;
        let source = selection.source().ok_or("local enrollment missing")?;
        let selected = source.snapshot()?;
        assert_eq!(selected.keys().count(), 2);
        assert!(selected.keys().any(|key| key == &first));
        assert!(selected.keys().any(|key| key == &second));
        assert!(report_keys(vec![first.to_text(), first.to_text()])
            .select(None)
            .is_err());
        assert!(report_keys(vec![first.to_text(), "bad".to_owned()])
            .select(None)
            .is_err());
        Ok(())
    }

    #[test]
    fn rejects_missing_and_malformed_sources() {
        assert!(operator_receipt_trust(&[], None).is_err());
        assert!(operator_receipt_trust(&["bad".to_owned()], None).is_err());
        for doc in [b"[]".as_slice(), br#"["bad"]"#, b"{}", b"null"] {
            assert!(receipt_keys_from_json(doc).is_err());
        }
    }

    #[test]
    fn both_inputs_preserve_the_entire_distinct_set() -> Result<(), Box<dyn std::error::Error>> {
        let first = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
        let second = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
        let inputs = [first.to_text(), second.to_text()];
        assert!(matches!(
            operator_receipt_trust(&inputs, Some(Path::new(""))),
            Err(CliError::Chio(_))
        ));
        let decoded = receipt_keys_from_json(&serde_json::to_vec(&inputs)?)?;
        let (controller, source) = operator_receipt_trust(&inputs, None)?;
        let selected = source.snapshot()?;
        assert_eq!(decoded.len(), 2);
        assert!(decoded.contains(&first.id()) && decoded.contains(&second.id()));
        assert!(selected.keys().eq(decoded.iter()));
        source.require_current(&selected)?;
        controller.withdraw()?;
        assert!(source.require_current(&selected).is_err());
        assert!(source.snapshot().is_err());
        Ok(())
    }

    #[test]
    fn rejects_duplicate_pins_in_either_input() -> Result<(), Box<dyn std::error::Error>> {
        let key = PublicKey::from_bytes(&[3; PUBLIC_KEY_LEN])?.to_text();
        let repeated = [key.clone(), key];
        assert!(operator_receipt_trust(&repeated, None).is_err());
        assert!(receipt_keys_from_json(&serde_json::to_vec(&repeated)?).is_err());
        Ok(())
    }
}
