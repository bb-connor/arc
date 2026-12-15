use crate::CliError;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
use chio_kernel::receipt_store::{ReceiptTrustController, ReceiptTrustSource, TrustedKernelKeys};
use std::path::{Path, PathBuf};

/// The flag that pins the Checkpoint keys local checkpoint verification
/// resolves under.
pub(crate) const TRUSTED_CHECKPOINT_KEYS_FILE_FLAG: &str = "--trusted-checkpoint-keys-file";

/// Local reports pin an explicit Receipt set for a single command. Remote
/// queries always use the service's independently enrolled set.
#[derive(clap::Args)]
pub(crate) struct ReportReceiptKeys {
    /// Canonical pk1. Receipt public key. Repeat for each signer. Required for local reports.
    #[arg(
        long = "trusted-receipt-key",
        value_name = "PK1_PUBLIC_KEY",
        global = true
    )]
    trusted_receipt_keys: Vec<String>,

    #[command(flatten)]
    checkpoints: CheckpointPinsFile,
}

/// The one `--trusted-checkpoint-keys-file` flag: a pin file
/// (`signerPublicKeys`) of the Checkpoint keys checkpoint verification
/// trusts. Local reports and the trust service both take it.
#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct CheckpointPinsFile {
    #[arg(
        long = "trusted-checkpoint-keys-file",
        value_name = "PATH",
        global = true
    )]
    pub(crate) trusted_checkpoint_keys_file: Option<PathBuf>,
}

/// The Receipt keys a local report reads under, and the Checkpoint keys its
/// checkpoint verification resolves under. Remote queries carry neither.
pub(crate) struct ReportReceiptTrust {
    receipts: Option<ReceiptTrustSource>,
    checkpoints: Option<DisjointRoleKeys>,
}

impl ReportReceiptTrust {
    fn remote() -> Self {
        Self {
            receipts: None,
            checkpoints: None,
        }
    }
}

impl ReportReceiptKeys {
    pub(crate) fn select_for_explanation(
        self,
        control_url: Option<&str>,
        input_file: Option<&Path>,
    ) -> Result<ReportReceiptTrust, CliError> {
        if input_file.is_none() {
            return self.select(control_url);
        }
        if !self.trusted_receipt_keys.is_empty()
            || self.checkpoints.trusted_checkpoint_keys_file.is_some()
        {
            return Err(CliError::policy_error(
                "--trusted-receipt-key selects a local receipt database, use --trusted-receipt-key for file explanations",
            ));
        }
        Ok(ReportReceiptTrust::remote())
    }

    pub(crate) fn select(self, control_url: Option<&str>) -> Result<ReportReceiptTrust, CliError> {
        if control_url.is_some() {
            if !self.trusted_receipt_keys.is_empty() {
                return Err(CliError::policy_error(
                    "--trusted-receipt-key applies only to local reports",
                ));
            }
            if self.checkpoints.trusted_checkpoint_keys_file.is_some() {
                return Err(CliError::policy_error(format!(
                    "{TRUSTED_CHECKPOINT_KEYS_FILE_FLAG} applies only to local reports"
                )));
            }
            return Ok(ReportReceiptTrust::remote());
        }
        if self.trusted_receipt_keys.is_empty() {
            return Err(CliError::policy_error(
                "local reports require --trusted-receipt-key",
            ));
        }
        let initial = operator_receipt_keys(&self.trusted_receipt_keys, None)?;
        let checkpoints = self
            .checkpoints
            .trusted_checkpoint_keys_file
            .as_deref()
            .map(|path| {
                crate::pinned_keys::pinned_role_keys_from_file(
                    path,
                    TRUSTED_CHECKPOINT_KEYS_FILE_FLAG,
                    AuthorityRole::Checkpoint,
                )
                .map(|(_, roles)| roles)
            })
            .transpose()?;
        Ok(ReportReceiptTrust {
            receipts: Some(ReceiptTrustSource::fixed(initial)),
            checkpoints,
        })
    }
}

impl ReportReceiptTrust {
    pub(crate) fn local(&self) -> Result<&ReceiptTrustSource, CliError> {
        self.source()
            .ok_or_else(|| CliError::policy_error("local reports require --trusted-receipt-key"))
    }

    pub(crate) fn source(&self) -> Option<&ReceiptTrustSource> {
        self.receipts.as_ref()
    }

    /// The pinned Checkpoint keys. A local command that verifies checkpoints
    /// refuses by name without them.
    pub(crate) fn checkpoint_keys(
        &self,
        command_name: &str,
    ) -> Result<&DisjointRoleKeys, CliError> {
        self.checkpoints.as_ref().ok_or_else(|| {
            CliError::policy_error(format!(
                "{command_name} requires {TRUSTED_CHECKPOINT_KEYS_FILE_FLAG}"
            ))
        })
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
    match (keys.is_empty(), file) {
        (false, Some(_)) => Err(CliError::policy_error(
            "choose either --trusted-receipt-key or --trusted-receipt-keys-file",
        )),
        (true, None) => Err(CliError::policy_error(
            "supply --trusted-receipt-key or --trusted-receipt-keys-file",
        )),
        (true, Some(path)) => {
            crate::pinned_keys::trusted_receipt_keys_from_file(path, "--trusted-receipt-keys-file")
        }
        (false, None) => {
            crate::pinned_keys::trusted_receipt_keys_from_list(keys, "--trusted-receipt-key")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::{PublicKey, PUBLIC_KEY_LEN};

    fn report_keys(trusted_receipt_keys: Vec<String>) -> ReportReceiptKeys {
        ReportReceiptKeys {
            trusted_receipt_keys,
            checkpoints: CheckpointPinsFile::default(),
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

    fn pin_file(body: &[u8]) -> Result<tempfile::NamedTempFile, Box<dyn std::error::Error>> {
        let file = tempfile::NamedTempFile::new()?;
        std::fs::write(file.path(), body)?;
        Ok(file)
    }

    #[test]
    fn rejects_missing_and_malformed_sources() -> Result<(), Box<dyn std::error::Error>> {
        assert!(operator_receipt_trust(&[], None).is_err());
        assert!(operator_receipt_trust(&["bad".to_owned()], None).is_err());
        for doc in [
            b"[]".as_slice(),
            br#"{"signerPublicKeys":[]}"#,
            br#"{"signerPublicKeys":["bad"]}"#,
            b"{}",
            b"null",
        ] {
            let file = pin_file(doc)?;
            assert!(operator_receipt_trust(&[], Some(file.path())).is_err());
        }
        Ok(())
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
        let file = pin_file(&serde_json::to_vec(
            &serde_json::json!({ "signerPublicKeys": inputs }),
        )?)?;
        let (_file_controller, from_file) = operator_receipt_trust(&[], Some(file.path()))?;
        let decoded = from_file.snapshot()?;
        let (controller, source) = operator_receipt_trust(&inputs, None)?;
        let selected = source.snapshot()?;
        assert_eq!(decoded.keys().count(), 2);
        assert!(selected.keys().eq(decoded.keys()));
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
        let file = pin_file(&serde_json::to_vec(
            &serde_json::json!({ "signerPublicKeys": repeated }),
        )?)?;
        assert!(operator_receipt_trust(&[], Some(file.path())).is_err());
        Ok(())
    }
}
