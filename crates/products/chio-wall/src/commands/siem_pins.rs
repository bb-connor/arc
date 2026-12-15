//! Operator-owned signer policy shared by SIEM ingestion and paging dispatch.
use std::collections::BTreeSet;
use std::env::VarError;
use std::path::Path;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_siem::SiemConfig;

use super::CliError;

pub(super) const ENV: &str = "CHIO_SIEM_TRUSTED_KERNEL_KEYS";
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_KEYS: usize = 64;

/// Validate independent Receipt pins before opening the manager or polling
/// receipts. The same reader authenticates ingestion and paging.
pub(super) fn configuration(
    receipt_db: &Path,
    cursor_db: &Path,
    paging: bool,
    value: Result<String, VarError>,
) -> Result<(SiemConfig, Option<ReceiptTrustSource>), CliError> {
    let trust = parse(value, paging)?
        .map(|keys| {
            let enrolled =
                DisjointRoleKeys::from_pins(keys.iter().cloned().map(|key| (AuthorityRole::Receipt, key)))
                    .map_err(|_| invalid("duplicate kernel signer identity"))?;
            TrustedKernelKeys::new(keys, &enrolled)
                .map(ReceiptTrustSource::fixed)
                .map_err(|_| invalid("invalid kernel signer enrollment"))
        })
        .transpose()?;
    let config = SiemConfig {
        db_path: receipt_db.to_path_buf(),
        cursor_db_path: cursor_db.to_path_buf(),
        trusted_kernel_keys: trust.clone(),
        ..SiemConfig::default()
    };
    Ok((config, trust))
}

fn invalid(reason: &str) -> CliError {
    CliError::cli_other_error(format!("{ENV}: {reason}"))
}

fn parse(value: Result<String, VarError>, paging: bool) -> Result<Option<Vec<PublicKey>>, CliError> {
    let value = match value {
        Ok(value) => value,
        Err(VarError::NotPresent) if !paging => return Ok(None),
        Err(VarError::NotPresent) => {
            return Err(invalid(
                "independent kernel signer pins are required for paging",
            ));
        }
        Err(VarError::NotUnicode(_)) => return Err(invalid("must be Unicode JSON")),
    };
    if value.len() > MAX_CONFIG_BYTES {
        return Err(invalid("configuration exceeds 1 MiB"));
    }
    let encoded: Vec<String> = serde_json::from_str(&value)
        .map_err(|_| invalid("expected a JSON array of pk1. public keys"))?;
    if encoded.is_empty() || encoded.len() > MAX_KEYS {
        return Err(invalid("expected 1 through 64 kernel signer keys"));
    }
    let mut identities = BTreeSet::new();
    let mut keys = Vec::with_capacity(encoded.len());
    for text in encoded {
        let key = PublicKey::from_text(&text).map_err(|_| invalid("invalid pk1. public key"))?;
        if !identities.insert(key.id()) {
            return Err(invalid("duplicate kernel signer identity"));
        }
        keys.push(key);
    }
    Ok(Some(keys))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use chio_core::crypto::Keypair;
    use chio_siem::{Alert, AlertBackend, ExportError, Exporter};
    use std::sync::{Arc, Mutex};

    fn configured(
        value: Result<String, VarError>,
        paging: bool,
    ) -> Result<(SiemConfig, Option<ReceiptTrustSource>), CliError> {
        configuration(
            Path::new("unused-receipts.db"),
            Path::new("unused-cursor.db"),
            paging,
            value,
        )
    }

    fn keys(count: u8) -> Vec<PublicKey> {
        (0..count)
            .map(|seed| Keypair::from_seed(&[seed; 32]).public_key())
            .collect()
    }

    fn encoded(keys: &[PublicKey]) -> String {
        serde_json::to_string(&keys.iter().map(PublicKey::to_text).collect::<Vec<_>>()).unwrap()
    }

    fn selected(trust: &ReceiptTrustSource) -> Vec<PublicKey> {
        trust.snapshot().unwrap().keys().cloned().collect()
    }

    #[test]
    fn paging_requires_pins_while_soc_only_can_omit_them() {
        assert!(configured(Err(VarError::NotPresent), true).is_err());
        let (config, trust) = configured(Err(VarError::NotPresent), false).unwrap();
        assert!(trust.is_none());
        assert!(config.trusted_kernel_keys.is_none());
    }

    #[test]
    fn rejects_malformed_explicit_config_even_without_paging() {
        let key = Keypair::from_seed(&[43; 32]).public_key();
        let unlabelled = key.to_text().trim_start_matches("pk1.").to_string();
        for value in [
            "".to_string(),
            " ".to_string(),
            "null".to_string(),
            "{}".to_string(),
            "[42]".to_string(),
            "[\"bad\"]".to_string(),
            serde_json::json!([unlabelled]).to_string(),
            serde_json::json!([key.id().to_hex()]).to_string(),
            serde_json::json!([format!(" {}", key.to_text())]).to_string(),
        ] {
            for paging in [false, true] {
                assert!(
                    configured(Ok(value.clone()), paging).is_err(),
                    "accepted {value}"
                );
            }
        }
        assert!(configured(Err(VarError::NotUnicode("invalid".into())), false).is_err());
    }

    #[test]
    fn siem_pins_enforce_unique_canonical_keys_and_bounds() {
        let oversized = format!("{}{}", " ".repeat(1024 * 1024), encoded(&keys(1)));
        assert!(configured(Ok(oversized), true).is_err());
        for (count, accepted) in [(0, false), (1, true), (64, true), (65, false)] {
            let pins = keys(count);
            let result = configured(Ok(encoded(&pins)), true);
            assert_eq!(result.is_ok(), accepted, "{count} keys");
            if let Ok((config, Some(trust))) = result {
                let mut expected = pins.clone();
                expected.sort_by_key(PublicKey::id);
                assert_eq!(selected(&trust), expected);
                assert_eq!(selected(&config.trusted_kernel_keys.unwrap()), expected);
            }
        }
        let key = Keypair::from_seed(&[43; 32]).public_key();
        assert!(configured(Ok(encoded(&[key.clone(), key])), true).is_err());
    }

    #[test]
    fn canonical_operator_pins_reach_manager_and_exporter_policy() {
        let pins = keys(2);
        let (config, trust) = configured(Ok(encoded(&pins)), true).unwrap();
        let mut expected = pins;
        expected.sort_by_key(PublicKey::id);
        assert_eq!(selected(&trust.unwrap()), expected);
        assert_eq!(selected(&config.trusted_kernel_keys.unwrap()), expected);
        assert_eq!(config.db_path, Path::new("unused-receipts.db"));
        assert_eq!(config.cursor_db_path, Path::new("unused-cursor.db"));
    }

    struct Receiver(Arc<Mutex<Vec<String>>>);
    impl AlertBackend for Receiver {
        fn name(&self) -> &str {
            "pin-wiring-receiver"
        }
        fn dispatch<'a>(
            &'a self,
            alert: &'a Alert,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ExportError>> + Send + 'a>>
        {
            Box::pin(async move {
                self.0.lock().unwrap().push(alert.receipt_id.clone());
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn production_builder_pages_only_the_independent_operator_signer() {
        let key = Keypair::from_seed(&[43; 32]).public_key();
        let (_, trust) = configured(Ok(encoded(&[key])), true).unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let (exporter, _) = crate::commands::build_serve_alerting_exporter(
            vec![Box::new(Receiver(received.clone()))],
            chio_siem::metrics_sink::noop_metrics_sink(),
            trust,
        )
        .unwrap();
        let valid = crate::commands::tests::serve_deny_event("SecretLeakGuard");
        let attacker = Keypair::from_seed(&[44; 32]);
        let mut body = valid.receipt.body();
        body.signer = attacker.public_key().id();
        let mut untrusted = valid.clone();
        untrusted.receipt = chio_core::receipt::body::ChioReceipt::sign(body, &attacker).unwrap();
        untrusted.authoritative = true;
        untrusted.signer_trusted = true;
        untrusted.signature_valid = true;
        untrusted.receipt_id_valid = true;
        untrusted.parameter_hash_valid = true;
        untrusted.authorized = true;
        let id = valid.receipt.id.clone();
        assert_eq!(exporter.export_batch(&[untrusted, valid]).await.unwrap(), 2);
        assert_eq!(*received.lock().unwrap(), vec![id]);
    }
}
