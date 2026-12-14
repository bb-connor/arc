use crate::CliError;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};
use chio_kernel::receipt_store::{ReceiptTrustController, ReceiptTrustSource, TrustedKernelKeys};
use chio_reputation::TrustedKernelKeys as OperatorReceiptKeys;
use std::path::Path;

pub(crate) fn operator_receipt_trust(
    keys: &[String],
    file: Option<&Path>,
) -> Result<(ReceiptTrustController, ReceiptTrustSource), CliError> {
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
    .map_err(|_| CliError::policy_error("invalid trust service Receipt enrollment"))?;
    let initial = TrustedKernelKeys::new(pins.iter().cloned(), &enrolled)
        .map_err(|error| CliError::policy_error(error.to_string()))?;
    Ok(ReceiptTrustController::new(initial))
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
