//! Receipt signature verification for offline replay and receipt exports.

use chio_core::crypto::{
    ensure_schema_role, AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver,
};
use chio_core::receipt::body::CHIO_RECEIPT_SCHEMA;

#[cfg(test)]
#[path = "verify/receipt_pin_tests.rs"]
mod receipt_pin_tests;

/// Canonical exit code emitted when any receipt fails signature
/// re-verification.
pub const EXIT_BAD_SIGNATURE: i32 = 20;

/// Per-receipt outcome from [`verify_receipt`].
///
/// Replay reports a parse failure (exit 30) for a malformed receipt and
/// a verification failure (exit 20) for a parsed receipt that fails a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOutcome {
    /// Whether the action hash and receipt verified under the independent Receipt pin.
    pub ok: bool,
    /// Lowercase hex of the claimed signer KeyId. Empty on parse failure.
    /// A failed verification does not authenticate the claimed signer.
    pub signer_key_hex: String,
    /// Human-readable failure detail. `None` only when `ok == true`.
    pub error: Option<String>,
}

fn resolve_receipt_pin(
    keys: &dyn RoleKeyResolver,
    signer: &KeyId,
) -> Result<PublicKey, chio_core::Error> {
    let role = AuthorityRole::Receipt;
    ensure_schema_role(CHIO_RECEIPT_SCHEMA, role)?;
    let pin = keys
        .resolve(role, signer)
        .ok_or(chio_core::Error::UnresolvedSigner { role })?;
    if pin.id() != *signer {
        return Err(chio_core::Error::SignerKeyMismatch);
    }
    Ok(pin)
}

/// Verify a receipt against the caller's independently supplied Receipt key.
///
/// Never returns `Err`; all failure modes are captured in [`VerifyOutcome`]
/// so callers can drive exit-code policy off the outcome shape.
pub fn verify_receipt(
    value: &serde_json::Value,
    trusted_kernel_key: Option<&chio_core::PublicKey>,
) -> VerifyOutcome {
    let receipt: chio_core::receipt::body::ChioReceipt = match serde_json::from_value(value.clone())
    {
        Ok(r) => r,
        Err(error) => {
            return VerifyOutcome {
                ok: false,
                signer_key_hex: String::new(),
                error: Some(format!("malformed receipt JSON: {error}")),
            };
        }
    };

    let signer_key_hex = receipt.signer.to_hex();
    let enrolled = DisjointRoleKeys::from_pins(
        trusted_kernel_key
            .cloned()
            .map(|key| (AuthorityRole::Receipt, key)),
    );
    let Ok(pin) = enrolled.and_then(|keys| resolve_receipt_pin(&keys, &receipt.signer)) else {
        return VerifyOutcome {
            ok: false,
            signer_key_hex,
            error: Some("receipt signer is not in the trusted kernel key pin set".to_string()),
        };
    };

    match receipt.action.verify_hash() {
        Ok(true) => {}
        Ok(false) => {
            return VerifyOutcome {
                ok: false,
                signer_key_hex,
                error: Some(
                    "action parameter_hash does not match canonical parameters".to_string(),
                ),
            };
        }
        Err(error) => {
            return VerifyOutcome {
                ok: false,
                signer_key_hex,
                error: Some(format!("action parameter_hash verifier error: {error}")),
            };
        }
    }

    match receipt.verify_signature(&pin) {
        Ok(true) => VerifyOutcome {
            ok: true,
            signer_key_hex,
            error: None,
        },
        Ok(false) => VerifyOutcome {
            ok: false,
            signer_key_hex,
            error: Some("signature mismatch".to_string()),
        },
        Err(error) => VerifyOutcome {
            ok: false,
            signer_key_hex,
            error: Some(format!("verifier error: {error}")),
        },
    }
}

#[cfg(test)]
mod replay_verify_tests {
    use super::*;
    use chio_core::crypto::RoleSigner;
    use chio_core::receipt::{
        body::{chio_receipt_id, ChioReceipt, ChioReceiptBody},
        decision::{Decision, ToolCallAction},
    };
    use chio_core::Keypair;
    use serde_json::json;
    use std::sync::Arc;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn sample_body(pin: &PublicKey) -> TestResult<ChioReceiptBody> {
        Ok(ChioReceiptBody {
            id: "rcpt-test-0001".to_string(),
            timestamp: 1_700_000_000,
            capability_id: "cap-test".to_string(),
            tool_server: "fs".to_string(),
            tool_name: "read_file".to_string(),
            action: ToolCallAction::from_parameters(json!({}))?,
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: "0".repeat(64),
            policy_hash: "0".repeat(64),
            evidence: Vec::new(),
            metadata: None,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: pin.id(),
            subject: None,
        })
    }

    fn receipt_signer() -> (PublicKey, RoleSigner) {
        let pair = Keypair::generate();
        let pin = pair.public_key();
        (pin, RoleSigner::new(AuthorityRole::Receipt, Arc::new(pair)))
    }

    fn signed_receipt() -> TestResult<(PublicKey, ChioReceipt)> {
        let (pin, signer) = receipt_signer();
        let receipt = ChioReceipt::sign(sample_body(&pin)?, &signer)?;
        Ok((pin, receipt))
    }

    #[test]
    fn verify_receipt_accepts_good_signature() -> TestResult {
        let (pin, receipt) = signed_receipt()?;
        let value = serde_json::to_value(&receipt)?;

        let outcome = verify_receipt(&value, Some(&pin));
        assert!(outcome.ok, "good signature must verify: {outcome:?}");
        assert!(outcome.error.is_none(), "no error for good signature");
        assert_eq!(outcome.signer_key_hex.len(), 64);
        assert_eq!(outcome.signer_key_hex, pin.id().to_hex());
        Ok(())
    }

    #[test]
    fn verify_receipt_rejects_tampered_signature() -> TestResult {
        let (pin, receipt) = signed_receipt()?;
        let mut value = serde_json::to_value(&receipt)?;
        value["content_hash"] = json!("ff".repeat(32));
        // Exercise both the stale ID and a recomputed ID with the original signature.
        let mut altered: ChioReceipt = serde_json::from_value(value.clone())?;
        altered.id = chio_receipt_id(&altered.body())?;
        assert_ne!(altered.id, receipt.id);
        for tampered in [value, serde_json::to_value(&altered)?] {
            let outcome = verify_receipt(&tampered, Some(&pin));
            assert!(!outcome.ok, "tampered receipt must not verify");
            assert!(
                outcome.error.is_some(),
                "bad signature carries an error note"
            );
            assert_eq!(outcome.error.as_deref(), Some("signature mismatch"));
            assert_eq!(outcome.signer_key_hex.len(), 64);
            assert_eq!(outcome.signer_key_hex, pin.id().to_hex());
        }
        Ok(())
    }

    #[test]
    fn verify_receipt_rejects_malformed_json() {
        // A bare object with none of the required ChioReceipt fields.
        // serde_json::from_value should fail before any signature check.
        let value = json!({"id": "no-signature-here"});

        let outcome = verify_receipt(&value, None);
        assert!(!outcome.ok, "malformed JSON must not verify");
        assert_eq!(
            outcome.signer_key_hex, "",
            "signer_key_hex empty when receipt cannot be parsed",
        );
        assert!(outcome
            .error
            .as_deref()
            .is_some_and(|error| error.contains("malformed receipt JSON")));
    }

    #[test]
    fn exit_bad_signature_constant_is_twenty() {
        assert_eq!(EXIT_BAD_SIGNATURE, 20);
    }

    #[test]
    fn verify_receipt_rejects_unpinned_signer() -> TestResult {
        let (pin, receipt) = signed_receipt()?;
        let other = Keypair::generate().public_key();
        assert_ne!(pin.id(), other.id());
        let value = serde_json::to_value(&receipt)?;

        for candidate in [None, Some(&other)] {
            let outcome = verify_receipt(&value, candidate);
            assert!(!outcome.ok, "unpinned signer must not verify");
            assert_eq!(outcome.signer_key_hex, pin.id().to_hex());
            assert!(outcome
                .error
                .as_deref()
                .is_some_and(|error| error.contains("not in the trusted kernel key")));
        }
        Ok(())
    }

    #[test]
    fn verify_receipt_rejects_mismatched_parameter_hash() -> TestResult {
        let (pin, signer) = receipt_signer();
        let mut body = sample_body(&pin)?;
        body.action.parameter_hash = "0".repeat(64);
        let resigned = ChioReceipt::sign(body, &signer)?;
        assert!(resigned.verify_signature(&pin)?);
        let value = serde_json::to_value(&resigned)?;

        // The missing pin still takes precedence over the bad action hash.
        let missing = verify_receipt(&value, None);
        assert!(!missing.ok);
        assert_eq!(missing.signer_key_hex, pin.id().to_hex());
        assert!(missing
            .error
            .as_deref()
            .is_some_and(|error| error.contains("not in the trusted kernel key")));
        // With the pin installed, the action hash is checked even when the
        // signature would also fail because the content changed.
        let mut altered = value.clone();
        altered["content_hash"] = json!("ff".repeat(32));
        for bad_action in [value, altered] {
            let outcome = verify_receipt(&bad_action, Some(&pin));
            assert!(!outcome.ok, "mismatched parameter hash must not verify");
            assert_eq!(outcome.signer_key_hex, pin.id().to_hex());
            assert!(outcome
                .error
                .as_deref()
                .is_some_and(|error| error.contains("parameter_hash")));
        }
        Ok(())
    }
}
