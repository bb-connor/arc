use chio_core::{
    canonical::UntrustedJsonText,
    crypto::{verify_wrapped, AuthorityRole, KeyId},
    receipt::body::chio_receipt_id,
    receipt::body::{ChioReceipt, CHIO_RECEIPT_SCHEMA},
    receipt::decision::Decision,
    receipt::signing::ChioReceiptSigningBody,
    PublicKey,
};
use serde::{Deserialize, Serialize};

use crate::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptDecisionKind {
    Allow,
    Deny,
    Cancelled,
    Incomplete,
    None,
}

impl From<Option<&Decision>> for ReceiptDecisionKind {
    fn from(value: Option<&Decision>) -> Self {
        match value {
            Some(Decision::Allow) => Self::Allow,
            Some(Decision::Deny { .. }) => Self::Deny,
            Some(Decision::Cancelled { .. }) => Self::Cancelled,
            Some(Decision::Incomplete { .. }) => Self::Incomplete,
            None => Self::None,
        }
    }
}

/// Signature and body integrity only. No archive, replay or execution authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReceiptVerification {
    pub signer: KeyId,
    pub decision: ReceiptDecisionKind,
    pub receipt_kind: String,
    pub boundary_class: String,
    pub trust_level: String,
    pub result: String,
}

pub fn parse_receipt_json(input: &str) -> Result<ChioReceipt> {
    UntrustedJsonText::from_wire(input.as_bytes(), crate::MAX_JSON_INPUT_BYTES)
        .and_then(|text| text.decode_signed())
        .map_err(|error| chio_core::Error::UntrustedInput(error.into()).into())
}

pub fn receipt_body_canonical_json(receipt: &ChioReceipt) -> Result<String> {
    Ok(chio_core::canonical_json_string(
        &ChioReceiptSigningBody::from(&receipt.body()),
    )?)
}

pub fn verify_receipt(
    receipt: &ChioReceipt,
    keys: &[(KeyId, PublicKey)],
    trusted_signers: &[(AuthorityRole, KeyId)],
) -> Result<ReceiptVerification> {
    let resolver = crate::trusted_keys(keys, trusted_signers)?;
    let key = crate::trust::resolve(
        CHIO_RECEIPT_SCHEMA,
        AuthorityRole::Receipt,
        &receipt.signer,
        &resolver,
    )?;
    let body = receipt.body();
    verify_wrapped(
        &key,
        CHIO_RECEIPT_SCHEMA,
        &ChioReceiptSigningBody::from(&body),
        &receipt.signature,
    )?;
    body.validate_signable_semantics()?;
    if !body.action.verify_hash()? || chio_receipt_id(&body)? != body.id {
        return Err(chio_core::Error::SignatureVerificationFailed.into());
    }
    let semantics = body.semantic_fields();
    Ok(ReceiptVerification {
        signer: body.signer,
        decision: ReceiptDecisionKind::from(body.decision.as_ref()),
        receipt_kind: semantics.receipt_kind.as_str().into(),
        boundary_class: semantics.boundary_class.as_str().into(),
        trust_level: body.trust_level.as_str().into(),
        result: semantics.result_label(body.decision.as_ref()).into(),
    })
}

pub fn verify_receipt_json(
    input: &str,
    keys: &[(KeyId, PublicKey)],
    trusted_signers: &[(AuthorityRole, KeyId)],
) -> Result<ReceiptVerification> {
    verify_receipt(&parse_receipt_json(input)?, keys, trusted_signers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::{
        crypto::{RoleSigner, Signer},
        receipt::body::ChioReceiptBody,
        receipt::decision::ToolCallAction,
        receipt::metadata::GuardEvidence,
        sha256_hex,
    };

    fn sample_receipt(
        signer: &RoleSigner,
        decision: Decision,
        subject: Option<KeyId>,
    ) -> Result<ChioReceipt> {
        let action = ToolCallAction::from_parameters(serde_json::json!({
            "path": "/workspace/docs/roadmap.md",
            "mode": "read"
        }))?;
        let body = ChioReceiptBody {
            id: "rcpt-bindings-allow".to_string(),
            timestamp: 1710000100,
            capability_id: "cap-bindings-001".to_string(),
            tool_server: "srv-files".to_string(),
            tool_name: "file_read".to_string(),
            action,
            decision: Some(decision),
            receipt_kind: chio_core::receipt::kinds::ReceiptKind::MediatedDecision,
            boundary_class: chio_core::receipt::kinds::BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: chio_core::receipt::kinds::ToolOrigin::CallerExecuted,
            redaction_mode: chio_core::receipt::kinds::RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: sha256_hex(br#"{"ok":true}"#),
            policy_hash: "policy-bindings-v1".to_string(),
            evidence: vec![GuardEvidence {
                guard_name: "ForbiddenPathGuard".to_string(),
                verdict: true,
                details: Some("path allowed".to_string()),
            }],
            metadata: Some(serde_json::json!({
                "surface": "bindings-test"
            })),
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: signer.public_key()?.id(),
            subject,
        };
        Ok(ChioReceipt::sign(body, signer)?)
    }

    #[test]
    fn receipt_denial_verifies_without_authorizing() -> Result<()> {
        let role = AuthorityRole::Receipt;
        let signer = crate::tests::signer(role, 7);
        let pin = signer.public_key()?;
        let receipt = sample_receipt(
            &signer,
            Decision::Deny {
                reason: "denied".into(),
                guard: "guard".into(),
            },
            None,
        )?;
        let evidence = crate::tests::policy_cases(
            &serde_json::to_string(&receipt)?,
            role,
            pin.clone(),
            verify_receipt_json,
        )?;
        assert_eq!(evidence.decision, ReceiptDecisionKind::Deny);
        assert_eq!(evidence.result, "Denied");
        assert_eq!(evidence.signer, pin.id());
        assert_eq!(evidence.signer, receipt.signer);
        Ok(())
    }

    #[test]
    fn unsealed_receipt_cannot_claim_archive() -> Result<()> {
        let role = AuthorityRole::Receipt;
        let signer = crate::tests::signer(role, 7);
        let pin = signer.public_key()?;
        let mut receipt = sample_receipt(&signer, Decision::Allow, None)?;
        let keys = [(pin.id(), pin.clone())];
        let pins = [(role, pin.id())];
        let evidence = verify_receipt(&receipt, &keys, &pins)?;
        let from_json = crate::tests::policy_cases(
            &serde_json::to_string(&receipt)?,
            role,
            pin,
            verify_receipt_json,
        )?;
        assert_eq!(from_json, evidence);
        let mut wire = serde_json::to_value(&receipt)?;
        assert!(wire.get("subject").is_none());
        wire["subject"] = serde_json::Value::Null;
        assert!(matches!(
            verify_receipt_json(&serde_json::to_string(&wire)?, &keys, &pins),
            Err(crate::Error::Core(chio_core::Error::UntrustedInput(_)))
        ));
        assert_eq!(evidence.decision, ReceiptDecisionKind::Allow);
        assert_eq!(evidence.receipt_kind, "mediated_decision");
        assert_eq!(evidence.boundary_class, "prevent");
        assert_eq!(evidence.trust_level, "mediated");
        assert_eq!(evidence.result, "Authorized");
        let report = serde_json::to_value(evidence)?;
        for field in [
            "archive_verified",
            "authorized",
            "presentation_verified",
            "ok",
        ] {
            assert!(report.get(field).is_none());
        }
        receipt.id = "rcpt-symbolic-invalid".into();
        assert!(matches!(
            verify_receipt(&receipt, &keys, &pins),
            Err(crate::Error::Core(chio_core::Error::SignatureRejected))
        ));
        Ok(())
    }

    // Sign the exact malformed body. ChioReceipt::sign would bind a new nonce
    // and recompute the ID, removing the inconsistency under test.
    fn assert_signed_inconsistency(
        mut receipt: ChioReceipt,
        signer: &RoleSigner,
        pin: &PublicKey,
    ) -> Result<()> {
        let body = ChioReceiptSigningBody::from(&receipt.body());
        let (outcome, _) = chio_core::crypto::sign_wrapped(signer, CHIO_RECEIPT_SCHEMA, &body)?;
        receipt.signature = outcome.signature;
        verify_wrapped(pin, CHIO_RECEIPT_SCHEMA, &body, &receipt.signature)?;

        let keys = [(pin.id(), pin.clone())];
        let pins = [(AuthorityRole::Receipt, pin.id())];
        for result in [
            verify_receipt(&receipt, &keys, &pins),
            verify_receipt_json(&serde_json::to_string(&receipt)?, &keys, &pins),
        ] {
            assert!(matches!(
                result,
                Err(crate::Error::Core(
                    chio_core::Error::SignatureVerificationFailed
                ))
            ));
        }
        Ok(())
    }

    #[test]
    fn signed_but_inconsistent_receipt_is_refused() -> Result<()> {
        let signer = crate::tests::signer(AuthorityRole::Receipt, 7);
        let pin = signer.public_key()?;
        let original = sample_receipt(&signer, Decision::Allow, None)?;
        for change_hash in [false, true] {
            let mut receipt = original.clone();
            if change_hash {
                receipt.action.parameter_hash = sha256_hex(b"unrelated");
                receipt.id = chio_receipt_id(&receipt.body())?;
            } else {
                receipt.id = sha256_hex(b"unrelated");
            }
            assert_eq!(receipt.action.verify_hash()?, !change_hash);
            assert_eq!(chio_receipt_id(&receipt.body())? == receipt.id, change_hash);
            assert_signed_inconsistency(receipt, &signer, &pin)?;
        }
        Ok(())
    }

    #[test]
    fn receipt_subject_is_bound_to_signature_and_id() -> Result<()> {
        let signer = crate::tests::signer(AuthorityRole::Receipt, 7);
        let pin = signer.public_key()?;
        let subject = crate::tests::signer(AuthorityRole::Subject, 8)
            .public_key()?
            .id();
        let other = crate::tests::signer(AuthorityRole::Subject, 9)
            .public_key()?
            .id();
        let keys = [(pin.id(), pin.clone())];
        let pins = [(AuthorityRole::Receipt, pin.id())];
        let original = sample_receipt(&signer, Decision::Allow, Some(subject))?;
        let json = serde_json::to_string(&original)?;
        let parsed = parse_receipt_json(&json)?;
        assert_eq!(parsed.subject, Some(subject));
        assert_eq!(parsed.id, chio_receipt_id(&parsed.body())?);
        assert_eq!(
            verify_receipt_json(&json, &keys, &pins)?,
            verify_receipt(&original, &keys, &pins)?
        );
        let signed: serde_json::Value =
            serde_json::from_str(&receipt_body_canonical_json(&parsed)?)?;
        assert_eq!(signed["body"]["subject"], serde_json::to_value(subject)?);
        assert_eq!(
            signed["body"]["metadata"]["chio_receipt_signing_nonce"],
            "rcpt-bindings-allow"
        );

        for replacement in [None, Some(other)] {
            let mut changed = original.clone();
            changed.subject = replacement;
            assert_ne!(chio_receipt_id(&changed.body())?, original.id);
            assert!(matches!(
                verify_receipt(&changed, &keys, &pins),
                Err(crate::Error::Core(chio_core::Error::SignatureRejected))
            ));
            assert_signed_inconsistency(changed, &signer, &pin)?;
        }
        Ok(())
    }
}
