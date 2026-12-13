use crate::*;

/// Sign a subjectless [`ChioReceiptBody`] with the selected
/// [`ReceiptSigner`](chio_kernel_core::ReceiptSigner).
///
/// [`chio_kernel_core::sign_receipt`] recomputes the SHA-256 digest of
/// `canonical_content` before signing. Supply the same bytes used for
/// `body.content_hash`. A value uses canonical JSON, a stream uses the
/// concatenated hexadecimal chunk digests, and absent output uses `null`.
///
/// This wrapper requires `body.subject` to be absent. Receipts naming an
/// authenticated subject require [`chio_kernel_core::ReceiptAdmission::sign`].
/// Only transport adapters relaying a trusted subjectless body without the
/// content bytes can use [`chio_kernel_core::sign_receipt_relaying_trusted_body`].
///
/// # Errors
///
/// Returns [`KernelError::ReceiptSigningFailed`] if the digest differs, the
/// body names a subject, `body.signer` differs from the selected key ID,
/// or the signer cannot read its key or sign the canonical body.
pub fn sign_receipt_body(
    body: ChioReceiptBody,
    signer: &chio_kernel_core::ReceiptSigner<'_>,
    canonical_content: &[u8],
) -> Result<ChioReceipt, KernelError> {
    chio_kernel_core::sign_receipt(body, signer, canonical_content)
        .map_err(crate::kernel::signing_authority::receipt_signing_failed)
}

#[cfg(test)]
mod borrowed_preimage_tests {
    //! `sign_receipt_body` recomputes
    //! `sha256_hex(canonical_content)` from the borrowed preimage slice before
    //! any signing work, so render-A / sign-B is refused fail-closed.
    use chio_core::crypto::{AuthorityRole, KeyId, Keypair, RoleSigner};
    use chio_core::receipt::body::ChioReceiptBody;
    use chio_core::receipt::decision::{Decision, ToolCallAction};
    use chio_core::receipt::kinds::TrustLevel;
    use chio_kernel_core::ReceiptSigner;
    use std::sync::Arc;

    use super::sign_receipt_body;
    use crate::KernelError;

    const PREIMAGE: &[u8] = br#"{"q":"borrowed-preimage"}"#;

    fn seed() -> [u8; 32] {
        let raw = b"chio-borrowed-preimage-test-seed";
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        out
    }

    fn body_for(signer: KeyId, content_hash: String) -> ChioReceiptBody {
        ChioReceiptBody {
            id: "rcpt-borrowed-preimage".to_string(),
            timestamp: 1_700_000_010,
            capability_id: "cap-borrowed".to_string(),
            tool_server: "audit-server".to_string(),
            tool_name: "report".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({"q": "borrowed-preimage"}))
                .expect("action canonicalises"),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash,
            policy_hash: "policy-borrowed".to_string(),
            evidence: Vec::new(),
            metadata: None,
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer,
            // This fixture tests the borrowed content bytes without an admission.
            subject: None,
        }
    }

    #[test]
    fn borrowed_hash_path_signs_matching_body() -> Result<(), chio_kernel_core::ReceiptSigningError>
    {
        // A body whose claimed `content_hash` matches the borrowed preimage must
        // sign: the borrowed-slice recompute agrees, so the hash check admits
        // the legitimate receipt.
        let kp = Keypair::from_seed(&seed());
        let pin = kp.public_key();
        let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp));
        let signer = ReceiptSigner::new(&role)?;
        let body = body_for(pin.id(), chio_core::crypto::sha256_hex(PREIMAGE));

        let receipt = sign_receipt_body(body, &signer, PREIMAGE)
            .expect("matching body must sign through the borrowed-slice recompute path");
        assert_eq!(receipt.signer, pin.id());
        assert_eq!(receipt.subject, None);
        assert_eq!(
            receipt.content_hash,
            chio_core::crypto::sha256_hex(PREIMAGE)
        );
        assert!(
            receipt
                .verify_signature(&pin)
                .expect("produced signature must verify"),
            "produced signature must verify under the signing key"
        );
        Ok(())
    }

    #[test]
    fn borrowed_hash_path_refuses_render_a_sign_b(
    ) -> Result<(), chio_kernel_core::ReceiptSigningError> {
        // WYSIWYS: the body binds `content_hash` to PREIMAGE but the
        // signer is handed a DIFFERENT preimage. The borrowed-slice recompute
        // must disagree and refuse, proving the clone-free hash check still
        // recomputes-and-refuses (case 4 must not weaken the gate).
        let kp = Keypair::from_seed(&seed());
        let pin = kp.public_key();
        let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp));
        let signer = ReceiptSigner::new(&role)?;
        let body = body_for(pin.id(), chio_core::crypto::sha256_hex(PREIMAGE));
        let attacker_preimage = br#"{"q":"a-different-thing"}"#;

        let err = sign_receipt_body(body, &signer, attacker_preimage)
            .expect_err("render-A / sign-B must fail closed on the borrowed-slice path");
        match err {
            KernelError::ReceiptSigningFailed(message) => {
                assert!(
                    message.contains("content_hash mismatch")
                        && message.contains("WYSIWYS refused"),
                    "expected WYSIWYS content-hash mismatch diagnostic, got {message}"
                );
            }
            other => panic!("expected ReceiptSigningFailed, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn borrowed_hash_path_refuses_a_different_receipt_key(
    ) -> Result<(), chio_kernel_core::ReceiptSigningError> {
        let kp = Keypair::from_seed(&seed());
        let pin = kp.public_key();
        let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp));
        let signer = ReceiptSigner::new(&role)?;
        let other_id = Keypair::from_seed(&[45; 32]).public_key().id();
        assert_ne!(other_id, pin.id());
        let body = body_for(other_id, chio_core::crypto::sha256_hex(PREIMAGE));
        assert!(matches!(
            sign_receipt_body(body, &signer, PREIMAGE),
            Err(KernelError::ReceiptSigningFailed(reason))
                if reason == "kernel signing key does not match receipt body kernel_key"
        ));
        Ok(())
    }
}
