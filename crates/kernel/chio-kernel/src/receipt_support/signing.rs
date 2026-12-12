use crate::*;

/// Sign an already-assembled [`ChioReceiptBody`] with a Receipt-role
/// [`ReceiptSigner`](chio_kernel_core::ReceiptSigner), recomputing
/// `content_hash` inside the trust boundary (WYSIWYS).
///
/// Delegates to `chio_kernel_core::sign_receipt`, the production
/// recompute-and-refuse primitive, so this signing path is held to the
/// same WYSIWYS contract as the inline classical path and the mpsc signing
/// task. `canonical_content` is the exact byte preimage the body's
/// `content_hash` was derived from (for a value output the RFC 8785 canonical
/// JSON; for a stream receipt the concatenated per-chunk digest preimage; for an
/// empty output the literal `null` canonicalization). The signer recomputes
/// `sha256_hex(canonical_content)` and refuses to sign when it disagrees with
/// `body.content_hash`, closing the render-A / sign-B forgery on this path
/// too rather than leaving it as a caller-hash-trust seam. This wrapper and the
/// ordinary inline path bind the same canonical body for the same signer and
/// content. Fresh randomized signatures need not be byte-identical.
///
/// Callers that genuinely cannot carry the content preimage (the thin transport
/// adapters relaying an already-minted body across an FFI/WASM boundary) must
/// use `chio_kernel_core::sign_receipt_relaying_trusted_body` directly, which is
/// the explicit, auditable trusted-relay seam tracked; this
/// content-bearing kernel wrapper is not that seam.
///
/// # Errors
///
/// Returns [`KernelError::ReceiptSigningFailed`] when:
/// - the body's claimed `content_hash` does not match
///   `sha256_hex(canonical_content)` (fail-closed: render-A / sign-B refused), OR
/// - the body's `kernel_key` does not match the signer's public key
///   (fail-closed: the signing path refuses to issue a signature that would not
///   verify), OR
/// - canonical signing fails.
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
    use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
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

    fn body_for(kernel_key: chio_core::crypto::PublicKey, content_hash: String) -> ChioReceiptBody {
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
            kernel_key,
            bbs_projection_version: None,
        }
    }

    #[test]
    fn borrowed_hash_path_signs_matching_body() -> Result<(), chio_kernel_core::ReceiptSigningError>
    {
        // A body whose claimed `content_hash` matches the borrowed preimage must
        // sign: the borrowed-slice recompute agrees, so the hash check admits
        // the legitimate receipt.
        let kp = Keypair::from_seed(&seed());
        let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp.clone()));
        let signer = ReceiptSigner::new(&role)?;
        let body = body_for(kp.public_key(), chio_core::crypto::sha256_hex(PREIMAGE));

        let receipt = sign_receipt_body(body, &signer, PREIMAGE)
            .expect("matching body must sign through the borrowed-slice recompute path");
        assert!(
            receipt
                .verify_signature(&kp.public_key())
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
        let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp.clone()));
        let signer = ReceiptSigner::new(&role)?;
        let body = body_for(kp.public_key(), chio_core::crypto::sha256_hex(PREIMAGE));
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
        let role = RoleSigner::new(
            AuthorityRole::Receipt,
            Arc::new(Keypair::from_seed(&seed())),
        );
        let signer = ReceiptSigner::new(&role)?;
        let body = body_for(
            Keypair::from_seed(&[45; 32]).public_key(),
            chio_core::crypto::sha256_hex(PREIMAGE),
        );
        assert!(matches!(
            sign_receipt_body(body, &signer, PREIMAGE),
            Err(KernelError::ReceiptSigningFailed(reason)) if reason.contains("kernel_key")
        ));
        Ok(())
    }
}
