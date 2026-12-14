//! In-memory `LocalCreditAccount` IOU mint path.
//!
//! The account resolves a trusted Receipt key on every evaluation. Only
//! verified, mediated allow receipts with a positive charge can mint an IOU.
//! An independent Subject signs the IOU. Re-evaluation preserves the IOU id
//! and signed statement, even if the signature bytes change.

use std::sync::Arc;

use crate::crypto::{sha256_hex, AuthorityRole, RoleKeyResolver, RoleSigner, Signer};
use crate::hook::{
    sign_iou, CreditEvaluatorError, CreditEvaluatorHook, IouEnvelope, IouEnvelopeBody,
    IOU_ENVELOPE_SCHEMA,
};
use crate::obligation::{CreditAdmissionStore, CreditAdmissionStoreAdapter};
use crate::receipt::body::ChioReceipt;
use crate::receivable_iou::{
    mint_receivable_iou, ReceivableIouError, ReceivableIouMintContext, ReceivableIouReceiptTrust,
    SignedReceivableIou,
};

/// Deterministic IOU id derivation from the originating receipt id.
///
/// Using a SHA-256 of the receipt id keeps the IOU id stable across
/// re-evaluation, which a property test depends on.
fn derive_iou_id(receipt_id: &str) -> String {
    format!("iou-{}", &sha256_hex(receipt_id.as_bytes())[..32])
}

/// Mints IOUs using an independent Subject signer and live Receipt policy.
pub struct LocalCreditAccount {
    issuer: Arc<RoleSigner>,
    receipt_trust: ReceivableIouReceiptTrust,
}

impl LocalCreditAccount {
    /// An empty resolver refuses all receipts.
    #[must_use]
    pub fn new(
        issuer: Arc<RoleSigner>,
        receipt_keys: Arc<dyn RoleKeyResolver + Send + Sync>,
    ) -> Self {
        Self {
            issuer,
            receipt_trust: ReceivableIouReceiptTrust::new(receipt_keys),
        }
    }

    #[must_use]
    pub const fn receipt_trust(&self) -> &ReceivableIouReceiptTrust {
        &self.receipt_trust
    }

    pub fn mint_receivable_iou<S: CreditAdmissionStore>(
        &self,
        credit_admission_store: &CreditAdmissionStoreAdapter<S>,
        context: &ReceivableIouMintContext<'_>,
    ) -> Result<SignedReceivableIou, ReceivableIouError> {
        mint_receivable_iou(
            &self.issuer,
            &self.receipt_trust,
            credit_admission_store,
            context,
        )
    }
}

impl CreditEvaluatorHook for LocalCreditAccount {
    fn evaluate(&self, receipt: &ChioReceipt) -> Result<Option<IouEnvelope>, CreditEvaluatorError> {
        self.receipt_trust
            .verify_integrity(receipt)
            .map_err(|error| match error {
                ReceivableIouError::ReceiptSignerUntrusted => {
                    CreditEvaluatorError::SignerUntrusted {
                        receipt_id: receipt.id.clone(),
                        kernel_key: receipt.signer,
                    }
                }
                _ => CreditEvaluatorError::SignatureInvalid {
                    receipt_id: receipt.id.clone(),
                },
            })?;

        // Only mediated/prevent allow receipts are eligible. Trace or
        // advisory observations use a non-mediated decision slot and
        // must never mint IOUs.
        if !receipt.is_allowed() {
            return Ok(None);
        }

        // Pricing context comes from the receipt's typed financial
        // metadata. Receipts without financial metadata (trace, advisory)
        // carry no manifest price and mint zero IOUs.
        let Some(financial) = receipt.financial_metadata() else {
            return Ok(None);
        };
        if financial.cost_charged == 0 {
            return Ok(None);
        }

        if self.issuer.role() != AuthorityRole::Subject {
            return Err(CreditEvaluatorError::Signing(
                "IOU issuer requires the Subject role".to_owned(),
            ));
        }
        let selected = self
            .issuer
            .public_key()
            .map_err(|_| CreditEvaluatorError::Signing("issuer identity unavailable".to_owned()))?
            .id();
        if selected == receipt.signer {
            return Err(CreditEvaluatorError::Signing(
                "receipt signer cannot issue an IOU".to_owned(),
            ));
        }
        let body = IouEnvelopeBody {
            schema: IOU_ENVELOPE_SCHEMA.to_string(),
            iou_id: derive_iou_id(&receipt.id),
            receipt_id: receipt.id.clone(),
            receipt_timestamp: receipt.timestamp,
            tenant_id: receipt.tenant_id.clone(),
            tool_server: receipt.tool_server.clone(),
            tool_name: receipt.tool_name.clone(),
            capability_id: receipt.capability_id.clone(),
            amount_units: financial.cost_charged,
            currency: financial.currency.clone(),
        };
        sign_iou(body, &self.issuer, selected)
            .map(Some)
            .map_err(|_| CreditEvaluatorError::Signing("issuer signature rejected".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        DisjointRoleKeys, KeyId, Keypair, PublicKey, SigningMessage, SigningOutcome,
    };
    use crate::receipt::{
        body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
        economics::FinancialReceiptMetadata, economics::SettlementStatus, kinds::TrustLevel,
        metadata::GuardEvidence,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn subject(key: Keypair) -> Arc<RoleSigner> {
        Arc::new(RoleSigner::new(AuthorityRole::Subject, Arc::new(key)))
    }

    fn account_for(
        receipt_key: PublicKey,
    ) -> TestResult<(LocalCreditAccount, Arc<DisjointRoleKeys>)> {
        let issuer = Keypair::generate();
        let keys = Arc::new(DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, receipt_key),
            (AuthorityRole::Subject, issuer.public_key()),
        ])?);
        Ok((LocalCreditAccount::new(subject(issuer), keys.clone()), keys))
    }

    fn make_action() -> chio_core_types::Result<ToolCallAction> {
        ToolCallAction::from_parameters(serde_json::json!({"path": "/tmp/x"}))
    }

    fn make_signed_receipt(
        kp: &Keypair,
        decision: Decision,
        financial: Option<FinancialReceiptMetadata>,
    ) -> chio_core_types::Result<ChioReceipt> {
        make_signed_receipt_with_action(kp, decision, financial, make_action()?)
    }

    fn make_signed_receipt_with_action(
        kp: &Keypair,
        decision: Decision,
        financial: Option<FinancialReceiptMetadata>,
        action: ToolCallAction,
    ) -> chio_core_types::Result<ChioReceipt> {
        let metadata = financial.map(|fin| serde_json::json!({"financial": fin}));
        let body = ChioReceiptBody {
            id: "rcpt-iou-001".to_string(),
            timestamp: 1_710_000_000,
            capability_id: "cap-001".to_string(),
            tool_server: "srv-files".to_string(),
            tool_name: "file_read".to_string(),
            action,
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            decision: Some(decision),
            content_hash: sha256_hex(br#"{"ok":true}"#),
            policy_hash: sha256_hex(b"policy"),
            evidence: vec![GuardEvidence {
                guard_name: "ForbiddenPathGuard".to_string(),
                verdict: true,
                details: None,
            }],
            metadata,
            trust_level: TrustLevel::default(),
            tenant_id: Some("tenant-a".to_string()),
            signer: kp.public_key().id(),
            subject: None,
        };
        ChioReceipt::sign(
            body,
            &RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp.clone())),
        )
    }

    fn priced_metadata() -> FinancialReceiptMetadata {
        FinancialReceiptMetadata {
            grant_index: 0,
            cost_charged: 250,
            currency: "USD".to_string(),
            budget_remaining: Some(750),
            budget_total: Some(1000),
            delegation_depth: 1,
            root_budget_holder: "tenant-a".to_string(),
            payment_reference: None,
            settlement_status: SettlementStatus::Pending,
            cost_breakdown: None,
            oracle_evidence: None,
            attempted_cost: None,
        }
    }

    #[test]
    fn allow_with_priced_metadata_mints_one_iou() -> TestResult {
        let kp = Keypair::generate();
        let (account, keys) = account_for(kp.public_key())?;
        let receipt = make_signed_receipt(&kp, Decision::Allow, Some(priced_metadata()))?;
        let envelope = account
            .evaluate(&receipt)?
            .ok_or("priced allow receipt did not mint an IOU")?;
        assert_eq!(envelope.body.amount_units, 250);
        assert_eq!(envelope.body.currency, "USD");
        assert_eq!(envelope.body.receipt_id, receipt.id);
        assert_eq!(envelope.body.tenant_id.as_deref(), Some("tenant-a"));
        assert_ne!(envelope.signer, receipt.signer);
        let verified = envelope.verify(keys.as_ref())?;
        assert_eq!(verified.body().receipt_id, receipt.id);
        Ok(())
    }

    #[test]
    fn allow_without_financial_metadata_mints_zero_iou() -> TestResult {
        let kp = Keypair::generate();
        let (account, _) = account_for(kp.public_key())?;
        let receipt = make_signed_receipt(&kp, Decision::Allow, None)?;
        assert!(account.evaluate(&receipt)?.is_none());
        Ok(())
    }

    #[test]
    fn allow_with_zero_cost_metadata_mints_zero_iou() -> TestResult {
        let kp = Keypair::generate();
        let (account, _) = account_for(kp.public_key())?;
        let mut financial = priced_metadata();
        financial.cost_charged = 0;
        let receipt = make_signed_receipt(&kp, Decision::Allow, Some(financial))?;
        assert!(account.evaluate(&receipt)?.is_none());
        Ok(())
    }

    #[test]
    fn deny_decision_mints_zero_iou_even_with_price() -> TestResult {
        let kp = Keypair::generate();
        let (account, _) = account_for(kp.public_key())?;
        let receipt = make_signed_receipt(
            &kp,
            Decision::Deny {
                reason: "blocked".to_string(),
                guard: "ForbiddenPathGuard".to_string(),
            },
            Some(priced_metadata()),
        )?;
        assert!(account.evaluate(&receipt)?.is_none());
        Ok(())
    }

    #[test]
    fn tampered_signature_returns_signature_invalid() -> TestResult {
        let kp = Keypair::generate();
        let (account, _) = account_for(kp.public_key())?;
        let mut receipt = make_signed_receipt(&kp, Decision::Allow, Some(priced_metadata()))?;
        // Mutate a signed field to invalidate the signature.
        receipt.tool_name = "file_write".to_string();
        match account.evaluate(&receipt) {
            Err(CreditEvaluatorError::SignatureInvalid { receipt_id }) => {
                assert_eq!(receipt_id, receipt.id);
            }
            other => panic!("expected SignatureInvalid, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn mismatched_action_hash_returns_signature_invalid() -> TestResult {
        let kp = Keypair::generate();
        let (account, _) = account_for(kp.public_key())?;
        let mut action = make_action()?;
        action.parameters = serde_json::json!({"path": "/tmp/changed"});
        let receipt =
            make_signed_receipt_with_action(&kp, Decision::Allow, Some(priced_metadata()), action)?;

        match account.evaluate(&receipt) {
            Err(CreditEvaluatorError::SignatureInvalid { receipt_id }) => {
                assert_eq!(receipt_id, receipt.id);
            }
            other => panic!("expected SignatureInvalid, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn untrusted_kernel_key_returns_signer_untrusted() -> TestResult {
        let kp = Keypair::generate();
        let trusted = Keypair::generate();
        let (account, _) = account_for(trusted.public_key())?;
        let receipt = make_signed_receipt(&kp, Decision::Allow, Some(priced_metadata()))?;

        match account.evaluate(&receipt) {
            Err(CreditEvaluatorError::SignerUntrusted {
                receipt_id,
                kernel_key,
            }) => {
                assert_eq!(receipt_id, receipt.id);
                assert_eq!(kernel_key, kp.public_key().id());
            }
            other => panic!("expected SignerUntrusted, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn iou_id_is_deterministic_across_re_evaluation() -> TestResult {
        let kp = Keypair::generate();
        let (account, _) = account_for(kp.public_key())?;
        let receipt = make_signed_receipt(&kp, Decision::Allow, Some(priced_metadata()))?;
        let first = account.evaluate(&receipt)?.ok_or("missing priced IOU")?;
        let second = account.evaluate(&receipt)?.ok_or("missing priced IOU")?;
        assert_eq!(first.body.iou_id, second.body.iou_id);
        assert_eq!(first.body, second.body);
        assert_eq!(first.body_ref()?, second.body_ref()?);
        Ok(())
    }

    #[test]
    fn signed_receipt_with_an_incorrect_content_id_cannot_mint() -> TestResult {
        use crate::crypto::sign_wrapped;
        use crate::receipt::{body::CHIO_RECEIPT_SCHEMA, signing::ChioReceiptSigningBody};

        let kernel = Keypair::generate();
        let (account, _) = account_for(kernel.public_key())?;
        let mut receipt = make_signed_receipt(&kernel, Decision::Allow, Some(priced_metadata()))?;
        let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(kernel));
        receipt.id = sha256_hex(b"another receipt");
        let signing_body = ChioReceiptSigningBody::from(&receipt.body());
        receipt.signature = sign_wrapped(&signer, CHIO_RECEIPT_SCHEMA, &signing_body)?
            .0
            .signature;
        assert!(matches!(
            account.evaluate(&receipt),
            Err(CreditEvaluatorError::SignatureInvalid { .. })
        ));
        Ok(())
    }

    struct LiveReceiptKeys {
        key: PublicKey,
        enrolled: AtomicBool,
        queries: AtomicUsize,
    }

    impl RoleKeyResolver for LiveReceiptKeys {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            if role == AuthorityRole::Receipt
                && *id == self.key.id()
                && self.enrolled.load(Ordering::SeqCst)
            {
                Some(self.key.clone())
            } else {
                None
            }
        }
    }

    #[test]
    fn receipt_from_a_kernel_removed_from_the_resolver_is_refused_on_the_next_evaluation(
    ) -> TestResult {
        let kernel = Keypair::generate();
        let keys = Arc::new(LiveReceiptKeys {
            key: kernel.public_key(),
            enrolled: AtomicBool::new(true),
            queries: AtomicUsize::new(0),
        });
        let account = LocalCreditAccount::new(subject(Keypair::generate()), keys.clone());
        let receipt = make_signed_receipt(&kernel, Decision::Allow, Some(priced_metadata()))?;
        assert!(account.evaluate(&receipt)?.is_some());
        assert_eq!(keys.queries.load(Ordering::SeqCst), 1);
        keys.enrolled.store(false, Ordering::SeqCst);
        assert!(matches!(
            account.evaluate(&receipt),
            Err(CreditEvaluatorError::SignerUntrusted { .. })
        ));
        assert_eq!(keys.queries.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[test]
    fn empty_receipt_resolver_mints_nothing() -> TestResult {
        let receipt = make_signed_receipt(
            &Keypair::generate(),
            Decision::Allow,
            Some(priced_metadata()),
        )?;
        let account = LocalCreditAccount::new(
            subject(Keypair::generate()),
            Arc::new(DisjointRoleKeys::from_pins([])?),
        );
        assert!(matches!(
            account.evaluate(&receipt),
            Err(CreditEvaluatorError::SignerUntrusted { .. })
        ));
        Ok(())
    }

    struct SubstitutedKey(PublicKey);

    impl RoleKeyResolver for SubstitutedKey {
        fn resolve(&self, _: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn receipt_verified_under_the_resolved_key_not_the_embedded_one() -> TestResult {
        let kernel = Keypair::generate();
        let mut receipt = make_signed_receipt(&kernel, Decision::Allow, Some(priced_metadata()))?;
        let wrong_role = Arc::new(DisjointRoleKeys::from_pins([(
            AuthorityRole::Subject,
            kernel.public_key(),
        )])?);
        let wrong_id = Arc::new(SubstitutedKey(Keypair::generate().public_key()));
        let issuer = subject(Keypair::generate());
        for account in [
            LocalCreditAccount::new(issuer.clone(), wrong_role),
            LocalCreditAccount::new(issuer, wrong_id),
        ] {
            assert!(matches!(
                account.evaluate(&receipt),
                Err(CreditEvaluatorError::SignerUntrusted { .. })
            ));
        }
        let (account, _) = account_for(kernel.public_key())?;
        assert!(account.evaluate(&receipt)?.is_some());
        receipt.signature = make_signed_receipt(&kernel, Decision::Allow, None)?.signature;
        assert!(matches!(
            account.evaluate(&receipt),
            Err(CreditEvaluatorError::SignatureInvalid { .. })
        ));
        Ok(())
    }

    #[test]
    fn iou_issuer_equal_to_the_kernel_key_id_is_refused() -> TestResult {
        let kernel = Keypair::generate();
        let receipt = make_signed_receipt(&kernel, Decision::Allow, Some(priced_metadata()))?;
        let keys = Arc::new(DisjointRoleKeys::from_pins([(
            AuthorityRole::Receipt,
            kernel.public_key(),
        )])?);
        let account = LocalCreditAccount::new(subject(kernel), keys);
        assert!(matches!(
            account.evaluate(&receipt),
            Err(CreditEvaluatorError::Signing(_))
        ));
        Ok(())
    }

    struct RotatingIssuer {
        initial: PublicKey,
        replacement: Keypair,
        reads: AtomicUsize,
        signs: AtomicUsize,
    }

    impl Signer for RotatingIssuer {
        fn public_key(&self) -> chio_core_types::Result<PublicKey> {
            if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(self.initial.clone())
            } else {
                Ok(self.replacement.public_key())
            }
        }

        fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
            self.signs.fetch_add(1, Ordering::SeqCst);
            self.replacement.sign(message)
        }
    }

    #[test]
    fn iou_signature_from_a_rotated_subject_cannot_satisfy_the_original_pin() -> TestResult {
        let kernel = Keypair::generate();
        let receipt = make_signed_receipt(&kernel, Decision::Allow, Some(priced_metadata()))?;
        let keys = Arc::new(DisjointRoleKeys::from_pins([(
            AuthorityRole::Receipt,
            kernel.public_key(),
        )])?);
        let backend = Arc::new(RotatingIssuer {
            initial: Keypair::generate().public_key(),
            replacement: kernel,
            reads: AtomicUsize::new(0),
            signs: AtomicUsize::new(0),
        });
        let issuer = Arc::new(RoleSigner::new(AuthorityRole::Subject, backend.clone()));
        // Both the signature and the backend's final key agree. The key
        // chosen before signing is the only independent rotation check.
        let account = LocalCreditAccount::new(issuer, keys);
        assert!(matches!(
            account.evaluate(&receipt),
            Err(CreditEvaluatorError::Signing(_))
        ));
        assert_eq!(backend.signs.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
