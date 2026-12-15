//! Per-export Receipt verification, Checkpoint enrollment and commitment signing.

use std::sync::Arc;

use chio_bundle_verify::BundleVerifyError;
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, PublicKey, RoleKeyResolver, RoleSigner, Signer,
    SigningMessage, SigningOutcome,
};
use chio_core::receipt::checkpoint::CheckpointTransparencySummary;
use chio_core::receipt::evidence::{EvidenceExportBundle, EVIDENCE_EXPORT_COMMITMENT_SCHEMA};
use chio_kernel::receipt_store::{ReceiptTrustError, ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::ReceiptStoreError;
use chio_kernel_core::evidence_verify::{
    validate_checkpoint_transparency, verify_checkpoint_transparency_records,
};

use crate::CliError;

/// Operator inputs for one export. The commitment pin is independent of both
/// the signing backend and the keys trusted to verify stored or remote receipts.
pub struct EvidenceExportAuthorities<'a> {
    pub signer: Arc<RoleSigner>,
    pub signer_pin: &'a PublicKey,
    pub receipt_trust: &'a ReceiptTrustSource,
    pub checkpoint_keys: &'a [PublicKey],
}

pub(super) struct ExportSelection {
    signing: Arc<CommitmentSigner>,
    checkpoints: DisjointRoleKeys,
}

struct CommitmentSigner {
    signer: Arc<RoleSigner>,
    signer_pin: PublicKey,
    receipt_trust: ReceiptTrustSource,
    receipts: Arc<TrustedKernelKeys>,
}

impl EvidenceExportAuthorities<'_> {
    pub(super) fn select(self) -> Result<ExportSelection, CliError> {
        let role = self.signer.role();
        if role != AuthorityRole::Receipt {
            return Err(chio_core::Error::RoleRefusedSchema { role }.into());
        }
        if self.checkpoint_keys.is_empty() {
            return Err(BundleVerifyError::trust_invalid("no Checkpoint keys enrolled").into());
        }
        let receipts = self
            .receipt_trust
            .snapshot()
            .map_err(ReceiptStoreError::from)?;
        let checkpoints = DisjointRoleKeys::from_pins(
            self.checkpoint_keys
                .iter()
                .cloned()
                .map(|key| (AuthorityRole::Checkpoint, key)),
        )?;
        for key in receipts.keys().chain(std::iter::once(self.signer_pin)) {
            if checkpoints
                .resolve(AuthorityRole::Checkpoint, &key.id())
                .is_some()
            {
                return Err(BundleVerifyError::trust_invalid(
                    "Receipt and Checkpoint enrollments must be disjoint",
                )
                .into());
            }
        }
        let signing = Arc::new(CommitmentSigner {
            signer: self.signer,
            signer_pin: self.signer_pin.clone(),
            receipt_trust: self.receipt_trust.clone(),
            receipts,
        });
        signing.public_key()?;
        Ok(ExportSelection {
            signing,
            checkpoints,
        })
    }
}

impl CommitmentSigner {
    fn check_pin(&self, key: &PublicKey) -> Result<(), chio_core::Error> {
        if key.id() != self.signer_pin.id() || key.as_bytes() != self.signer_pin.as_bytes() {
            return Err(chio_core::Error::SignerKeyMismatch);
        }
        Ok(())
    }
}

impl ExportSelection {
    pub(super) fn receipt_trust(&self) -> &ReceiptTrustSource {
        &self.signing.receipt_trust
    }

    pub(super) fn receipts(&self) -> &Arc<TrustedKernelKeys> {
        &self.signing.receipts
    }

    pub(super) fn commitment_signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Receipt, self.signing.clone())
    }

    pub(super) fn require_current(&self) -> Result<(), CliError> {
        self.signing.public_key()?;
        Ok(())
    }

    pub(super) fn verify_evidence(
        &self,
        bundle: &EvidenceExportBundle,
        supplied: Option<&CheckpointTransparencySummary>,
    ) -> Result<CheckpointTransparencySummary, CliError> {
        self.receipt_trust()
            .require_current(self.receipts())
            .map_err(ReceiptStoreError::from)?;
        for record in &bundle.tool_receipts {
            self.receipts()
                .verify_tool_receipt(&record.receipt)
                .map_err(ReceiptTrustError::in_signed_artifact)
                .map_err(ReceiptStoreError::from)?;
        }
        for record in &bundle.child_receipts {
            self.receipts()
                .verify_child_receipt(&record.receipt)
                .map_err(ReceiptTrustError::in_signed_artifact)
                .map_err(ReceiptStoreError::from)?;
        }
        for checkpoint in &bundle.checkpoints {
            if self
                .checkpoints
                .resolve(AuthorityRole::Checkpoint, &checkpoint.body.signer)
                .is_none()
            {
                return Err(BundleVerifyError::trust_missing(
                    "checkpoint signer is outside the enrolled Checkpoint keys",
                )
                .into());
            }
        }
        let summary = match supplied {
            Some(summary) => verify_checkpoint_transparency_records(
                &bundle.checkpoints,
                summary,
                &self.checkpoints,
            ),
            None => validate_checkpoint_transparency(&bundle.checkpoints, &self.checkpoints),
        }
        .map_err(|error| {
            BundleVerifyError::inconsistent(format!(
                "checkpoint transparency verification failed: {error}"
            ))
        })?;
        Ok(summary)
    }
}

// The package writer returns only the manifest. Check the actual signing
// outcome here, before it can become an envelope, even if the backend rotates
// and switches back between the caller's preflight and final check.
impl Signer for CommitmentSigner {
    fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
        let key = self.signer.public_key()?;
        self.check_pin(&key)?;
        self.receipt_trust
            .require_current(&self.receipts)
            .map_err(|_| {
                chio_core::Error::SigningFailed("Receipt enrollment changed during export".into())
            })?;
        Ok(key)
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
        use sha2::{Digest, Sha512};

        let schema: [u8; 64] = Sha512::digest(EVIDENCE_EXPORT_COMMITMENT_SCHEMA.as_bytes()).into();
        if message.wrapper_schema_digest() != Some(&schema) {
            return Err(chio_core::Error::SigningFailed(
                "expected an evidence export commitment".into(),
            ));
        }
        self.public_key()?;
        let outcome = self.signer.sign(message)?;
        self.check_pin(&outcome.public_key)?;
        self.public_key()?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::{sha256_hex, Keypair};
    use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody, CHIO_RECEIPT_SCHEMA};
    use chio_core::receipt::checkpoint::{CheckpointWitness, CHECKPOINT_WITNESS_SCHEMA};
    use chio_core::receipt::decision::{Decision, ToolCallAction};
    use chio_core::receipt::evidence::{
        EvidenceChildReceiptRecord, EvidenceChildReceiptScope, EvidenceExportQuery,
        EvidencePackageEnvelope, EvidenceRetentionMetadata, EvidenceToolReceiptRecord,
        EvidenceUncheckpointedReceipt, ExportCommitment,
    };
    use chio_core::receipt::lineage::{ChildRequestReceipt, ChildRequestReceiptBody};
    use chio_core::session::{OperationKind, OperationTerminalState, RequestId, SessionId};
    use chio_core::Error;
    use chio_kernel::receipt_store::ReceiptTrustController;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const PACKAGE: u8 = 71;
    const RECEIPT: u8 = 72;
    const CHECKPOINT: u8 = 73;
    const REPLACEMENT: u8 = 74;

    fn pin(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn receipts() -> TestResult<TrustedKernelKeys> {
        let policy = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin(RECEIPT))])?;
        Ok(TrustedKernelKeys::new([pin(RECEIPT)], &policy)?)
    }

    enum Fault {
        None,
        Swap,
        Withdraw(ReceiptTrustController),
    }

    struct Backend {
        fault: Fault,
        swapped: AtomicBool,
        calls: AtomicUsize,
    }

    impl Backend {
        fn new(fault: Fault) -> Arc<Self> {
            Arc::new(Self {
                fault,
                swapped: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
            })
        }

        fn select(
            self: &Arc<Self>,
            source: &ReceiptTrustSource,
        ) -> Result<ExportSelection, CliError> {
            EvidenceExportAuthorities {
                signer: Arc::new(RoleSigner::new(AuthorityRole::Receipt, self.clone())),
                signer_pin: &pin(PACKAGE),
                receipt_trust: source,
                checkpoint_keys: &[pin(CHECKPOINT)],
            }
            .select()
        }
    }

    impl Signer for Backend {
        fn public_key(&self) -> Result<PublicKey, Error> {
            // Report the substitute only for the inner role signer's outcome check.
            Ok(pin(if self.swapped.swap(false, Ordering::SeqCst) {
                REPLACEMENT
            } else {
                PACKAGE
            }))
        }

        fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let seed = match &self.fault {
                Fault::None => PACKAGE,
                Fault::Swap => {
                    self.swapped.store(true, Ordering::SeqCst);
                    REPLACEMENT
                }
                Fault::Withdraw(controller) => {
                    controller
                        .withdraw()
                        .map_err(|_| Error::SigningFailed("withdrawal failed".into()))?;
                    PACKAGE
                }
            };
            Keypair::from_seed(&[seed; 32]).sign(message)
        }
    }

    fn commitment() -> ExportCommitment {
        ExportCommitment {
            schema: EVIDENCE_EXPORT_COMMITMENT_SCHEMA.into(),
            manifest_sha256: sha256_hex(b"manifest"),
            payload_sha256: sha256_hex(b"payload"),
        }
    }

    // The outer RoleSigner can independently reject a changed key or a
    // withdrawn publication. Observe the adapter before that second check.
    #[derive(Debug, PartialEq, Eq)]
    enum AdapterResult {
        Signed,
        WrongSigner,
        EnrollmentChanged,
        OtherFailure,
    }

    struct Observer {
        adapter: Arc<CommitmentSigner>,
        result: std::sync::OnceLock<AdapterResult>,
    }

    impl Signer for Observer {
        fn public_key(&self) -> Result<PublicKey, Error> {
            self.adapter.public_key()
        }

        fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, Error> {
            let result = self.adapter.sign(message);
            let observed = match &result {
                Ok(_) => AdapterResult::Signed,
                Err(Error::SignerKeyMismatch) => AdapterResult::WrongSigner,
                Err(Error::SigningFailed(reason))
                    if reason == "Receipt enrollment changed during export" =>
                {
                    AdapterResult::EnrollmentChanged
                }
                Err(_) => AdapterResult::OtherFailure,
            };
            assert!(self.result.set(observed).is_ok());
            result
        }
    }

    fn observe_commitment(
        selected: &ExportSelection,
        expected: AdapterResult,
    ) -> Result<EvidencePackageEnvelope, Error> {
        let observer = Arc::new(Observer {
            adapter: selected.signing.clone(),
            result: std::sync::OnceLock::new(),
        });
        let signer = RoleSigner::new(AuthorityRole::Receipt, observer.clone());
        let envelope = EvidencePackageEnvelope::sign(commitment(), &signer);
        assert_eq!(observer.result.get(), Some(&expected));
        envelope
    }

    #[test]
    fn adapter_accepts_the_enrolled_commitment() -> TestResult {
        let backend = Backend::new(Fault::None);
        let selected = backend.select(&ReceiptTrustSource::fixed(receipts()?))?;
        let envelope = observe_commitment(&selected, AdapterResult::Signed)?;
        let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin(PACKAGE))])?;
        assert!(envelope.verify(&pins).is_ok());
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn adapter_itself_refuses_the_substituted_outcome() -> TestResult {
        let backend = Backend::new(Fault::Swap);
        let selected = backend.select(&ReceiptTrustSource::fixed(receipts()?))?;
        assert!(matches!(
            observe_commitment(&selected, AdapterResult::WrongSigner),
            Err(Error::SignerKeyMismatch)
        ));
        selected.require_current()?;
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn adapter_itself_refuses_withdrawal_during_signing() -> TestResult {
        let (controller, source) = ReceiptTrustController::new(receipts()?);
        let backend = Backend::new(Fault::Withdraw(controller));
        let selected = backend.select(&source)?;
        assert!(matches!(
            observe_commitment(&selected, AdapterResult::EnrollmentChanged),
            Err(Error::SigningFailed(_))
        ));
        assert!(matches!(
            source.snapshot(),
            Err(ReceiptTrustError::TrustedKernelSetEmpty)
        ));
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn enrollment_rejects_wrong_role_pin_and_checkpoint_overlap_before_signing() -> TestResult {
        let backend = Backend::new(Fault::None);
        let source = ReceiptTrustSource::fixed(receipts()?);
        let select = |role, expected: &PublicKey, checkpoints: &[PublicKey]| {
            EvidenceExportAuthorities {
                signer: Arc::new(RoleSigner::new(role, backend.clone())),
                signer_pin: expected,
                receipt_trust: &source,
                checkpoint_keys: checkpoints,
            }
            .select()
        };
        assert!(matches!(
            select(AuthorityRole::Checkpoint, &pin(PACKAGE), &[pin(CHECKPOINT)]),
            Err(CliError::Core(Error::RoleRefusedSchema {
                role: AuthorityRole::Checkpoint
            }))
        ));
        assert!(matches!(
            select(
                AuthorityRole::Receipt,
                &pin(REPLACEMENT),
                &[pin(CHECKPOINT)]
            ),
            Err(CliError::Core(Error::SignerKeyMismatch))
        ));
        let disjoint = "Receipt and Checkpoint enrollments must be disjoint";
        for (bad, expected) in [
            (vec![], "no Checkpoint keys enrolled".to_owned()),
            (
                vec![pin(CHECKPOINT), pin(CHECKPOINT)],
                format!("duplicate role key {}", pin(CHECKPOINT).id()),
            ),
            (vec![pin(PACKAGE)], disjoint.to_owned()),
            (vec![pin(RECEIPT)], disjoint.to_owned()),
        ] {
            match select(AuthorityRole::Receipt, &pin(PACKAGE), &bad) {
                Ok(_) => return Err(format!("{expected}: selection was accepted").into()),
                Err(error) => assert!(error.to_string().contains(&expected), "{error}"),
            }
        }
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn commitment_signer_is_scoped_and_cannot_expand_receipt_trust() -> TestResult {
        let backend = Backend::new(Fault::None);
        let selected = backend.select(&ReceiptTrustSource::fixed(receipts()?))?;
        let signer = selected.commitment_signer();
        assert!(matches!(
            chio_core::sign_wrapped(&signer, CHIO_RECEIPT_SCHEMA, &commitment()),
            Err(Error::SigningFailed(message)) if message == "expected an evidence export commitment"
        ));
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        let envelope = EvidencePackageEnvelope::sign(commitment(), &signer)?;
        let expected = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin(PACKAGE))])?;
        // The receipt verification set does not hold the PACKAGE commitment
        // key, so the envelope cannot borrow receipt trust.
        assert!(matches!(
            envelope.clone().verify(selected.receipts().as_ref()),
            Err(Error::UnresolvedSigner {
                role: AuthorityRole::Receipt
            })
        ));
        assert!(envelope.verify(&expected).is_ok());
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn outcome_substitution_is_refused_even_after_switching_back() -> TestResult {
        let backend = Backend::new(Fault::Swap);
        let selected = backend.select(&ReceiptTrustSource::fixed(receipts()?))?;
        assert!(matches!(
            EvidencePackageEnvelope::sign(commitment(), &selected.commitment_signer()),
            Err(Error::SignerKeyMismatch)
        ));
        selected.require_current()?;
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn same_key_republication_before_sign_and_withdrawal_during_sign_both_refuse() -> TestResult {
        let (controller, source) = ReceiptTrustController::new(receipts()?);
        let backend = Backend::new(Fault::None);
        let selected = backend.select(&source)?;
        controller.replace(receipts()?)?;
        assert!(matches!(
            EvidencePackageEnvelope::sign(commitment(), &selected.commitment_signer()),
            Err(Error::SigningFailed(message)) if message == "Receipt enrollment changed during export"
        ));
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        let withdrawing = Backend::new(Fault::Withdraw(controller));
        let selected = withdrawing.select(&source)?;
        assert!(matches!(
            EvidencePackageEnvelope::sign(commitment(), &selected.commitment_signer()),
            Err(Error::SigningFailed(message)) if message == "Receipt enrollment changed during export"
        ));
        assert_eq!(withdrawing.calls.load(Ordering::SeqCst), 1);
        assert!(matches!(
            source.snapshot(),
            Err(ReceiptTrustError::TrustedKernelSetEmpty)
        ));
        Ok(())
    }

    fn evidence(tool_seed: u8, child_seed: u8) -> TestResult<EvidenceExportBundle> {
        let signer = |seed| {
            RoleSigner::new(
                AuthorityRole::Receipt,
                Arc::new(Keypair::from_seed(&[seed; 32])),
            )
        };
        let tool = ChioReceipt::sign(
            ChioReceiptBody {
                id: String::new(),
                timestamp: 24,
                capability_id: "cap".into(),
                tool_server: "tools".into(),
                tool_name: "count".into(),
                action: ToolCallAction::from_parameters(serde_json::json!({"count": 1}))?,
                decision: Some(Decision::Allow),
                receipt_kind: Default::default(),
                boundary_class: Default::default(),
                observation_outcome: None,
                tool_origin: Default::default(),
                redaction_mode: Default::default(),
                actor_chain: Vec::new(),
                content_hash: sha256_hex(b"content"),
                policy_hash: sha256_hex(b"policy"),
                evidence: Vec::new(),
                metadata: None,
                trust_level: Default::default(),
                tenant_id: None,
                signer: pin(tool_seed).id(),
                subject: None,
            },
            &signer(tool_seed),
        )?;
        let child = ChildRequestReceipt::sign(
            ChildRequestReceiptBody {
                id: "child".into(),
                timestamp: 25,
                session_id: SessionId::new("session"),
                parent_request_id: RequestId::new("parent"),
                request_id: RequestId::new("child"),
                operation_kind: OperationKind::CreateMessage,
                terminal_state: OperationTerminalState::Completed,
                outcome_hash: sha256_hex(b"outcome"),
                policy_hash: sha256_hex(b"policy"),
                metadata: None,
                kernel_key: pin(child_seed),
            },
            &signer(child_seed),
        )?;
        let uncheckpointed = EvidenceUncheckpointedReceipt {
            seq: 1,
            receipt_id: tool.id.clone(),
        };
        Ok(EvidenceExportBundle {
            query: EvidenceExportQuery::admin_all(),
            tool_receipts: vec![EvidenceToolReceiptRecord {
                seq: 1,
                receipt: tool,
            }],
            child_receipts: vec![EvidenceChildReceiptRecord {
                seq: 1,
                receipt: child,
            }],
            child_receipt_scope: EvidenceChildReceiptScope::FullQueryWindow,
            checkpoints: Vec::new(),
            capability_lineage: Vec::new(),
            inclusion_proofs: Vec::new(),
            uncheckpointed_receipts: vec![uncheckpointed],
            retention: EvidenceRetentionMetadata {
                live_db_size_bytes: None,
                oldest_live_receipt_timestamp: None,
            },
        })
    }

    #[test]
    fn supplied_records_must_match_the_signed_checkpoint_set() -> TestResult {
        let backend = Backend::new(Fault::None);
        let selected = backend.select(&ReceiptTrustSource::fixed(receipts()?))?;
        let bundle = evidence(RECEIPT, RECEIPT)?;
        let mut supplied = selected.verify_evidence(&bundle, None)?;
        supplied.witnesses.push(CheckpointWitness {
            log_id: "other".into(),
            schema: CHECKPOINT_WITNESS_SCHEMA.into(),
            checkpoint_seq: 1,
            checkpoint_sha256: sha256_hex(b"absent"),
            witness_checkpoint_seq: 2,
            witness_checkpoint_sha256: sha256_hex(b"witness"),
            witnessed_at: 26,
        });
        match selected.verify_evidence(&bundle, Some(&supplied)) {
            Ok(_) => return Err("a foreign witness record was accepted".into()),
            Err(error) => assert!(
                error
                    .to_string()
                    .contains("checkpoint transparency verification failed: "),
                "{error}"
            ),
        }
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn tool_and_child_receipts_each_require_independent_enrollment() -> TestResult {
        let backend = Backend::new(Fault::None);
        let selected = backend.select(&ReceiptTrustSource::fixed(receipts()?))?;
        let good = evidence(RECEIPT, RECEIPT)?;
        let summary = selected.verify_evidence(&good, None)?;
        selected.verify_evidence(&good, Some(&summary))?;
        let unverified = |result: Result<CheckpointTransparencySummary, CliError>| match result {
            Err(CliError::ReceiptStore(ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::UnverifiedReceiptInSignedArtifact { receipt_id },
            ))) => Some(receipt_id),
            _ => None,
        };
        for (tool, child) in [(PACKAGE, RECEIPT), (RECEIPT, PACKAGE)] {
            let untrusted = evidence(tool, child)?;
            let expected = if tool == PACKAGE {
                untrusted.tool_receipts[0].receipt.id.clone()
            } else {
                "child".to_owned()
            };
            assert_eq!(
                unverified(selected.verify_evidence(&untrusted, Some(&summary))),
                Some(expected)
            );
        }
        let mut changed = good.clone();
        changed
            .child_receipts
            .first_mut()
            .ok_or("missing child")?
            .receipt
            .timestamp += 1;
        assert_eq!(
            unverified(selected.verify_evidence(&changed, None)),
            Some("child".to_owned())
        );
        let mut changed = good;
        changed
            .tool_receipts
            .first_mut()
            .ok_or("missing tool")?
            .receipt
            .timestamp += 1;
        let tool_id = changed.tool_receipts[0].receipt.id.clone();
        assert_eq!(
            unverified(selected.verify_evidence(&changed, None)),
            Some(tool_id)
        );
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        Ok(())
    }
}
