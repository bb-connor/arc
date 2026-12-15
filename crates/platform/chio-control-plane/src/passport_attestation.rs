//! The receipt corpus behind a reputation credential: the verified scorecard
//! and the attestation evidence for one subject over one window.
//!
//! A signed credential must refuse the whole selection when even one receipt
//! cannot be verified, so this never filters receipts the way reputation
//! inspection does.

use chio_core::crypto::KeyId;
use chio_core::receipt::body::ChioReceipt;
use chio_core::receipt::evidence::{EvidenceExportQuery, ReceiptReadBoundary};
use chio_credentials::{AttestationWindow, ChioCredentialEvidence};
use chio_errors::_generated::error_codes::TRANSACTION_RECEIPT_UNCHECKPOINTED;
use chio_reputation::{
    compute_local_scorecard, LocalReputationCorpus, LocalReputationScorecard, ReputationConfig,
};
use chio_store_sqlite::SqliteReceiptStore;

use crate::CliError;

/// Score `subject` over `corpus` at `until`. Every receipt must verify under
/// the scoring Receipt pins, name no other subject, and be counted.
///
/// # Errors
/// Refuse an empty corpus, any receipt that does not verify, a receipt bound
/// to another subject, and a scorecard that excluded a selected receipt.
pub fn passport_scorecard(
    subject: &KeyId,
    until: u64,
    corpus: &LocalReputationCorpus,
    scoring: &ReputationConfig,
) -> Result<LocalReputationScorecard, CliError> {
    if corpus.receipts.is_empty() {
        return Err(CliError::policy_error(format!(
            "no receipts found for subject {subject} in the selected window"
        )));
    }
    verified_passport_receipts(&corpus.receipts, scoring)?;
    if corpus
        .receipts
        .iter()
        .any(|receipt| receipt.subject.is_some_and(|id| id != *subject))
    {
        return Err(CliError::policy_error(
            "passport receipt has a different signed subject",
        ));
    }
    let scorecard = compute_local_scorecard(&subject.to_string(), until, corpus, scoring);
    if scorecard.history_depth.receipt_count != corpus.receipts.len() {
        return Err(CliError::policy_error(
            "passport scoring excluded one or more selected receipts",
        ));
    }
    Ok(scorecard)
}

/// The attestation evidence for `subject_key` over `since..=until` in
/// `store`, read under the administrative boundary.
///
/// # Errors
/// Refuse a window with no receipts and, when `require_checkpoints` is set,
/// any uncheckpointed receipt.
pub fn build_attestation_evidence(
    store: &SqliteReceiptStore,
    subject_key: &str,
    since: Option<u64>,
    until: u64,
    receipt_log_urls: &[String],
    require_checkpoints: bool,
) -> Result<ChioCredentialEvidence, CliError> {
    let bundle = store.build_evidence_export_bundle(&EvidenceExportQuery {
        capability_id: None,
        agent_subject: Some(subject_key.to_string()),
        since,
        until: Some(until),
        tenant: None,
        read_boundary: Some(ReceiptReadBoundary::AdminAll),
    })?;

    if bundle.tool_receipts.is_empty() {
        return Err(CliError::policy_error(format!(
            "no receipts found for subject {subject_key} in the selected window"
        )));
    }
    if require_checkpoints && !bundle.uncheckpointed_receipts.is_empty() {
        return Err(CliError::registry_error(
            &TRANSACTION_RECEIPT_UNCHECKPOINTED,
            format!(
                "passport creation requires checkpoint coverage, but {} selected receipt(s) are uncheckpointed",
                bundle.uncheckpointed_receipts.len()
            ),
        ));
    }

    Ok(ChioCredentialEvidence {
        query: AttestationWindow { since, until },
        receipt_count: bundle.tool_receipts.len(),
        receipt_ids: bundle
            .tool_receipts
            .into_iter()
            .map(|record| record.receipt.id)
            .collect(),
        checkpoint_roots: bundle
            .checkpoints
            .into_iter()
            .map(|checkpoint| checkpoint.body.merkle_root.to_string())
            .collect(),
        receipt_log_urls: receipt_log_urls.to_vec(),
        lineage_records: bundle.capability_lineage.len(),
        uncheckpointed_receipts: bundle.uncheckpointed_receipts.len(),
        runtime_attestation: None,
    })
}

// Reputation computation filters individual receipts. A signed passport must
// refuse the entire selection when even one receipt cannot be verified.
fn verified_passport_receipts(
    receipts: &[ChioReceipt],
    scoring: &ReputationConfig,
) -> Result<(), CliError> {
    use chio_core::crypto::{ensure_schema_role, AuthorityRole, RoleKeyResolver};
    use chio_core::receipt::body::CHIO_RECEIPT_SCHEMA;

    ensure_schema_role(CHIO_RECEIPT_SCHEMA, AuthorityRole::Receipt)?;
    for receipt in receipts {
        let verified = scoring
            .trusted_kernel_keys
            .resolve(AuthorityRole::Receipt, &receipt.signer)
            .is_some_and(|pin| {
                pin.id() == receipt.signer
                    && receipt.verify_signature(&pin).unwrap_or(false)
                    && receipt.action.verify_hash().unwrap_or(false)
            });
        if !verified {
            return Err(CliError::policy_error(
                "UnverifiedReceiptInSignedArtifact: passport receipt failed verification",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "passport_attestation/tests.rs"]
mod tests;
