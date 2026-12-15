use chio_security_types::clock::{Clock, SystemClock};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use chio_core::capability::scope::ChioScope;
use chio_core::crypto::PublicKey;
use chio_kernel::receipt_store::{ReceiptTrustError, ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::{BudgetStore, KernelError, ReceiptReadContext};
use chio_reputation::{
    compute_local_scorecard, BudgetUsageRecord as ReputationBudgetUsageRecord,
    CapabilityLineageRecord, CapabilityLineageScopeJsonInput, LocalReputationCorpus,
    ReputationConfig,
};
use chio_store_sqlite::{SqliteBudgetStore, SqliteReceiptStore};

use crate::policy::{ReputationIssuancePolicy, ReputationTierPolicy};

use super::scope::{enforce_tier_credential, enforce_tier_scope};
use super::types::{
    LocalReputationInspection, LocalReputationTierView, ProbationaryStatus, ReputationScoringSource,
};

/// Keep the publication that supplied the scoring pins through every corpus read.
pub(super) struct ReputationInspectionContext<'a> {
    clock: Arc<dyn Clock>,
    receipt_trust: &'a ReceiptTrustSource,
    selected: Arc<TrustedKernelKeys>,
    read_context: &'a ReceiptReadContext,
    policy: Option<&'a ReputationIssuancePolicy>,
    scoring: ScoringContext,
}

pub(super) fn trust_error(error: ReceiptTrustError) -> KernelError {
    let message = match error {
        ReceiptTrustError::TrustedKernelSetEmpty => "TrustedKernelSetEmpty",
        _ => "reputation requires a current, verified Receipt enrollment",
    };
    KernelError::CapabilityIssuanceFailed(message.to_owned())
}

fn require_publication(
    receipt_trust: &ReceiptTrustSource,
    selected: &Arc<TrustedKernelKeys>,
    store: Option<&SqliteReceiptStore>,
) -> Result<(), KernelError> {
    receipt_trust
        .require_current(selected)
        .map_err(trust_error)?;
    if let Some(store) = store {
        store
            .require_current_receipt_trust(selected)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
    }
    Ok(())
}

impl<'a> ReputationInspectionContext<'a> {
    pub(super) fn new(
        clock: Arc<dyn Clock>,
        receipt_trust: &'a ReceiptTrustSource,
        read_context: &'a ReceiptReadContext,
        policy: Option<&'a ReputationIssuancePolicy>,
    ) -> Result<Self, KernelError> {
        let selected = receipt_trust.snapshot().map_err(trust_error)?;
        let scoring = scoring_context(policy, &selected)?;
        receipt_trust
            .require_current(&selected)
            .map_err(trust_error)?;
        Ok(Self {
            clock,
            receipt_trust,
            selected,
            read_context,
            policy,
            scoring,
        })
    }

    pub(super) fn selected(&self) -> &Arc<TrustedKernelKeys> {
        &self.selected
    }

    fn require_current(&self, store: Option<&SqliteReceiptStore>) -> Result<(), KernelError> {
        require_publication(self.receipt_trust, self.selected(), store)
    }
}

/// What a reputation tier admits: a scoped capability, or a reputation
/// credential, which grants no scope and is held only to the tier's lifetime.
pub(in crate::issuance) enum GatedIssuance<'a> {
    Capability {
        scope: &'a ChioScope,
        ttl_seconds: u64,
    },
    Credential {
        validity_seconds: u64,
    },
}

pub(in crate::issuance) fn enforce_reputation_policy(
    subject: &PublicKey,
    request: GatedIssuance<'_>,
    policy: &ReputationIssuancePolicy,
    receipt_store: Option<&SqliteReceiptStore>,
    budget_db_path: Option<&Path>,
    context: ReputationInspectionContext<'_>,
) -> Result<(), KernelError> {
    if !context
        .policy
        .is_some_and(|selected| std::ptr::eq(selected, policy))
    {
        return Err(KernelError::CapabilityIssuanceFailed(
            "reputation policy changed after selection".to_owned(),
        ));
    }
    let subject_key = subject.id().to_hex();
    let inspection = inspect_local_reputation_on_store(
        &subject_key,
        receipt_store,
        budget_db_path,
        None,
        None,
        context,
    )?;
    let tier = inspection.resolved_tier.ok_or_else(|| {
        KernelError::CapabilityIssuanceFailed(
            "reputation issuance policy did not resolve a matching tier".to_string(),
        )
    })?;

    let tier_policy = ReputationTierPolicy {
        name: tier.name,
        score_range: tier.score_range,
        max_scope: tier.max_scope,
    };
    match request {
        GatedIssuance::Capability { scope, ttl_seconds } => {
            enforce_tier_scope(scope, ttl_seconds, &tier_policy)
        }
        GatedIssuance::Credential { validity_seconds } => {
            enforce_tier_credential(validity_seconds, &tier_policy)
        }
    }
}

/// Return the open store so local comparison and imported evidence use the
/// exact same database handle, enrollment and clock as the scored corpus.
pub(crate) fn inspect_local_reputation(
    subject_key: &str,
    receipt_db_path: &Path,
    budget_db_path: Option<&Path>,
    since: Option<u64>,
    until: Option<u64>,
    issuance_policy: Option<&ReputationIssuancePolicy>,
    receipt_trust: &ReceiptTrustSource,
) -> Result<(LocalReputationInspection, SqliteReceiptStore), KernelError> {
    let read_context = ReceiptReadContext::local_operator_admin_all();
    let context = ReputationInspectionContext::new(
        Arc::new(SystemClock),
        receipt_trust,
        &read_context,
        issuance_policy,
    )?;
    let store = open_reputation_receipt_store(receipt_db_path, &context.clock, receipt_trust)?;
    let inspection = inspect_local_reputation_on_store(
        subject_key,
        Some(&store),
        budget_db_path,
        since,
        until,
        context,
    )?;
    Ok((inspection, store))
}

pub(crate) fn inspect_local_reputation_with_read_context(
    subject_key: &str,
    receipt_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    since: Option<u64>,
    until: Option<u64>,
    issuance_policy: Option<&ReputationIssuancePolicy>,
    receipt_trust: &ReceiptTrustSource,
    read_context: &ReceiptReadContext,
) -> Result<LocalReputationInspection, KernelError> {
    let context = ReputationInspectionContext::new(
        Arc::new(SystemClock),
        receipt_trust,
        read_context,
        issuance_policy,
    )?;
    let store = receipt_db_path
        .map(|path| open_reputation_receipt_store(path, &context.clock, receipt_trust))
        .transpose()?;
    inspect_local_reputation_on_store(
        subject_key,
        store.as_ref(),
        budget_db_path,
        since,
        until,
        context,
    )
}

/// Inspect reputation over a service's already open receipt store, using that
/// store's clock so the inspection adds no other time owner.
pub(crate) fn inspect_local_reputation_with_store(
    subject_key: &str,
    receipt_store: &SqliteReceiptStore,
    budget_db_path: Option<&Path>,
    since: Option<u64>,
    until: Option<u64>,
    issuance_policy: Option<&ReputationIssuancePolicy>,
    receipt_trust: &ReceiptTrustSource,
    read_context: &ReceiptReadContext,
) -> Result<LocalReputationInspection, KernelError> {
    let context = ReputationInspectionContext::new(
        receipt_store.authority_clock(),
        receipt_trust,
        read_context,
        issuance_policy,
    )?;
    inspect_local_reputation_on_store(
        subject_key,
        Some(receipt_store),
        budget_db_path,
        since,
        until,
        context,
    )
}

fn inspect_local_reputation_on_store(
    subject_key: &str,
    receipt_store: Option<&SqliteReceiptStore>,
    budget_db_path: Option<&Path>,
    since: Option<u64>,
    until: Option<u64>,
    context: ReputationInspectionContext<'_>,
) -> Result<LocalReputationInspection, KernelError> {
    context.require_current(receipt_store)?;
    let corpus = build_local_reputation_corpus_on_store(
        subject_key,
        receipt_store,
        budget_db_path,
        since,
        until,
        context.read_context,
        context.clock.clone(),
    )?;
    // Policy pins may supplement scoring configuration but cannot admit
    // receipts outside the host's independently selected Receipt enrollment.
    for receipt in &corpus.receipts {
        context
            .selected()
            .verify_tool_receipt(receipt)
            .map_err(trust_error)?;
    }
    context.require_current(receipt_store)?;
    let now = context.clock.unix_millis()?.as_secs();
    let scorecard = compute_local_scorecard(subject_key, now, &corpus, &context.scoring.1);
    context.require_current(receipt_store)?;
    let (scoring_source, scoring, probationary_receipt_count, probationary_min_days, ceiling) =
        context.scoring;
    let probationary_status = ProbationaryStatus {
        below_receipt_target: crate::integer::count(scorecard.history_depth.receipt_count)
            < probationary_receipt_count,
        below_day_target: scorecard.history_depth.span_days < probationary_min_days,
    };
    let probationary =
        probationary_status.below_receipt_target || probationary_status.below_day_target;
    let effective_score = scorecard
        .composite_score
        .as_option()
        .map_or(0.0, chio_core_types::Ppm::fraction);
    let effective_score = ceiling
        .filter(|_| probationary)
        .map_or(effective_score, |limit| effective_score.min(limit));
    let resolved_tier = context
        .policy
        .and_then(|policy| resolve_tier(policy, effective_score))
        .map(|tier| LocalReputationTierView {
            name: tier.name.clone(),
            score_range: tier.score_range,
            max_scope: tier.max_scope.clone(),
        });

    Ok(LocalReputationInspection {
        subject_key: subject_key.to_string(),
        since,
        until,
        scoring_source,
        scoring,
        probationary_receipt_count,
        probationary_min_days,
        probationary_score_ceiling: ceiling,
        probationary,
        probationary_status,
        effective_score,
        resolved_tier,
        scorecard,
        imported_trust: None,
    })
}

/// Build the local operator's corpus using the same enrolled store and clock
/// that the caller will use to assemble the signed evidence.
pub fn build_local_reputation_corpus(
    subject_key: &str,
    receipt_store: &SqliteReceiptStore,
    budget_db_path: Option<&Path>,
    since: Option<u64>,
    until: Option<u64>,
) -> Result<LocalReputationCorpus, KernelError> {
    build_local_reputation_corpus_on_store(
        subject_key,
        Some(receipt_store),
        budget_db_path,
        since,
        until,
        &ReceiptReadContext::local_operator_admin_all(),
        receipt_store.authority_clock(),
    )
}

pub fn build_local_reputation_corpus_with_read_context(
    subject_key: &str,
    receipt_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    since: Option<u64>,
    until: Option<u64>,
    read_context: &ReceiptReadContext,
    receipt_trust: &ReceiptTrustSource,
) -> Result<LocalReputationCorpus, KernelError> {
    let selected = receipt_trust.snapshot().map_err(trust_error)?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = receipt_db_path
        .map(|path| open_reputation_receipt_store(path, &clock, receipt_trust))
        .transpose()?;
    require_publication(receipt_trust, &selected, store.as_ref())?;
    let corpus = build_local_reputation_corpus_on_store(
        subject_key,
        store.as_ref(),
        budget_db_path,
        since,
        until,
        read_context,
        clock,
    )?;
    require_publication(receipt_trust, &selected, store.as_ref())?;
    Ok(corpus)
}

fn open_reputation_receipt_store(
    receipt_db_path: &Path,
    clock: &Arc<dyn Clock>,
    receipt_trust: &ReceiptTrustSource,
) -> Result<SqliteReceiptStore, KernelError> {
    SqliteReceiptStore::open_with_clock(receipt_db_path, clock.clone(), receipt_trust.clone())
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
}

fn build_local_reputation_corpus_on_store(
    subject_key: &str,
    receipt_store: Option<&SqliteReceiptStore>,
    budget_db_path: Option<&Path>,
    since: Option<u64>,
    until: Option<u64>,
    read_context: &ReceiptReadContext,
    clock: Arc<dyn Clock>,
) -> Result<LocalReputationCorpus, KernelError> {
    let mut receipts = Vec::new();
    let mut capabilities = BTreeMap::new();

    if let Some(store) = receipt_store {
        receipts = store
            .list_tool_receipts_for_subject_with_context(read_context, subject_key)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?
            .into_iter()
            .filter(|receipt| {
                since.is_none_or(|since| receipt.body().timestamp >= since)
                    && until.is_none_or(|until| receipt.body().timestamp <= until)
            })
            .collect();

        for snapshot in store
            .list_capability_snapshots(Some(subject_key), None)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?
            .into_iter()
            .chain(
                store
                    .list_capability_snapshots(None, Some(subject_key))
                    .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?,
            )
        {
            capabilities
                .entry(snapshot.capability_id.clone())
                .or_insert(
                    CapabilityLineageRecord::from_scope_json(CapabilityLineageScopeJsonInput {
                        capability_id: snapshot.capability_id,
                        subject_key: snapshot.subject_key,
                        issuer_key: snapshot.issuer_key,
                        issued_at: snapshot.issued_at,
                        expires_at: snapshot.expires_at,
                        scope_json: &snapshot.grants_json,
                        delegation_depth: snapshot.delegation_depth,
                        parent_capability_id: snapshot.parent_capability_id,
                    })
                    .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?,
                );
        }
    }

    let mut budget_usage = Vec::new();
    if let Some(path) = budget_db_path {
        let store = SqliteBudgetStore::open_with_clock(path, clock)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
        for capability in capabilities.values() {
            for grant_index in 0..capability.scope.grants.len() {
                if let Some(record) = store
                    .get_usage(&capability.capability_id, grant_index)
                    .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?
                {
                    let committed_cost_units = record.committed_cost_units().map_err(|error| {
                        KernelError::CapabilityIssuanceFailed(error.to_string())
                    })?;
                    budget_usage.push(ReputationBudgetUsageRecord {
                        capability_id: record.capability_id,
                        grant_index: record.grant_index,
                        invocation_count: record.invocation_count,
                        updated_at: record.updated_at,
                        total_cost_charged: committed_cost_units,
                    });
                }
            }
        }
    }

    Ok(LocalReputationCorpus {
        receipts,
        capabilities: capabilities.into_values().collect(),
        budget_usage,
        incident_reports: None,
    })
}

fn resolve_tier(
    policy: &ReputationIssuancePolicy,
    effective_score: f64,
) -> Option<&ReputationTierPolicy> {
    policy
        .tiers
        .iter()
        .rfind(|tier| score_in_range(effective_score, tier.score_range))
        .or_else(|| policy.tiers.first())
}

fn score_in_range(score: f64, score_range: [f64; 2]) -> bool {
    score >= score_range[0] && score <= score_range[1]
}

type ScoringContext = (
    ReputationScoringSource,
    ReputationConfig,
    u64,
    u64,
    Option<f64>,
);

/// Validate the full Receipt enrollment before opening a store or reading the
/// corpus. Policy pins supplement the current enrollment but cannot replace it.
fn scoring_context(
    issuance_policy: Option<&ReputationIssuancePolicy>,
    enrolled: &TrustedKernelKeys,
) -> Result<ScoringContext, KernelError> {
    if enrolled.keys().next().is_none() {
        return Err(KernelError::CapabilityIssuanceFailed(
            "TrustedKernelSetEmpty".to_owned(),
        ));
    }

    if let Some(policy) = issuance_policy {
        let mut scoring = policy.scoring.clone();
        let pins = chio_reputation::TrustedKernelKeys::new(
            policy
                .scoring
                .trusted_kernel_keys
                .iter()
                .chain(enrolled.keys())
                .cloned(),
        )
        .map_err(|_| {
            KernelError::CapabilityIssuanceFailed(
                "duplicate Receipt key in policy and host enrollment".to_owned(),
            )
        })?;
        scoring.trusted_kernel_keys = pins;
        Ok((
            ReputationScoringSource::IssuancePolicy,
            scoring,
            policy.probationary_receipt_count,
            policy.probationary_min_days,
            Some(policy.probationary_score_ceiling),
        ))
    } else {
        let scoring = ReputationConfig {
            trusted_kernel_keys: chio_reputation::TrustedKernelKeys::new(enrolled.keys().cloned())
                .map_err(|_| {
                    KernelError::CapabilityIssuanceFailed(
                        "duplicate Receipt key in host enrollment".to_owned(),
                    )
                })?,
            ..ReputationConfig::default()
        };
        let receipt_target = scoring.history_receipt_target;
        let day_target = scoring.history_day_target;
        Ok((
            ReputationScoringSource::Default,
            scoring,
            receipt_target,
            day_target,
            None,
        ))
    }
}
