use super::*;
use chio_kernel::receipt_store::{ReceiptTrustError, ReceiptTrustSource, TrustedKernelKeys};

pub(crate) fn build_underwriting_policy_input(
    receipt_store: &SqliteReceiptStore,
    budget_db_path: Option<&Path>,
    certification_registry_file: Option<&Path>,
    query: &UnderwritingPolicyInputQuery,
    read_context: chio_kernel::ReceiptReadContext,
    receipt_trust: &ReceiptTrustSource,
) -> Result<UnderwritingPolicyInput, TrustHttpError> {
    let enrollment = ReportReceiptTrust::select(receipt_store, receipt_trust)?;
    let clock_now = unix_timestamp_now()?;
    let normalized_query = query.normalized();
    if let Err(message) = normalized_query.validate() {
        return Err(TrustHttpError::bad_request(message));
    }

    let behavioral_query = BehavioralFeedQuery {
        capability_id: normalized_query.capability_id.clone(),
        agent_subject: normalized_query.agent_subject.clone(),
        tool_server: normalized_query.tool_server.clone(),
        tool_name: normalized_query.tool_name.clone(),
        since: normalized_query.since,
        until: normalized_query.until,
        receipt_limit: normalized_query.receipt_limit,
        read_context: Some(read_context),
    };
    let operator_query = behavioral_query.to_operator_report_query();
    let activity = receipt_store
        .query_receipt_analytics(&operator_query.to_receipt_analytics_query())
        .map_err(|error| TrustHttpError::internal(error.to_string()))?;
    let shared_evidence = receipt_store
        .query_shared_evidence_report(&operator_query.to_shared_evidence_query())
        .map_err(|error| TrustHttpError::internal(error.to_string()))?;
    let (settlements, governed_actions, metered_billing, selection) = receipt_store
        .query_behavioral_feed_receipts(&behavioral_query)
        .map_err(|error| TrustHttpError::internal(error.to_string()))?;
    let generated_at = clock_now;
    let reputation = match normalized_query.agent_subject.as_deref() {
        Some(subject_key) => Some(
            reputation::build_behavioral_feed_reputation_summary(
                receipt_store,
                budget_db_path,
                subject_key,
                normalized_query.since,
                normalized_query.until,
                generated_at,
                receipt_trust,
            )
            .map_err(|error| TrustHttpError::internal(error.to_string()))
            .and_then(underwriting_reputation_from_behavioral_summary)?,
        ),
        None => None,
    };
    let certification = normalized_query
        .tool_server
        .as_deref()
        .map(|tool_server| {
            resolve_underwriting_certification_evidence(certification_registry_file, tool_server)
        })
        .transpose()
        .map_err(|error| TrustHttpError::internal(error.to_string()))?;
    let receipts = build_underwriting_receipt_evidence(
        &activity,
        &settlements,
        &governed_actions,
        &metered_billing,
        &shared_evidence,
        &selection,
    );
    let runtime_assurance = build_underwriting_runtime_assurance_evidence(
        &selection,
        governed_actions.governed_receipts,
    );
    let compliance_score = normalized_query
        .agent_subject
        .as_deref()
        .map(|subject_key| {
            receipt_store
                .query_compliance_report(&operator_query)
                .map_err(|error| TrustHttpError::internal(error.to_string()))
                .and_then(|report| {
                    build_underwriting_compliance_evidence(
                        subject_key,
                        generated_at,
                        &activity,
                        &report,
                        &selection,
                    )
                    .map_err(TrustHttpError::internal)
                })
        })
        .transpose()?;
    let signals = derive_underwriting_signals(
        &normalized_query,
        &receipts,
        &selection,
        reputation.as_ref(),
        certification.as_ref(),
        runtime_assurance.as_ref(),
    );

    enrollment.current()?;
    Ok(UnderwritingPolicyInput {
        schema: UNDERWRITING_POLICY_INPUT_SCHEMA.to_string(),
        generated_at,
        filters: normalized_query,
        taxonomy: UnderwritingRiskTaxonomy::default(),
        receipts,
        reputation,
        certification,
        runtime_assurance,
        compliance_score,
        signals,
    })
}

pub(crate) fn build_underwriting_compliance_evidence(
    subject_key: &str,
    generated_at: u64,
    activity: &chio_kernel::ReceiptAnalyticsResponse,
    report: &chio_kernel::ComplianceReport,
    selection: &chio_kernel::BehavioralFeedReceiptSelection,
) -> Result<chio_kernel::UnderwritingComplianceEvidence, String> {
    if report.export_query.agent_subject.as_deref() != Some(subject_key) {
        return Err(format!(
            "compliance report subject mismatch: expected `{subject_key}` but report was scoped to {:?}",
            report.export_query.agent_subject
        ));
    }
    let observed_capabilities = crate::integer::count(
        selection
            .receipts
            .iter()
            .map(|receipt| receipt.capability_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
    );
    let latest_receipt_timestamp = selection
        .receipts
        .iter()
        .map(|receipt| receipt.timestamp)
        .max();
    let inputs = chio_kernel::ComplianceScoreInputs::new(
        activity.summary.total_receipts,
        activity.summary.deny_count,
        observed_capabilities,
        0,
        crate::integer::count(activity.by_time.len()),
        0,
        latest_receipt_timestamp.map(|timestamp| generated_at.saturating_sub(timestamp)),
    );
    let score = report.compliance_score(
        &inputs,
        &chio_kernel::ComplianceScoreConfig::default(),
        subject_key,
        generated_at,
    );
    Ok(score.as_underwriting_evidence())
}

fn underwriting_reputation_from_behavioral_summary(
    summary: chio_kernel::BehavioralFeedReputationSummary,
) -> Result<UnderwritingReputationEvidence, TrustHttpError> {
    // The signed evidence carries parts per million. A non-finite local
    // score has no ppm form, so the report is refused.
    let effective_score_ppm = chio_core::ppm::Ppm::from_fraction(summary.effective_score)
        .ok_or_else(|| {
            TrustHttpError::internal(format!(
                "behavioral reputation score for `{}` is not finite",
                summary.subject_key
            ))
        })?;
    Ok(UnderwritingReputationEvidence {
        subject_key: summary.subject_key,
        effective_score_ppm,
        probationary: summary.probationary,
        resolved_tier: summary.resolved_tier,
        imported_signal_count: summary.imported_signal_count,
        accepted_imported_signal_count: summary.accepted_imported_signal_count,
    })
}

fn resolve_underwriting_certification_evidence(
    certification_registry_file: Option<&Path>,
    tool_server_id: &str,
) -> Result<UnderwritingCertificationEvidence, CliError> {
    let Some(path) = certification_registry_file else {
        return Ok(UnderwritingCertificationEvidence {
            tool_server_id: tool_server_id.to_string(),
            state: UnderwritingCertificationState::Unavailable,
            artifact_id: None,
            verdict: None,
            checked_at: None,
            published_at: None,
        });
    };

    let registry = CertificationRegistry::load(path)?;
    let resolution = registry.resolve(tool_server_id);
    let current = resolution.current;
    let verdict = current
        .as_ref()
        .map(|entry| entry.verdict.label().to_string());
    Ok(UnderwritingCertificationEvidence {
        tool_server_id: resolution.tool_server_id,
        state: match resolution.state {
            CertificationResolutionState::Active => UnderwritingCertificationState::Active,
            CertificationResolutionState::Superseded => UnderwritingCertificationState::Superseded,
            CertificationResolutionState::Revoked => UnderwritingCertificationState::Revoked,
            CertificationResolutionState::NotFound => UnderwritingCertificationState::NotFound,
        },
        artifact_id: current.as_ref().map(|entry| entry.artifact_id.clone()),
        verdict,
        checked_at: current.as_ref().map(|entry| entry.checked_at),
        published_at: current.as_ref().map(|entry| entry.published_at),
    })
}

fn build_underwriting_receipt_evidence(
    activity: &ReceiptAnalyticsResponse,
    settlements: &chio_kernel::BehavioralFeedSettlementSummary,
    governed_actions: &chio_kernel::BehavioralFeedGovernedActionSummary,
    metered_billing: &chio_kernel::BehavioralFeedMeteredBillingSummary,
    shared_evidence: &SharedEvidenceReferenceReport,
    selection: &chio_kernel::BehavioralFeedReceiptSelection,
) -> UnderwritingReceiptEvidence {
    let runtime_assurance_receipts = crate::integer::count(
        selection
            .receipts
            .iter()
            .filter(|receipt| {
                receipt
                    .governed
                    .as_ref()
                    .and_then(|governed| governed.runtime_assurance.as_ref())
                    .is_some()
            })
            .count(),
    );
    let call_chain_receipts = crate::integer::count(
        selection
            .receipts
            .iter()
            .filter(|receipt| underwriting_receipt_call_chain(receipt).is_some())
            .count(),
    );

    UnderwritingReceiptEvidence {
        matching_receipts: selection.matching_receipts,
        returned_receipts: crate::integer::count(selection.receipts.len()),
        allow_count: activity.summary.allow_count,
        deny_count: activity.summary.deny_count,
        cancelled_count: activity.summary.cancelled_count,
        incomplete_count: activity.summary.incomplete_count,
        governed_receipts: governed_actions.governed_receipts,
        approval_receipts: governed_actions.approval_receipts,
        approved_receipts: governed_actions.approved_receipts,
        call_chain_receipts,
        runtime_assurance_receipts,
        pending_settlement_receipts: settlements.pending_receipts,
        failed_settlement_receipts: settlements.failed_receipts,
        actionable_settlement_receipts: settlements.actionable_receipts,
        metered_receipts: metered_billing.metered_receipts,
        actionable_metered_receipts: metered_billing.actionable_receipts,
        shared_evidence_reference_count: shared_evidence.summary.matching_references,
        shared_evidence_proof_required_count: shared_evidence.summary.proof_required_shares,
        receipt_refs: selection
            .receipts
            .iter()
            .map(|receipt| UnderwritingEvidenceReference {
                kind: UnderwritingEvidenceKind::Receipt,
                reference_id: receipt.receipt_id.clone(),
                observed_at: Some(receipt.timestamp),
                digest_sha256: None,
                locator: Some(format!("receipt:{}", receipt.receipt_id)),
            })
            .collect(),
    }
}

fn build_underwriting_runtime_assurance_evidence(
    selection: &chio_kernel::BehavioralFeedReceiptSelection,
    governed_receipts: u64,
) -> Option<UnderwritingRuntimeAssuranceEvidence> {
    let mut observed_verifier_families = BTreeSet::new();
    let mut highest_tier: Option<RuntimeAssuranceTier> = None;
    let mut latest_observed = None;
    let mut runtime_assurance_receipts = 0_u64;

    for receipt in &selection.receipts {
        let Some(runtime_assurance) = receipt
            .governed
            .as_ref()
            .and_then(|governed| governed.runtime_assurance.as_ref())
        else {
            continue;
        };
        runtime_assurance_receipts += 1;
        if let Some(verifier_family) = runtime_assurance.verifier_family {
            observed_verifier_families.insert(verifier_family);
        }
        highest_tier = Some(match highest_tier {
            Some(current) => current.max(runtime_assurance.tier),
            None => runtime_assurance.tier,
        });
        if latest_observed
            .as_ref()
            .is_none_or(|(_, timestamp)| receipt.timestamp > *timestamp)
        {
            latest_observed = Some((runtime_assurance.clone(), receipt.timestamp));
        }
    }

    if governed_receipts == 0 && runtime_assurance_receipts == 0 {
        return None;
    }

    let latest = latest_observed.map(|(value, _)| value);
    Some(UnderwritingRuntimeAssuranceEvidence {
        governed_receipts,
        runtime_assurance_receipts,
        highest_tier,
        latest_schema: latest.as_ref().map(|value| value.schema.clone()),
        latest_verifier_family: latest.as_ref().and_then(|value| value.verifier_family),
        latest_verifier: latest.as_ref().map(|value| value.verifier.clone()),
        latest_evidence_sha256: latest.as_ref().map(|value| value.evidence_sha256.clone()),
        observed_verifier_families: observed_verifier_families.into_iter().collect(),
    })
}

fn derive_underwriting_signals(
    query: &UnderwritingPolicyInputQuery,
    receipts: &UnderwritingReceiptEvidence,
    selection: &chio_kernel::BehavioralFeedReceiptSelection,
    reputation: Option<&UnderwritingReputationEvidence>,
    certification: Option<&UnderwritingCertificationEvidence>,
    runtime_assurance: Option<&UnderwritingRuntimeAssuranceEvidence>,
) -> Vec<UnderwritingSignal> {
    let mut signals = Vec::new();

    if let Some(reputation) = reputation {
        let reputation_ref = UnderwritingEvidenceReference {
            kind: UnderwritingEvidenceKind::ReputationInspection,
            reference_id: reputation.subject_key.clone(),
            observed_at: None,
            digest_sha256: None,
            locator: Some(format!("reputation:{}", reputation.subject_key)),
        };
        if reputation.probationary {
            signals.push(UnderwritingSignal {
                class: UnderwritingRiskClass::Guarded,
                reason: UnderwritingReasonCode::ProbationaryHistory,
                description: "local reputation is still probationary for the requested window"
                    .to_string(),
                evidence_refs: vec![reputation_ref.clone()],
            });
        }
        if reputation.effective_score_ppm.get() < 400_000 {
            signals.push(UnderwritingSignal {
                class: UnderwritingRiskClass::Elevated,
                reason: UnderwritingReasonCode::LowReputation,
                description: format!(
                    "effective local reputation score {:.4} is below the baseline threshold",
                    reputation.effective_score_ppm.fraction()
                ),
                evidence_refs: vec![reputation_ref.clone()],
            });
        }
        if reputation.accepted_imported_signal_count > 0 {
            signals.push(UnderwritingSignal {
                class: UnderwritingRiskClass::Guarded,
                reason: UnderwritingReasonCode::ImportedTrustDependency,
                description: format!(
                    "underwriting input includes {} accepted imported-trust signal(s)",
                    reputation.accepted_imported_signal_count
                ),
                evidence_refs: vec![reputation_ref],
            });
        }
    }

    if let Some(certification) = certification {
        let certification_ref =
            certification
                .artifact_id
                .as_ref()
                .map(|artifact_id| UnderwritingEvidenceReference {
                    kind: UnderwritingEvidenceKind::CertificationArtifact,
                    reference_id: artifact_id.clone(),
                    observed_at: certification.published_at,
                    digest_sha256: certification.artifact_id.clone(),
                    locator: Some(format!("certification:{}", certification.tool_server_id)),
                });
        match certification.state {
            UnderwritingCertificationState::Unavailable
            | UnderwritingCertificationState::NotFound => {
                signals.push(UnderwritingSignal {
                    class: UnderwritingRiskClass::Elevated,
                    reason: UnderwritingReasonCode::MissingCertification,
                    description: format!(
                        "no active certification evidence is available for tool server `{}`",
                        certification.tool_server_id
                    ),
                    evidence_refs: certification_ref.into_iter().collect(),
                });
            }
            UnderwritingCertificationState::Revoked => {
                signals.push(UnderwritingSignal {
                    class: UnderwritingRiskClass::Critical,
                    reason: UnderwritingReasonCode::RevokedCertification,
                    description: format!(
                        "current certification evidence for tool server `{}` is revoked",
                        certification.tool_server_id
                    ),
                    evidence_refs: certification_ref.into_iter().collect(),
                });
            }
            UnderwritingCertificationState::Active
                if certification.verdict.as_deref() == Some("fail") =>
            {
                signals.push(UnderwritingSignal {
                    class: UnderwritingRiskClass::Critical,
                    reason: UnderwritingReasonCode::FailedCertification,
                    description: format!(
                        "active certification evidence for tool server `{}` has fail verdict",
                        certification.tool_server_id
                    ),
                    evidence_refs: certification_ref.into_iter().collect(),
                });
            }
            UnderwritingCertificationState::Superseded => {
                signals.push(UnderwritingSignal {
                    class: UnderwritingRiskClass::Guarded,
                    reason: UnderwritingReasonCode::MissingCertification,
                    description: format!(
                        "only superseded certification evidence is available for tool server `{}`",
                        certification.tool_server_id
                    ),
                    evidence_refs: certification_ref.into_iter().collect(),
                });
            }
            UnderwritingCertificationState::Active => {}
        }
    } else if query.tool_server.is_some() {
        signals.push(UnderwritingSignal {
            class: UnderwritingRiskClass::Elevated,
            reason: UnderwritingReasonCode::MissingCertification,
            description: "tool-scoped underwriting input is missing certification evidence"
                .to_string(),
            evidence_refs: Vec::new(),
        });
    }

    if let Some(runtime_assurance) = runtime_assurance {
        let runtime_ref =
            runtime_assurance
                .latest_evidence_sha256
                .as_ref()
                .map(|evidence_sha256| UnderwritingEvidenceReference {
                    kind: UnderwritingEvidenceKind::RuntimeAssuranceEvidence,
                    reference_id: evidence_sha256.clone(),
                    observed_at: None,
                    digest_sha256: Some(evidence_sha256.clone()),
                    locator: runtime_assurance
                        .latest_verifier
                        .as_ref()
                        .map(|verifier| format!("runtime-assurance:{verifier}")),
                });
        if runtime_assurance.governed_receipts > 0
            && runtime_assurance.runtime_assurance_receipts == 0
        {
            signals.push(UnderwritingSignal {
                class: UnderwritingRiskClass::Elevated,
                reason: UnderwritingReasonCode::MissingRuntimeAssurance,
                description:
                    "governed receipts were observed without any bound runtime-assurance evidence"
                        .to_string(),
                evidence_refs: runtime_ref.clone().into_iter().collect(),
            });
        } else if matches!(
            runtime_assurance.highest_tier,
            Some(RuntimeAssuranceTier::None | RuntimeAssuranceTier::Basic)
        ) {
            let family_suffix = runtime_assurance
                .latest_verifier_family
                .map(underwriting_runtime_family_label)
                .map(|family| format!(" from {family}"))
                .unwrap_or_default();
            signals.push(UnderwritingSignal {
                class: UnderwritingRiskClass::Guarded,
                reason: UnderwritingReasonCode::WeakRuntimeAssurance,
                description: format!(
                    "runtime-assurance evidence{family_suffix} is present but does not exceed the basic tier"
                ),
                evidence_refs: runtime_ref.into_iter().collect(),
            });
        }
    }

    if receipts.pending_settlement_receipts > 0 {
        signals.push(UnderwritingSignal {
            class: UnderwritingRiskClass::Guarded,
            reason: UnderwritingReasonCode::PendingSettlementExposure,
            description: format!(
                "{} receipt(s) still have pending settlement exposure",
                receipts.pending_settlement_receipts
            ),
            evidence_refs: settlement_signal_evidence_refs(selection, SettlementStatus::Pending),
        });
    }
    if receipts.failed_settlement_receipts > 0 {
        signals.push(UnderwritingSignal {
            class: UnderwritingRiskClass::Critical,
            reason: UnderwritingReasonCode::FailedSettlementExposure,
            description: format!(
                "{} receipt(s) have failed settlement state",
                receipts.failed_settlement_receipts
            ),
            evidence_refs: settlement_signal_evidence_refs(selection, SettlementStatus::Failed),
        });
    }
    if receipts.actionable_metered_receipts > 0 {
        signals.push(UnderwritingSignal {
            class: UnderwritingRiskClass::Elevated,
            reason: UnderwritingReasonCode::MeteredBillingMismatch,
            description: format!(
                "{} metered receipt(s) require reconciliation or exceed quoted bounds",
                receipts.actionable_metered_receipts
            ),
            evidence_refs: metered_signal_evidence_refs(selection),
        });
    }
    if receipts.call_chain_receipts > 0 {
        signals.push(UnderwritingSignal {
            class: UnderwritingRiskClass::Guarded,
            reason: UnderwritingReasonCode::DelegatedCallChain,
            description: format!(
                "{} receipt(s) include delegated call-chain context",
                receipts.call_chain_receipts
            ),
            evidence_refs: call_chain_signal_evidence_refs(selection),
        });
    }
    if receipts.shared_evidence_proof_required_count > 0 {
        signals.push(UnderwritingSignal {
            class: UnderwritingRiskClass::Guarded,
            reason: UnderwritingReasonCode::SharedEvidenceProofRequired,
            description: format!(
                "{} shared-evidence reference(s) still require proof handling",
                receipts.shared_evidence_proof_required_count
            ),
            evidence_refs: vec![UnderwritingEvidenceReference {
                kind: UnderwritingEvidenceKind::SharedEvidenceReference,
                reference_id: format!(
                    "shared-evidence:{}",
                    query
                        .agent_subject
                        .as_deref()
                        .or(query.capability_id.as_deref())
                        .or(query.tool_server.as_deref())
                        .unwrap_or("scoped-query")
                ),
                observed_at: None,
                digest_sha256: None,
                locator: Some("shared-evidence-report".to_string()),
            }],
        });
    }

    signals
}

pub(crate) fn trust_http_error_from_receipt_store(error: ReceiptStoreError) -> TrustHttpError {
    if let Some(refused) = checkpoint_keys_unconfigured(&error) {
        return refused;
    }
    match error {
        ReceiptStoreError::NotFound(message) => TrustHttpError::new(StatusCode::NOT_FOUND, message),
        ReceiptStoreError::Conflict(message) => TrustHttpError::new(StatusCode::CONFLICT, message),
        ReceiptStoreError::Schema(error) => {
            TrustHttpError::new(StatusCode::CONFLICT, error.to_string())
        }
        ReceiptStoreError::ReadBoundary(message) => {
            TrustHttpError::new(StatusCode::FORBIDDEN, message)
        }
        other => TrustHttpError::internal(other.to_string()),
    }
}

fn settlement_signal_evidence_refs(
    selection: &chio_kernel::BehavioralFeedReceiptSelection,
    status: SettlementStatus,
) -> Vec<UnderwritingEvidenceReference> {
    selection
        .receipts
        .iter()
        .filter(|receipt| receipt.settlement_status == status)
        .map(|receipt| UnderwritingEvidenceReference {
            kind: UnderwritingEvidenceKind::SettlementReconciliation,
            reference_id: receipt.receipt_id.clone(),
            observed_at: Some(receipt.timestamp),
            digest_sha256: None,
            locator: Some(format!("settlement:{}", receipt.receipt_id)),
        })
        .collect()
}

fn metered_signal_evidence_refs(
    selection: &chio_kernel::BehavioralFeedReceiptSelection,
) -> Vec<UnderwritingEvidenceReference> {
    selection
        .receipts
        .iter()
        .filter(|receipt| {
            receipt
                .metered_reconciliation
                .as_ref()
                .is_some_and(|row| row.action_required)
        })
        .map(|receipt| UnderwritingEvidenceReference {
            kind: UnderwritingEvidenceKind::MeteredBillingReconciliation,
            reference_id: receipt.receipt_id.clone(),
            observed_at: Some(receipt.timestamp),
            digest_sha256: receipt
                .metered_reconciliation
                .as_ref()
                .and_then(|row| row.evidence.as_ref())
                .and_then(|evidence| evidence.usage_evidence.evidence_sha256.clone()),
            locator: Some(format!("metered-billing:{}", receipt.receipt_id)),
        })
        .collect()
}

fn call_chain_signal_evidence_refs(
    selection: &chio_kernel::BehavioralFeedReceiptSelection,
) -> Vec<UnderwritingEvidenceReference> {
    selection
        .receipts
        .iter()
        .filter(|receipt| underwriting_receipt_call_chain(receipt).is_some())
        .map(|receipt| UnderwritingEvidenceReference {
            kind: UnderwritingEvidenceKind::Receipt,
            reference_id: receipt.receipt_id.clone(),
            observed_at: Some(receipt.timestamp),
            digest_sha256: None,
            locator: Some(format!("receipt:{}", receipt.receipt_id)),
        })
        .collect()
}

fn underwriting_receipt_call_chain(
    receipt: &chio_kernel::BehavioralFeedReceiptRow,
) -> Option<&chio_core::capability::governance::GovernedCallChainProvenance> {
    receipt
        .governed
        .as_ref()
        .and_then(|governed| governed.call_chain.as_ref())
        .or_else(|| {
            receipt
                .governed_transaction_diagnostics
                .as_ref()
                .and_then(|diagnostics| diagnostics.asserted_call_chain.as_ref())
        })
}

/// Refusal code for a signed export whose schema role is
/// TrustServiceAttestation when no attestation signer is provisioned.
pub(crate) const TRUST_SERVICE_ATTESTATION_UNAVAILABLE: &str =
    "TRUST_SERVICE_ATTESTATION_UNAVAILABLE";

/// Refusal code for a signed export whose schema role this service does
/// not sign with: only TrustServiceAttestation and Capability.
pub(crate) const EXPORT_ROLE_NOT_SERVICE_SIGNED: &str = "EXPORT_ROLE_NOT_SERVICE_SIGNED";

/// Refusal code for a capital-authority step whose principal is not pinned
/// by the operator capital authority.
pub(crate) const CAPITAL_PRINCIPAL_NOT_PINNED: &str = "CAPITAL_PRINCIPAL_NOT_PINNED";

/// Refusal code for a checkpoint-dependent read or write on a service
/// started without `trusted_checkpoint_keys_file`.
pub(crate) const CHECKPOINT_KEYS_UNCONFIGURED: &str = "CHECKPOINT_KEYS_UNCONFIGURED";

/// The receipt store's refusal while no `Checkpoint` keys are pinned.
const STORE_CHECKPOINT_KEYS_UNCONFIGURED: &str = "checkpoint signer keys are not configured";

/// The named 503 for a store refusal that only a pinned `Checkpoint` key set
/// would lift. Any other error is not this refusal.
fn checkpoint_keys_unconfigured(error: &ReceiptStoreError) -> Option<TrustHttpError> {
    let refused = match error {
        ReceiptStoreError::Conflict(message) => {
            message.contains(STORE_CHECKPOINT_KEYS_UNCONFIGURED)
        }
        ReceiptStoreError::QuerySnapshot(error) => error
            .to_string()
            .contains(STORE_CHECKPOINT_KEYS_UNCONFIGURED),
        _ => false,
    };
    refused.then(|| {
        TrustHttpError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "{CHECKPOINT_KEYS_UNCONFIGURED}: no trusted checkpoint keys file is configured; every checkpoint-dependent read and write is refused"
            ),
        )
    })
}

/// Refusal code for every signed export requested outside a running trust
/// service. Only the service holds the attestation and Capability
/// authorities, so local callers point to `--control-url`.
pub const LOCAL_EXPORT_REQUIRES_TRUST_SERVICE: &str = "LOCAL_EXPORT_REQUIRES_TRUST_SERVICE";

/// The one signer selection for every export this service signs. The role
/// always comes from `registered_wrapper_schema_role(T::SCHEMA_ID)`:
///
/// - TrustServiceAttestation signs with the attestation signer loaded once
///   into service state. Absent, the export refuses with
///   `TRUST_SERVICE_ATTESTATION_UNAVAILABLE`.
/// - Capability signs through the Capability issuance source, under the
///   enrolled current head and the same fencing as issuance. Absent, the
///   export refuses with `CAPABILITY_AUTHORITY_UNAVAILABLE`. No Capability
///   signer leaves the source.
/// - Every other role refuses with `EXPORT_ROLE_NOT_SERVICE_SIGNED`.
#[derive(Clone, Copy)]
pub struct ExportSigners<'a> {
    attestation: Option<&'a chio_core::crypto::RoleSigner>,
    capability: Option<&'a crate::issuance::CapabilityIssuanceSource>,
}

impl<'a> ExportSigners<'a> {
    /// The signers of the running trust service.
    pub(crate) fn from_state(state: &'a TrustServiceState) -> Self {
        Self::new(
            state
                .trust_service_attestation()
                .map(|attestation| attestation.signer()),
            state.config.capability_issuance.as_deref(),
        )
    }

    pub(crate) fn new(
        attestation: Option<&'a chio_core::crypto::RoleSigner>,
        capability: Option<&'a crate::issuance::CapabilityIssuanceSource>,
    ) -> Self {
        Self {
            attestation,
            capability,
        }
    }

    /// The signer for export `T`, chosen by its registered schema role.
    ///
    /// # Errors
    /// Refuse an unregistered or non-service role, a missing attestation
    /// signer, or a missing Capability issuance source.
    pub(crate) fn signer<T: chio_core::receipt::lineage::SignedExportPayload>(
        &self,
    ) -> Result<ExportSigner<'a, T>, ExportSignerError> {
        let role = chio_core::crypto::registered_wrapper_schema_role(T::SCHEMA_ID);
        let key = match role {
            Some(chio_core::crypto::AuthorityRole::TrustServiceAttestation) => self
                .attestation
                .map(ExportKey::Attestation)
                .ok_or(ExportSignerError::AttestationUnavailable {
                    schema: T::SCHEMA_ID,
                })?,
            Some(chio_core::crypto::AuthorityRole::Capability) => self
                .capability
                .map(ExportKey::Capability)
                .ok_or(ExportSignerError::CapabilityUnavailable {
                    schema: T::SCHEMA_ID,
                    reason: "this service has no Capability issuance source".to_owned(),
                })?,
            _ => {
                return Err(ExportSignerError::RoleNotServiceSigned {
                    schema: T::SCHEMA_ID,
                })
            }
        };
        Ok(ExportSigner {
            key,
            payload: std::marker::PhantomData,
        })
    }
}

/// The signer selected for one export type. It signs only `T`.
pub(crate) struct ExportSigner<'a, T> {
    key: ExportKey<'a>,
    payload: std::marker::PhantomData<fn(T)>,
}

#[derive(Clone, Copy)]
enum ExportKey<'a> {
    Attestation(&'a chio_core::crypto::RoleSigner),
    Capability(&'a crate::issuance::CapabilityIssuanceSource),
}

impl<T> ExportSigner<'_, T>
where
    T: chio_core::receipt::lineage::SignedExportPayload + Clone,
{
    /// Sign `body` under the selected key.
    ///
    /// # Errors
    /// Refuse a signer that refuses `T`. A Capability refusal (no enrolled
    /// head, a retired head, a backend that does not sign exports) is
    /// `CAPABILITY_AUTHORITY_UNAVAILABLE`.
    pub(crate) fn sign(
        &self,
        body: T,
    ) -> Result<chio_core::receipt::lineage::SignedExportEnvelope<T>, ExportSignerError> {
        match self.key {
            ExportKey::Attestation(signer) => {
                chio_core::receipt::lineage::SignedExportEnvelope::sign(body, signer)
                    .map_err(|error| ExportSignerError::Signing(error.to_string()))
            }
            ExportKey::Capability(source) => {
                source
                    .sign_export(body)
                    .map_err(|error| ExportSignerError::CapabilityUnavailable {
                        schema: T::SCHEMA_ID,
                        reason: error.to_string(),
                    })
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ExportSignerError {
    #[error("{TRUST_SERVICE_ATTESTATION_UNAVAILABLE}: {schema} is signed by the TrustServiceAttestation key and this service has none provisioned")]
    AttestationUnavailable { schema: &'static str },
    #[error("{CAPABILITY_AUTHORITY_UNAVAILABLE}: {schema} is signed by the enrolled Capability head: {reason}")]
    CapabilityUnavailable {
        schema: &'static str,
        reason: String,
    },
    #[error("{EXPORT_ROLE_NOT_SERVICE_SIGNED}: this service does not sign {schema}")]
    RoleNotServiceSigned { schema: &'static str },
    #[error("failed to sign export: {0}")]
    Signing(String),
}

impl From<ExportSignerError> for CliError {
    fn from(error: ExportSignerError) -> Self {
        CliError::cli_other_error(error.to_string())
    }
}

impl From<ExportSignerError> for TrustHttpError {
    fn from(error: ExportSignerError) -> Self {
        match error {
            ExportSignerError::AttestationUnavailable { .. }
            | ExportSignerError::CapabilityUnavailable { .. } => {
                TrustHttpError::new(StatusCode::SERVICE_UNAVAILABLE, error.to_string())
            }
            ExportSignerError::RoleNotServiceSigned { .. } | ExportSignerError::Signing(_) => {
                TrustHttpError::internal(error.to_string())
            }
        }
    }
}

impl IntoResponse for ExportSignerError {
    fn into_response(self) -> Response {
        TrustHttpError::from(self).into_response()
    }
}

/// The one key resolver for nested liability artifacts, built from the
/// trust-control runtime authority and never from a seed path.
///
/// - Capability resolves from the issuance lease: the current head plus
///   every retained verification key.
/// - TrustServiceAttestation resolves only the provisioned attestation
///   signer key, current only: a rotated-out attestation fails closed.
/// - Subject resolves only for capital-authority step proofs, and only from
///   the operator capital-authority pins (the pins settlement `verify_chain`
///   uses). A key this service holds is never a capital principal.
/// - Every other role resolves to nothing.
///
/// Hold one value for a single verification. It records the first refused
/// capital principal so the caller can name the refusal.
pub struct LiabilityVerificationKeys<'a> {
    capability: Box<dyn chio_core::crypto::RoleKeyResolver + 'a>,
    attestation: &'a chio_core::crypto::PublicKey,
    capital_principals: &'a [chio_core::crypto::PublicKey],
    refused_principal: std::cell::Cell<Option<chio_core::crypto::KeyId>>,
}

impl<'a> LiabilityVerificationKeys<'a> {
    /// Build the resolver from the running service authority.
    ///
    /// # Errors
    /// Refuse with a 503 when the service has no attestation signer, no
    /// Capability issuance source, or no current verification lease.
    pub(crate) fn from_service(state: &'a TrustServiceState) -> Result<Self, TrustHttpError> {
        let unavailable =
            |message: String| TrustHttpError::new(StatusCode::SERVICE_UNAVAILABLE, message);
        let config = &state.config;
        let attestation = state.trust_service_attestation().ok_or_else(|| {
            unavailable(format!(
                "{TRUST_SERVICE_ATTESTATION_UNAVAILABLE}: liability verification requires a provisioned TrustServiceAttestation signer"
            ))
        })?;
        let source = config.capability_issuance.as_ref().ok_or_else(|| {
            unavailable(
                "liability verification requires the trust-control Capability issuance authority"
                    .to_owned(),
            )
        })?;
        let lease = source.verification_keys().map_err(|error| {
            unavailable(format!(
                "liability verification could not pin Capability keys: {error}"
            ))
        })?;
        Ok(Self::new(
            Box::new(lease),
            attestation.public_key(),
            config
                .capital_authority
                .as_ref()
                .map_or(&[][..], |authority| authority.keys()),
        ))
    }

    pub(crate) fn new(
        capability: Box<dyn chio_core::crypto::RoleKeyResolver + 'a>,
        attestation: &'a chio_core::crypto::PublicKey,
        capital_principals: &'a [chio_core::crypto::PublicKey],
    ) -> Self {
        Self {
            capability,
            attestation,
            capital_principals,
            refused_principal: std::cell::Cell::new(None),
        }
    }

    /// Run one verification under these keys. A refused capital principal
    /// fails closed with `CAPITAL_PRINCIPAL_NOT_PINNED`.
    pub(crate) fn verify<T, E: std::fmt::Display>(
        &self,
        check: impl FnOnce(&dyn chio_core::crypto::RoleKeyResolver) -> Result<T, E>,
    ) -> Result<T, CliError> {
        self.refused_principal.set(None);
        let result = check(self);
        if let Some(principal) = self.refused_principal.take() {
            return Err(CliError::cli_other_error(format!(
                "{CAPITAL_PRINCIPAL_NOT_PINNED}: capital principal {principal} is not pinned by the operator capital authority"
            )));
        }
        result.map_err(|error| CliError::cli_other_error(error.to_string()))
    }

    fn capital_principal(
        &self,
        id: &chio_core::crypto::KeyId,
    ) -> Option<chio_core::crypto::PublicKey> {
        let own = self.attestation.id() == *id
            || self
                .capability
                .resolve(chio_core::crypto::AuthorityRole::Capability, id)
                .is_some();
        let pinned = self
            .capital_principals
            .iter()
            .find(|key| key.id() == *id)
            .cloned();
        match pinned {
            Some(key) if !own => Some(key),
            _ => {
                if self.refused_principal.get().is_none() {
                    self.refused_principal.set(Some(*id));
                }
                None
            }
        }
    }
}

impl chio_core::crypto::RoleKeyResolver for LiabilityVerificationKeys<'_> {
    fn resolve(
        &self,
        role: chio_core::crypto::AuthorityRole,
        id: &chio_core::crypto::KeyId,
    ) -> Option<chio_core::crypto::PublicKey> {
        match role {
            chio_core::crypto::AuthorityRole::Subject => self.capital_principal(id),
            _ => resolve_runtime_authority(&*self.capability, self.attestation, role, id),
        }
    }
}

/// The trust-control runtime authority every signed export verifies under:
/// Capability from `capability` (an issuance verification lease) and
/// TrustServiceAttestation only as the provisioned `attestation` key, current
/// only. Every other role resolves to nothing.
fn resolve_runtime_authority(
    capability: &dyn chio_core::crypto::RoleKeyResolver,
    attestation: &chio_core::crypto::PublicKey,
    role: chio_core::crypto::AuthorityRole,
    id: &chio_core::crypto::KeyId,
) -> Option<chio_core::crypto::PublicKey> {
    match role {
        chio_core::crypto::AuthorityRole::Capability => capability.resolve(role, id),
        chio_core::crypto::AuthorityRole::TrustServiceAttestation => {
            (attestation.id() == *id).then(|| attestation.clone())
        }
        _ => None,
    }
}

/// The owned signed export resolver the service receipt store holds. It
/// resolves as [`LiabilityVerificationKeys`] does for Capability and
/// TrustServiceAttestation, reading the issuance source's current
/// verification lease at each lookup so a rotation is seen.
///
/// The attestation key is bound once at startup, after the store opens.
/// Until it is bound, or when the service has no Capability issuance source,
/// every role resolves to nothing and the store keeps refusing signed
/// exports.
#[derive(Clone, Default)]
pub(crate) struct ServiceExportSignerKeys {
    capability: Option<Arc<crate::issuance::CapabilityIssuanceSource>>,
    attestation: Arc<std::sync::OnceLock<chio_core::crypto::PublicKey>>,
}

impl ServiceExportSignerKeys {
    pub(crate) fn new(capability: Option<Arc<crate::issuance::CapabilityIssuanceSource>>) -> Self {
        Self {
            capability,
            attestation: Arc::default(),
        }
    }

    /// Bind the provisioned TrustServiceAttestation key once. A second bind
    /// to a different key refuses.
    pub(crate) fn bind_attestation(
        &self,
        attestation: &chio_core::crypto::PublicKey,
    ) -> Result<(), CliError> {
        let bound = self.attestation.get_or_init(|| attestation.clone());
        if bound.id() != attestation.id() {
            return Err(CliError::cli_other_error(
                "the signed export TrustServiceAttestation key is already bound to a different key"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

impl chio_core::crypto::RoleKeyResolver for ServiceExportSignerKeys {
    fn resolve(
        &self,
        role: chio_core::crypto::AuthorityRole,
        id: &chio_core::crypto::KeyId,
    ) -> Option<chio_core::crypto::PublicKey> {
        let attestation = self.attestation.get()?;
        let lease = self.capability.as_ref()?.verification_keys().ok()?;
        resolve_runtime_authority(&lease, attestation, role, id)
    }
}

/// One immutable Receipt enrollment shared by the operator and the store.
/// Comparing publications also catches a rotation back to the original keys.
pub(crate) struct ReportReceiptTrust<'a> {
    store: &'a SqliteReceiptStore,
    source: &'a ReceiptTrustSource,
    selected: Arc<TrustedKernelKeys>,
}

impl<'a> ReportReceiptTrust<'a> {
    pub(crate) fn select(
        receipt_store: &'a SqliteReceiptStore,
        receipt_trust: &'a ReceiptTrustSource,
    ) -> Result<Self, TrustHttpError> {
        let selected = receipt_trust.snapshot().map_err(Self::unavailable)?;
        let enrollment = Self {
            store: receipt_store,
            source: receipt_trust,
            selected,
        };
        enrollment.current()?;
        Ok(enrollment)
    }

    pub(crate) fn current(&self) -> Result<(), TrustHttpError> {
        self.source
            .require_current(&self.selected)
            .map_err(Self::unavailable)?;
        self.store
            .require_current_receipt_trust(&self.selected)
            .map_err(|error| match error {
                ReceiptStoreError::ReceiptTrust(error) => Self::unavailable(error),
                _ => TrustHttpError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "report store cannot confirm receipt enrollment",
                ),
            })
    }

    /// Check immediately before signing and again before releasing its result.
    /// The caller holds the separate authority for the artifact's own purpose.
    pub(crate) fn checked<T, E: From<TrustHttpError>>(
        &self,
        sign: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        self.current()?;
        let signed = sign()?;
        self.current()?;
        Ok(signed)
    }

    fn unavailable(error: ReceiptTrustError) -> TrustHttpError {
        let message = match error {
            ReceiptTrustError::TrustedKernelSetEmpty => {
                "TrustedKernelSetEmpty: receipt enrollment is required"
            }
            _ => "receipt enrollment changed or does not match the report store",
        };
        TrustHttpError::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }
}

pub(crate) fn response_status_text(response: &Response) -> String {
    format!("request failed with status {}", response.status())
}

pub(crate) fn build_budget_utilization_report(
    receipt_store: &SqliteReceiptStore,
    budget_store: &SqliteBudgetStore,
    query: &OperatorReportQuery,
) -> Result<BudgetUtilizationReport, Response> {
    let usages = if let Some(capability_id) = query.capability_id.as_deref() {
        budget_store
            .list_all_usages_for_capability(capability_id)
            .map_err(|error| {
                plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string())
            })?
    } else {
        budget_store.list_all_usages().map_err(|error| {
            plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string())
        })?
    };

    let mut snapshot_cache = HashMap::<String, Option<CapabilitySnapshot>>::new();
    let mut distinct_capabilities = HashSet::<String>::new();
    let mut distinct_subjects = HashSet::<String>::new();
    let mut rows = Vec::new();
    let mut matching_grants = 0_u64;
    let mut total_invocations = 0_u64;
    let mut total_committed_cost_units = 0_u64;
    let mut near_limit_count = 0_u64;
    let mut exhausted_count = 0_u64;
    let mut rows_missing_scope = 0_u64;
    let mut rows_missing_lineage = 0_u64;
    let row_limit = query.budget_limit_or_default();

    for usage in usages {
        let snapshot = match snapshot_cache.get(&usage.capability_id) {
            Some(cached) => cached.clone(),
            None => {
                let loaded = receipt_store
                    .get_lineage(&usage.capability_id)
                    .map_err(|error| {
                        plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string())
                    })?;
                snapshot_cache.insert(usage.capability_id.clone(), loaded.clone());
                loaded
            }
        };

        let subject_key = snapshot.as_ref().map(|value| value.subject_key.clone());
        if let Some(agent_subject) = query.agent_subject.as_deref() {
            if subject_key.as_deref() != Some(agent_subject) {
                continue;
            }
        }

        let resolved = match snapshot.as_ref() {
            Some(snapshot) => resolve_budget_grant(snapshot, usage.grant_index),
            None => ResolvedBudgetGrant {
                scope_resolution_error: Some(
                    "capability lineage snapshot not found for budget row".to_string(),
                ),
                ..ResolvedBudgetGrant::default()
            },
        };

        if let Some(tool_server) = query.tool_server.as_deref() {
            if resolved.tool_server.as_deref() != Some(tool_server) {
                continue;
            }
        }
        if let Some(tool_name) = query.tool_name.as_deref() {
            if resolved.tool_name.as_deref() != Some(tool_name) {
                continue;
            }
        }

        let committed_cost_units = usage.committed_cost_units().map_err(|error| {
            plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string())
        })?;
        let invocation_utilization_rate = resolved
            .max_invocations
            .and_then(|max| ratio_option(u64::from(usage.invocation_count), u64::from(max)));
        let cost_utilization_rate = resolved
            .max_total_cost_units
            .and_then(|max| ratio_option(committed_cost_units, max));
        let remaining_invocations = resolved
            .max_invocations
            .map(|max| max.saturating_sub(usage.invocation_count));
        let remaining_cost_units = resolved
            .max_total_cost_units
            .map(|max| max.saturating_sub(committed_cost_units));
        let exhausted = resolved
            .max_invocations
            .is_some_and(|max| usage.invocation_count >= max)
            || resolved
                .max_total_cost_units
                .is_some_and(|max| committed_cost_units >= max);
        let near_limit = exhausted
            || invocation_utilization_rate.is_some_and(|rate| rate >= 0.8)
            || cost_utilization_rate.is_some_and(|rate| rate >= 0.8);

        matching_grants = matching_grants.saturating_add(1);
        total_invocations = total_invocations.saturating_add(u64::from(usage.invocation_count));
        total_committed_cost_units =
            total_committed_cost_units.saturating_add(committed_cost_units);
        distinct_capabilities.insert(usage.capability_id.clone());
        if let Some(subject_key) = subject_key.clone() {
            distinct_subjects.insert(subject_key);
        }
        if snapshot.is_none() {
            rows_missing_lineage = rows_missing_lineage.saturating_add(1);
        }
        if !resolved.scope_resolved {
            rows_missing_scope = rows_missing_scope.saturating_add(1);
        }
        if near_limit {
            near_limit_count = near_limit_count.saturating_add(1);
        }
        if exhausted {
            exhausted_count = exhausted_count.saturating_add(1);
        }

        if rows.len() < row_limit {
            rows.push(BudgetUtilizationRow {
                capability_id: usage.capability_id,
                grant_index: usage.grant_index,
                subject_key,
                tool_server: resolved.tool_server,
                tool_name: resolved.tool_name,
                invocation_count: usage.invocation_count,
                max_invocations: resolved.max_invocations,
                total_cost_charged: committed_cost_units,
                currency: resolved.currency,
                max_total_cost_units: resolved.max_total_cost_units,
                remaining_cost_units,
                invocation_utilization_rate,
                cost_utilization_rate,
                near_limit,
                exhausted,
                updated_at: usage.updated_at,
                scope_resolved: resolved.scope_resolved,
                scope_resolution_error: resolved.scope_resolution_error,
                dimensions: Some(BudgetDimensionProfile {
                    invocations: resolved.max_invocations.map(|max| {
                        let exhausted = usage.invocation_count >= max;
                        let near_limit = exhausted
                            || invocation_utilization_rate.is_some_and(|rate| rate >= 0.8);
                        BudgetDimensionUsage {
                            used: u64::from(usage.invocation_count),
                            limit: u64::from(max),
                            remaining: u64::from(remaining_invocations.unwrap_or(0)),
                            utilization_rate: invocation_utilization_rate,
                            near_limit,
                            exhausted,
                        }
                    }),
                    money: resolved.max_total_cost_units.map(|max| {
                        let exhausted = committed_cost_units >= max;
                        let near_limit =
                            exhausted || cost_utilization_rate.is_some_and(|rate| rate >= 0.8);
                        BudgetDimensionUsage {
                            used: committed_cost_units,
                            limit: max,
                            remaining: remaining_cost_units.unwrap_or(0),
                            utilization_rate: cost_utilization_rate,
                            near_limit,
                            exhausted,
                        }
                    }),
                }),
            });
        }
    }

    Ok(BudgetUtilizationReport {
        summary: BudgetUtilizationSummary {
            matching_grants,
            returned_grants: crate::integer::count(rows.len()),
            distinct_capabilities: crate::integer::count(distinct_capabilities.len()),
            distinct_subjects: crate::integer::count(distinct_subjects.len()),
            total_invocations,
            total_cost_charged: total_committed_cost_units,
            near_limit_count,
            exhausted_count,
            rows_missing_scope,
            rows_missing_lineage,
            truncated: matching_grants > crate::integer::count(rows.len()),
        },
        rows,
    })
}

fn resolve_budget_grant(snapshot: &CapabilitySnapshot, grant_index: u32) -> ResolvedBudgetGrant {
    let scope = match chio_core::canonical::UntrustedJsonText::from_wire(
        snapshot.grants_json.as_bytes(),
        64 * 1024 * 1024,
    )
    .and_then(|input| input.decode_signed::<ChioScope>())
    {
        Ok(scope) => scope,
        Err(error) => {
            return ResolvedBudgetGrant {
                scope_resolution_error: Some(format!(
                    "failed to parse grants_json for capability {}: {error}",
                    snapshot.capability_id
                )),
                ..ResolvedBudgetGrant::default()
            }
        }
    };

    let Some(grant) = usize::try_from(grant_index)
        .ok()
        .and_then(|index| scope.grants.get(index))
    else {
        return ResolvedBudgetGrant {
            scope_resolution_error: Some(format!(
                "grant_index {} is out of bounds for capability {}",
                grant_index, snapshot.capability_id
            )),
            ..ResolvedBudgetGrant::default()
        };
    };

    ResolvedBudgetGrant {
        tool_server: Some(grant.server_id.clone()),
        tool_name: Some(grant.tool_name.clone()),
        max_invocations: grant.max_invocations,
        max_total_cost_units: grant.max_total_cost.as_ref().map(|value| value.units),
        currency: grant
            .max_total_cost
            .as_ref()
            .map(|value| value.currency.clone())
            .or_else(|| {
                grant
                    .max_cost_per_invocation
                    .as_ref()
                    .map(|value| value.currency.clone())
            }),
        scope_resolved: true,
        scope_resolution_error: None,
    }
}

#[allow(
    clippy::as_conversions,
    reason = "Report ratios approximate counters as floating point and do not grant authority."
)]
fn ratio_option(numerator: u64, denominator: u64) -> Option<f64> {
    if denominator == 0 {
        None
    } else {
        Some(numerator as f64 / denominator as f64)
    }
}

fn report_clock() -> impl chio_security_types::clock::Clock {
    chio_security_types::clock::SystemClock
}

pub(crate) fn unix_timestamp_now() -> Result<u64, chio_security_types::clock::ClockError> {
    use chio_security_types::clock::Clock;
    report_clock().unix_millis().map(|now| now.as_secs())
}

pub(crate) fn list_limit(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT)
}

pub(crate) fn plain_http_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

#[cfg(test)]
#[path = "policy_support_tests.rs"]
mod tests;

/// Query snapshot errors carry a stable wire code; other store errors are
/// returned as a plain 500 body.
pub(crate) fn snapshot_error_response(error: ReceiptStoreError) -> Response {
    if let Some(refused) = checkpoint_keys_unconfigured(&error) {
        return refused.into_response();
    }
    let ReceiptStoreError::QuerySnapshot(error) = error else {
        return plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
    };
    use chio_kernel::receipt_query::ReceiptQuerySnapshotError;
    let status = match &error {
        ReceiptQuerySnapshotError::Invalid(_) => StatusCode::INTERNAL_SERVER_ERROR,
        ReceiptQuerySnapshotError::WorkBudgetExhausted(_)
        | ReceiptQuerySnapshotError::ExportRefused(_) => StatusCode::UNPROCESSABLE_ENTITY,
        ReceiptQuerySnapshotError::Building { .. }
        | ReceiptQuerySnapshotError::Stale
        | ReceiptQuerySnapshotError::Busy
        | ReceiptQuerySnapshotError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    let mut response = (
        status,
        Json(json!({"error": error.to_string(), "code": error.wire_code()})),
    )
        .into_response();
    if let Some(seconds) = error.retry_after_seconds() {
        if let Ok(value) = axum::http::HeaderValue::from_str(&seconds.to_string()) {
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, value);
        }
    }
    response
}
