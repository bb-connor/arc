use super::receipt_scopes::{
    current_governed_call_chain_receipt_evidence, current_governed_runtime_attestation_record,
};
use crate::kernel::VerifiedGovernedPayeeBinding;
use crate::operator_report::GovernedTransactionDiagnostics;
use crate::runtime::ApprovalArtifactEvidence;
use crate::*;
use chio_appraisal::{verify_runtime_attestation_record, VerifiedRuntimeAttestationRecord};
use chio_core::capability::governance::{
    GovernedCallChainContext, GovernedCallChainEvidenceSource, GovernedCallChainProvenance,
    GovernedProvenanceEvidenceClass,
};
use chio_core::receipt::evidence::EvidenceLineageReferences;

fn governed_call_chain_provenance(
    context: GovernedCallChainContext,
) -> GovernedCallChainProvenance {
    let Some(evidence) = current_governed_call_chain_receipt_evidence() else {
        return GovernedCallChainProvenance::asserted(context);
    };

    let mut evidence_sources = Vec::new();

    if evidence.local_parent_request_id.as_deref() == Some(context.parent_request_id.as_str()) {
        evidence_sources.push(GovernedCallChainEvidenceSource::SessionParentRequestLineage);
    }
    if evidence.local_parent_receipt_id.is_some()
        && evidence.local_parent_receipt_id.as_deref() == context.parent_receipt_id.as_deref()
    {
        evidence_sources.push(GovernedCallChainEvidenceSource::LocalParentReceiptLinkage);
    }
    if evidence.capability_delegator_subject.as_deref() == Some(context.delegator_subject.as_str())
    {
        evidence_sources.push(GovernedCallChainEvidenceSource::CapabilityDelegatorSubject);
    }
    if evidence.capability_origin_subject.as_deref() == Some(context.origin_subject.as_str()) {
        evidence_sources.push(GovernedCallChainEvidenceSource::CapabilityOriginSubject);
    }

    if evidence_sources.is_empty() {
        GovernedCallChainProvenance::asserted(context)
    } else {
        GovernedCallChainProvenance::observed(context).with_evidence_sources(evidence_sources)
    }
}

fn governed_transaction_diagnostics(
    call_chain: Option<&GovernedCallChainProvenance>,
) -> Option<GovernedTransactionDiagnostics> {
    let diagnostics = GovernedTransactionDiagnostics {
        asserted_call_chain: call_chain.cloned().filter(|call_chain| {
            call_chain.evidence_class == GovernedProvenanceEvidenceClass::Asserted
        }),
        lineage_references: EvidenceLineageReferences {
            session_anchor_id: call_chain
                .and_then(|call_chain| call_chain.session_anchor_id.clone()),
            request_lineage_id: None,
            receipt_lineage_statement_id: call_chain
                .and_then(|call_chain| call_chain.receipt_lineage_statement_id.clone()),
        },
    };

    (!diagnostics.is_empty()).then_some(diagnostics)
}

pub(crate) fn merge_metadata_objects(
    base: Option<serde_json::Value>,
    extra: Option<serde_json::Value>,
) -> Option<serde_json::Value> {
    match (base, extra) {
        (None, extra) => extra,
        (Some(base), None) => Some(base),
        (Some(mut base), Some(extra)) => {
            if let (Some(base_obj), Some(extra_obj)) = (base.as_object_mut(), extra.as_object()) {
                for (key, value) in extra_obj {
                    match (base_obj.get_mut(key), value.as_object()) {
                        (Some(serde_json::Value::Object(base_nested)), Some(extra_nested)) => {
                            for (nested_key, nested_value) in extra_nested {
                                base_nested.insert(nested_key.clone(), nested_value.clone());
                            }
                        }
                        _ => {
                            base_obj.insert(key.clone(), value.clone());
                        }
                    }
                }
            }
            Some(base)
        }
    }
}

/// Binds the call's decision-model witness as the kernel-owned
/// `decision_model_witness` block. Receipt metadata that already names the key,
/// or is not an object, is refused.
pub(crate) fn bind_decision_model_witness(
    metadata: Option<serde_json::Value>,
    witness: Option<&chio_core::receipt::metadata::DecisionModelWitness>,
) -> Result<Option<serde_json::Value>, KernelError> {
    let key = chio_core::receipt::metadata::DECISION_MODEL_WITNESS_METADATA_KEY;
    if metadata
        .as_ref()
        .is_some_and(|metadata| metadata.get(key).is_some())
    {
        return Err(KernelError::Internal(format!(
            "receipt metadata already carries {key}"
        )));
    }
    let Some(witness) = witness else {
        return Ok(metadata);
    };
    let block = serde_json::to_value(witness).map_err(|error| {
        KernelError::Internal(format!("decision-model witness did not serialize: {error}"))
    })?;
    let mut metadata = metadata.unwrap_or_else(|| serde_json::Value::Object(Default::default()));
    metadata
        .as_object_mut()
        .ok_or_else(|| KernelError::Internal("receipt metadata is not an object".to_string()))?
        .insert(key.to_string(), block);
    Ok(Some(metadata))
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ReceiptProvenanceMetadata {
    otel: ReceiptProvenanceOtelMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supply_chain: Option<serde_json::Value>,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ReceiptProvenanceOtelMetadata {
    trace_id: String,
    span_id: String,
}

fn is_w3c_lower_hex_id(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value.chars().any(|char| char != '0')
        && value
            .chars()
            .all(|char| matches!(char, '0'..='9' | 'a'..='f'))
}

fn is_w3c_trace_id(value: &str) -> bool {
    is_w3c_lower_hex_id(value, 32)
}

fn is_w3c_span_id(value: &str) -> bool {
    is_w3c_lower_hex_id(value, 16)
}

/// Refuse malformed caller provenance before any effect, with the exact
/// reason receipt construction would report.
pub(crate) fn validate_caller_provenance_metadata(
    extra_metadata: Option<&serde_json::Value>,
) -> Result<(), KernelError> {
    receipt_provenance_metadata(extra_metadata)
        .map(|_| ())
        .map_err(|error| match error {
            KernelError::ReceiptSigningFailed(reason) => {
                KernelError::InvalidReceiptMetadata(reason)
            }
            other => other,
        })
}

fn receipt_provenance_metadata(
    extra_metadata: Option<&serde_json::Value>,
) -> Result<Option<serde_json::Value>, KernelError> {
    let Some(provenance) = extra_metadata
        .and_then(serde_json::Value::as_object)
        .and_then(|extra_metadata| extra_metadata.get("provenance"))
    else {
        return Ok(None);
    };

    if provenance
        .as_object()
        .and_then(|provenance| provenance.get("supply_chain"))
        .is_some_and(serde_json::Value::is_null)
    {
        return Err(KernelError::ReceiptSigningFailed(
            "receipt provenance metadata supply_chain must be an object".to_string(),
        ));
    }

    let provenance: ReceiptProvenanceMetadata = serde_json::from_value(provenance.clone())
        .map_err(|error| {
            KernelError::ReceiptSigningFailed(format!(
                "receipt provenance metadata violates schema: {error}"
            ))
        })?;

    if !is_w3c_trace_id(&provenance.otel.trace_id) {
        return Err(KernelError::ReceiptSigningFailed(format!(
            "receipt provenance metadata trace_id must be 32 non-zero lowercase hex chars, got {:?}",
            provenance.otel.trace_id
        )));
    }
    if !is_w3c_span_id(&provenance.otel.span_id) {
        return Err(KernelError::ReceiptSigningFailed(format!(
            "receipt provenance metadata span_id must be 16 non-zero lowercase hex chars, got {:?}",
            provenance.otel.span_id
        )));
    }
    if provenance
        .supply_chain
        .as_ref()
        .is_some_and(|supply_chain| !supply_chain.is_object())
    {
        return Err(KernelError::ReceiptSigningFailed(
            "receipt provenance metadata supply_chain must be an object".to_string(),
        ));
    }

    serde_json::to_value(provenance)
        .map(|provenance| Some(serde_json::json!({ "provenance": provenance })))
        .map_err(|error| {
            KernelError::ReceiptSigningFailed(format!(
                "failed to serialize receipt provenance metadata: {error}"
            ))
        })
}

pub(crate) fn verify_governed_runtime_attestation_record(
    attestation: &chio_core::capability::runtime_attestation::RuntimeAttestationEvidence,
    attestation_trust_policy: Option<&AttestationTrustPolicy>,
    now: u64,
) -> Result<VerifiedRuntimeAttestationRecord, KernelError> {
    verify_runtime_attestation_record(attestation, attestation_trust_policy, now).map_err(|error| {
        KernelError::GovernedTransactionDenied(format!(
            "runtime attestation evidence rejected by local verification boundary: {error}"
        ))
    })
}

fn verified_runtime_assurance_receipt_metadata(
    verified_runtime_attestation: &VerifiedRuntimeAttestationRecord,
) -> Option<RuntimeAssuranceReceiptMetadata> {
    if !verified_runtime_attestation.is_locally_accepted() {
        return None;
    }

    Some(RuntimeAssuranceReceiptMetadata {
        schema: verified_runtime_attestation.evidence.schema.clone(),
        verifier_family: Some(verified_runtime_attestation.provenance.verifier_family),
        tier: verified_runtime_attestation.effective_tier(),
        verifier: verified_runtime_attestation
            .provenance
            .canonical_verifier
            .clone(),
        evidence_sha256: verified_runtime_attestation
            .evidence
            .evidence_sha256
            .clone(),
        workload_identity: verified_runtime_attestation.workload_identity().cloned(),
    })
}

fn governed_runtime_assurance_receipt_metadata(
    attestation: Option<&chio_core::capability::runtime_attestation::RuntimeAttestationEvidence>,
    attestation_trust_policy: Option<&AttestationTrustPolicy>,
    now: u64,
) -> Option<RuntimeAssuranceReceiptMetadata> {
    let attestation = attestation?;
    let verified_runtime_attestation =
        verify_governed_runtime_attestation_record(attestation, attestation_trust_policy, now)
            .ok()?;
    verified_runtime_assurance_receipt_metadata(&verified_runtime_attestation)
}

/// Only a refusal made before authentication may omit the approval claim
/// when the request contains unverified credentials.
#[derive(Clone, Copy)]
pub(crate) enum ReceiptApprovalEvidence<'a> {
    UnauthenticatedRefusal,
    Authenticated(Option<&'a ApprovalArtifactEvidence<'a>>),
}

impl ReceiptApprovalEvidence<'_> {
    fn verify(
        self,
        request: &ToolCallRequest,
    ) -> Result<Option<GovernedApprovalReceiptMetadata>, KernelError> {
        let Self::Authenticated(evidence) = self else {
            return Ok(None);
        };
        // Check even absence against the submitted fields. Reject mixed and
        // incomplete evidence before projecting an identity.
        let digest = request
            .approval_artifact_digest(evidence)
            .map_err(|error| {
                KernelError::ReceiptSigningFailed(format!(
                    "failed to verify governed approval for receipt metadata: {error}"
                ))
            })?;
        match (evidence, digest) {
            (None, None) => Ok(None),
            (
                Some(ApprovalArtifactEvidence::Singular {
                    expected_approver, ..
                }),
                Some(digest),
            ) => {
                let token = request.approval_token.as_ref().ok_or_else(|| {
                    KernelError::ReceiptSigningFailed("verified approval token is absent".into())
                })?;
                Ok(Some(GovernedApprovalReceiptMetadata {
                    token_id: token.id.clone(),
                    approver_key: expected_approver.to_hex(),
                    approval_artifact_digest: Some(digest),
                    approved: token.decision == GovernedApprovalDecision::Approved,
                }))
            }
            (
                Some(ApprovalArtifactEvidence::Threshold {
                    retained,
                    expected_policy_authority,
                    ..
                }),
                Some(digest),
            ) => Ok(Some(GovernedApprovalReceiptMetadata {
                token_id: retained.proposal().body().proposal_id.clone(),
                approver_key: expected_policy_authority.to_hex(),
                approval_artifact_digest: Some(digest),
                approved: true,
            })),
            _ => Err(KernelError::ReceiptSigningFailed(
                "governed approval evidence does not match the verified artifact".into(),
            )),
        }
    }
}

fn governed_economic_authorization_metadata(
    request: &ToolCallRequest,
    financial: Option<&FinancialReceiptMetadata>,
    payee_binding: Option<&VerifiedGovernedPayeeBinding>,
    approval: Option<&GovernedApprovalReceiptMetadata>,
) -> Result<Option<chio_core::receipt::economics::EconomicAuthorizationReceiptMetadata>, KernelError>
{
    let Some(payee_binding) = payee_binding else {
        return Ok(None);
    };
    let intent = request.governed_intent.as_ref().ok_or_else(|| {
        KernelError::ReceiptSigningFailed("verified governed payee binding has no intent".into())
    })?;
    let commerce = intent.commerce.as_ref().ok_or_else(|| {
        KernelError::ReceiptSigningFailed(
            "verified governed payee binding has no commerce context".to_string(),
        )
    })?;
    let intent_digest = intent.binding_hash().map_err(|error| {
        KernelError::ReceiptSigningFailed(format!(
            "failed to hash governed transaction intent for payee binding: {error}"
        ))
    })?;
    let approval_artifact_digest = approval
        .filter(|approval| approval.approved)
        .and_then(|approval| approval.approval_artifact_digest.as_deref())
        .ok_or_else(|| {
            KernelError::ReceiptSigningFailed(
                "verified governed payee binding has no approval artifact".to_string(),
            )
        })?;
    if payee_binding.economic_intent_digest() != intent_digest.as_str()
        || payee_binding.beneficiary_id() != commerce.seller
        || commerce.settlement_destination_ref.as_deref()
            != Some(payee_binding.settlement_destination_ref())
        || payee_binding.pre_action_authority_digest() != approval_artifact_digest
    {
        return Err(KernelError::ReceiptSigningFailed(
            "verified governed payee binding does not match the request".to_string(),
        ));
    }

    let Some(financial) = financial else {
        return Ok(None);
    };
    let approved_max =
        intent
            .max_amount
            .clone()
            .unwrap_or(chio_core::capability::scope::MonetaryAmount {
                units: financial.budget_total.unwrap_or(financial.cost_charged),
                currency: financial.currency.clone(),
            });
    let hold_amount_units = financial.attempted_cost.or_else(|| {
        financial
            .payment_reference
            .as_ref()
            .map(|_| financial.cost_charged)
    });
    let settlement_cap_units = financial.attempted_cost.unwrap_or(financial.cost_charged);
    let metered = intent.metered_billing.as_ref();

    let pricing_basis = metered
        .map(|metered| {
            canonical_json_bytes(&metered.quote)
                .map(|quote_bytes| chio_core::sha256_hex(&quote_bytes))
                .map(|quote_hash| {
                    chio_core::receipt::economics::EconomicPricingBasisReceiptMetadata {
                        quote_hash: Some(quote_hash),
                        tariff_hash: None,
                        quote_expiry: metered.quote.expires_at,
                    }
                })
                .map_err(|error| {
                    KernelError::ReceiptSigningFailed(format!(
                        "failed to canonicalize metered billing quote for receipt metadata: {error}"
                    ))
                })
        })
        .transpose()?;

    let metering = metered
        .map(|metered| {
            canonical_json_bytes(&serde_json::json!({
                "provider": &metered.quote.provider,
                "billing_unit": &metered.quote.billing_unit,
                "quoted_units": metered.quote.quoted_units,
                "settlement_mode": metered.settlement_mode,
                "max_billed_units": metered.max_billed_units,
            }))
            .map(|profile_bytes| chio_core::sha256_hex(&profile_bytes))
            .map(|meter_profile_hash| {
                chio_core::receipt::economics::EconomicMeteringReceiptMetadata {
                    provider: metered.quote.provider.clone(),
                    meter_profile_hash,
                    max_billable_units: metered.max_billed_units,
                    billing_unit: Some(metered.quote.billing_unit.clone()),
                }
            })
            .map_err(|error| {
                KernelError::ReceiptSigningFailed(format!(
                    "failed to canonicalize metering profile for receipt metadata: {error}"
                ))
            })
        })
        .transpose()?;

    let economic_mode = if let Some(metered) = metered {
        match metered.settlement_mode {
            chio_core::capability::governance::MeteredSettlementMode::MustPrepay => {
                chio_core::receipt::economics::EconomicAuthorizationMode::PrepaidFixed
            }
            chio_core::capability::governance::MeteredSettlementMode::HoldCapture => {
                chio_core::receipt::economics::EconomicAuthorizationMode::MeteredHoldCapture
            }
            chio_core::capability::governance::MeteredSettlementMode::AllowThenSettle => {
                chio_core::receipt::economics::EconomicAuthorizationMode::ExternalDispatch
            }
        }
    } else if financial.payment_reference.is_some() {
        chio_core::receipt::economics::EconomicAuthorizationMode::HoldCapture
    } else {
        chio_core::receipt::economics::EconomicAuthorizationMode::BudgetOnly
    };

    Ok(Some(
        chio_core::receipt::economics::EconomicAuthorizationReceiptMetadata {
            version: chio_core::receipt::economics::EconomicAuthorizationReceiptMetadataVersion::V1,
            economic_intent_digest: Some(payee_binding.economic_intent_digest().to_owned()),
            payee_binding_digest: Some(payee_binding.payee_binding_digest().to_owned()),
            pre_action_authority_digest: Some(
                payee_binding.pre_action_authority_digest().to_owned(),
            ),
            credit_authority_digest: None,
            economic_mode,
            payer: chio_core::receipt::economics::EconomicPayerReceiptMetadata {
                party_id: request.agent_id.clone(),
                funding_source_ref: commerce.shared_payment_token_id.clone(),
                custody_provider: None,
                obligor_ref: None,
            },
            merchant: chio_core::receipt::economics::EconomicMerchantReceiptMetadata {
                merchant_id: commerce.seller.clone(),
                merchant_of_record: None,
                order_ref: Some(request.request_id.clone()),
            },
            payee: chio_core::receipt::economics::EconomicPayeeReceiptMetadata {
                beneficiary_id: payee_binding.beneficiary_id().to_string(),
                settlement_destination_ref: payee_binding.settlement_destination_ref().to_string(),
            },
            rail: chio_core::receipt::economics::EconomicRailReceiptMetadata {
                kind: "shared_payment_token".to_string(),
                asset: financial.currency.clone(),
                network: None,
                facilitator: metered.map(|metered| metered.quote.provider.clone()),
                contract_or_account_ref: financial
                    .payment_reference
                    .clone()
                    .or_else(|| Some(commerce.shared_payment_token_id.clone())),
            },
            amount_bounds: chio_core::receipt::economics::EconomicAmountBoundsReceiptMetadata {
                approved_max,
                hold_amount: hold_amount_units.map(|units| {
                    chio_core::capability::scope::MonetaryAmount {
                        units,
                        currency: financial.currency.clone(),
                    }
                }),
                settlement_cap: chio_core::capability::scope::MonetaryAmount {
                    units: settlement_cap_units,
                    currency: financial.currency.clone(),
                },
            },
            pricing_basis,
            metering,
            liability_refs: None,
            budget: chio_core::receipt::economics::EconomicBudgetReceiptMetadata {
                grant_index: financial.grant_index,
                cost_charged: financial.cost_charged,
                currency: financial.currency.clone(),
                budget_remaining: financial.budget_remaining,
                budget_total: financial.budget_total,
                delegation_depth: financial.delegation_depth,
                root_budget_holder: financial.root_budget_holder.clone(),
                attempted_cost: financial.attempted_cost,
            },
            settlement: chio_core::receipt::economics::EconomicSettlementReceiptMetadata {
                settlement_status: financial.settlement_status.clone(),
            },
        },
    ))
}

#[cfg(test)]
pub(crate) fn governed_request_metadata(
    request: &ToolCallRequest,
    attestation_trust_policy: Option<&AttestationTrustPolicy>,
    now: u64,
    approval: ReceiptApprovalEvidence<'_>,
) -> Result<Option<serde_json::Value>, KernelError> {
    governed_request_metadata_with_payee_binding(
        request,
        attestation_trust_policy,
        now,
        None,
        None,
        approval,
    )
}

/// Check presence before any optional intent or call-chain handling. A null or
/// malformed value still presents a retired proof and never means absence.
pub(crate) fn presents_retired_call_chain_proof(request: &ToolCallRequest) -> bool {
    request
        .governed_intent
        .as_ref()
        .and_then(|intent| intent.context.as_ref())
        .and_then(serde_json::Value::as_object)
        .is_some_and(|context| {
            context.contains_key("callChainContinuation")
                || context.contains_key("callChainUpstreamProof")
        })
}

fn governed_request_metadata_with_payee_binding(
    request: &ToolCallRequest,
    attestation_trust_policy: Option<&AttestationTrustPolicy>,
    now: u64,
    financial: Option<&FinancialReceiptMetadata>,
    payee_binding: Option<&VerifiedGovernedPayeeBinding>,
    approval: ReceiptApprovalEvidence<'_>,
) -> Result<Option<serde_json::Value>, KernelError> {
    // Validation refuses a retired proof before any allow. Its refusal
    // receipt cannot bind an intent that has no canonical form.
    if presents_retired_call_chain_proof(request) {
        return Ok(None);
    }
    // Share one verification result between the approval and payee projections.
    let approval = approval.verify(request)?;
    let economic_authorization = governed_economic_authorization_metadata(
        request,
        financial,
        payee_binding,
        approval.as_ref(),
    )?;
    let Some(intent) = request.governed_intent.as_ref() else {
        return Ok(None);
    };

    let commerce = intent
        .commerce
        .as_ref()
        .map(|commerce| GovernedCommerceReceiptMetadata {
            seller: commerce.seller.clone(),
            shared_payment_token_id: commerce.shared_payment_token_id.clone(),
            settlement_destination_ref: commerce.settlement_destination_ref.clone(),
        });
    let metered_billing =
        intent
            .metered_billing
            .as_ref()
            .map(|metered| MeteredBillingReceiptMetadata {
                settlement_mode: metered.settlement_mode,
                quote: metered.quote.clone(),
                max_billed_units: metered.max_billed_units,
                usage_evidence: None,
            });
    let runtime_assurance = if let Some(verified_runtime_attestation) =
        current_governed_runtime_attestation_record()
    {
        if intent
            .runtime_attestation
            .as_ref()
            .is_some_and(|attestation| verified_runtime_attestation.evidence != *attestation)
        {
            return Err(KernelError::ReceiptSigningFailed(
                "governed request runtime attestation does not match the scoped verified runtime attestation record".to_string(),
            ));
        }
        verified_runtime_assurance_receipt_metadata(&verified_runtime_attestation)
    } else {
        governed_runtime_assurance_receipt_metadata(
            intent.runtime_attestation.as_ref(),
            attestation_trust_policy,
            now,
        )
    };
    let autonomy = intent
        .autonomy
        .as_ref()
        .map(|autonomy| GovernedAutonomyReceiptMetadata {
            tier: autonomy.tier,
            delegation_bond_id: autonomy.delegation_bond_id.clone(),
        });
    let call_chain = intent
        .call_chain
        .clone()
        .map(governed_call_chain_provenance);
    let governed_transaction_diagnostics = governed_transaction_diagnostics(call_chain.as_ref());
    let metadata = GovernedTransactionReceiptMetadata {
        intent_id: intent.id.clone(),
        intent_hash: intent.binding_hash().map_err(|error| {
            KernelError::ReceiptSigningFailed(format!(
                "failed to hash governed transaction intent for receipt metadata: {error}"
            ))
        })?,
        purpose: intent.purpose.clone(),
        server_id: intent.server_id.clone(),
        tool_name: intent.tool_name.clone(),
        max_amount: intent.max_amount.clone(),
        commerce,
        metered_billing,
        approval,
        runtime_assurance,
        call_chain: call_chain.clone(),
        autonomy,
        economic_authorization,
    };

    let mut metadata_object = serde_json::Map::from_iter([(
        "governed_transaction".to_string(),
        serde_json::to_value(metadata).map_err(|error| {
            KernelError::ReceiptSigningFailed(format!(
                "failed to serialize governed receipt metadata: {error}"
            ))
        })?,
    )]);
    if let Some(diagnostics) = governed_transaction_diagnostics {
        metadata_object.insert(
            "governed_transaction_diagnostics".to_string(),
            serde_json::to_value(diagnostics).map_err(|error| {
                KernelError::ReceiptSigningFailed(format!(
                    "failed to serialize governed transaction diagnostics: {error}"
                ))
            })?,
        );
    }

    Ok(Some(serde_json::Value::Object(metadata_object)))
}

pub(crate) fn request_receipt_metadata(
    request: &ToolCallRequest,
    attestation_trust_policy: Option<&AttestationTrustPolicy>,
    now: u64,
    extra_metadata: Option<&serde_json::Value>,
    approval: ReceiptApprovalEvidence<'_>,
) -> Result<Option<serde_json::Value>, KernelError> {
    request_receipt_metadata_with_payee_binding(
        request,
        attestation_trust_policy,
        now,
        extra_metadata,
        None,
        approval,
    )
}

pub(crate) fn request_receipt_metadata_with_payee_binding(
    request: &ToolCallRequest,
    attestation_trust_policy: Option<&AttestationTrustPolicy>,
    now: u64,
    extra_metadata: Option<&serde_json::Value>,
    payee_binding: Option<&VerifiedGovernedPayeeBinding>,
    approval: ReceiptApprovalEvidence<'_>,
) -> Result<Option<serde_json::Value>, KernelError> {
    let financial = extra_metadata
        .and_then(|metadata| metadata.get("financial"))
        .filter(|_| payee_binding.is_some())
        .map(|financial| serde_json::from_value::<FinancialReceiptMetadata>(financial.clone()))
        .transpose()
        .map_err(|_| {
            KernelError::ReceiptSigningFailed(
                "invalid financial metadata for verified governed payee binding".into(),
            )
        })?;
    let governed_metadata = governed_request_metadata_with_payee_binding(
        request,
        attestation_trust_policy,
        now,
        financial.as_ref(),
        payee_binding,
        approval,
    )?;
    // Callers merge extra metadata after this projection. Retained fields
    // cannot introduce or replace approval or economic authority.
    if extra_metadata
        .and_then(|metadata| metadata.get("governed_transaction"))
        .is_some_and(|existing| {
            governed_metadata
                .as_ref()
                .and_then(|value| value.get("governed_transaction"))
                != Some(existing)
        })
    {
        return Err(KernelError::ReceiptSigningFailed(
            "extra metadata conflicts with the governed receipt projection".into(),
        ));
    }
    let provenance_metadata = receipt_provenance_metadata(extra_metadata)?;

    Ok(merge_metadata_objects(
        merge_metadata_objects(
            governed_metadata,
            request_model_metadata_receipt_metadata(request),
        ),
        provenance_metadata,
    ))
}

pub(crate) fn checked_receipt_count(value: usize, field: &'static str) -> Result<u32, KernelError> {
    u32::try_from(value)
        .map_err(|_| KernelError::ReceiptSigningFailed(format!("{field} exceeds receipt range")))
}

pub(crate) fn receipt_attribution_metadata(
    capability: &CapabilityToken,
    matched_grant_index: Option<usize>,
) -> Result<Option<serde_json::Value>, KernelError> {
    Ok(Some(serde_json::json!({
        "attribution": ReceiptAttributionMetadata {
            subject_key: capability.subject.to_hex(),
            issuer_key: capability.issuer.to_hex(),
            delegation_depth: checked_receipt_count(capability.delegation_chain.len(), "delegation depth")?,
            grant_index: matched_grant_index.map(u32::try_from).transpose().map_err(|_| KernelError::ReceiptSigningFailed("grant index exceeds receipt range".into()))?,
        }
    })))
}

pub(crate) fn request_model_metadata_receipt_metadata(
    request: &ToolCallRequest,
) -> Option<serde_json::Value> {
    request.model_metadata.as_ref().map(|model_metadata| {
        serde_json::json!({
            "model_metadata": chio_core::receipt::metadata::ModelMetadataReceiptMetadata::from(model_metadata)
        })
    })
}
