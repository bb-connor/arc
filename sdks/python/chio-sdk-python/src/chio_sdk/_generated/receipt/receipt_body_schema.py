# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: 5876feceb7fe70926a36c32819eafca5ce52ffec0bcb1807ebd2f4034fd1ad84
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Action(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    parameter_hash: str
    parameters: Any


class ActorChainItem(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    actor_id: str
    actor_kind: str | None = None


class Decision(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    guard: str | None = None
    reason: str | None = None
    verdict: str


class EvidenceItem(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    details: str | None = None
    guard_name: str
    verdict: bool


class Target(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    session_id: str
    target_type: str


class Effect(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    contribution_hash: list[int]
    effect_id: str
    kind: str
    observed_base_version_hash: list[int]
    ordinal: int
    target: Target


class Effect4(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    contribution_hash: list[int]
    effect_id: str
    kind: str
    observed_base_version_hash: list[int]
    ordinal: int
    target: Target


class Outcome(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    resulting_version_hash: list[int]
    state: str


class Effect3(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    contribution_hash: list[int] | None = None
    effect: Effect4 | None = None
    effect_id: str | None = None
    kind: str | None = None
    observed_base_version_hash: list[int] | None = None
    ordinal: int | None = None
    outcome: Outcome | None = None
    target: Target | None = None


class Approval(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    admission_operation_id: str | None = None
    admission_operation_version: int | None = None
    approval_mode: str
    approval_set_hash: list[int] | None = None


class ExecutionDispatch(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    action_id: str
    admission_artifact_fingerprint: list[int]
    approval: Approval
    authorization_capability_hash: list[int]
    authorized_at_unix_ms: int
    dispatch_id: str
    executor_authority_generation: int
    executor_authority_id: str
    governed_intent_hash: list[int]
    plan_hash: list[int]
    policy_decision_hash: list[int]
    schema_version: int
    tenant_id: str


class GroupBinding(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    group_key_hash: list[int]
    kind: str


class Header(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    occurred_at_unix_ms: int
    prior_receipt_ids: list[str]
    schema_version: int
    tenant_id: str
    transition_id: str


class Policy(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    policy_hash: list[int]
    policy_version: str


class Response(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    action_id: str
    affected_set_hash: list[int]
    plan_expires_at_unix_ms: int
    plan_hash: list[int]
    policy: Policy
    trigger_finding_hash: list[int]
    trigger_finding_id: str
    trigger_finding_receipt_id: str


class Watermark(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    kind: str
    unix_ms: int


class Body(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    applying_lease_expires_at_unix_ms: int | None = None
    artifact_id_hash: list[int] | None = None
    artifact_version_hash: list[int] | None = None
    attempts: int | None = None
    cause: str | None = None
    denial_code: str | None = None
    destination_label_hash: list[int] | None = None
    dispatch_authorization_hash: list[int] | None = None
    effect: Effect | None = None
    effects: list[Effect3] | None = None
    error_code: str | None = None
    event_id: str | None = None
    evidence_hash: list[int] | None = None
    execution_dispatch: ExecutionDispatch | None = None
    final_state: str | None = None
    finding_hash: list[int] | None = None
    finding_id: str | None = None
    first_event_time_unix_ms: int | None = None
    first_failure_at_unix_ms: int | None = None
    from_state: str | None = None
    generation: int | None = None
    grant_hash: list[int] | None = None
    grant_id: str | None = None
    group_binding: GroupBinding | None = None
    group_key_hash: list[int] | None = None
    guard_evidence_hash: list[int] | None = None
    header: Header
    health_kind: str | None = None
    last_event_time_unix_ms: int | None = None
    lineage_seed: str | None = None
    observation_hash: list[int] | None = None
    ordered_event_ids: list[str] | None = None
    ordered_evidence_digests: list[list[int]] | None = None
    ordered_source_receipt_ids: list[str] | None = None
    outcome: Outcome | None = None
    plan_created_at_unix_ms: int | None = None
    policy: Policy | None = None
    request_hash: list[int] | None = None
    request_id: str | None = None
    response: Response | None = None
    response_body_hash: list[int] | None = None
    response_generation: int | None = None
    rule_id: str | None = None
    rule_version_hash: list[int] | None = None
    scheduler_fencing_token: int | None = None
    scheduler_lease_owner_id: None = None
    severity: str | None = None
    source_label_hash: list[int] | None = None
    state: str | None = None
    to_state: str | None = None
    tripwire_kind: str | None = None
    watermark: Watermark | None = None


class ActiveDefenseBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: Body
    kind: str


class DispatchLaunch(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    native_launch: None
    worker_profile: None


class ProviderAttempt(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    attempt_id: str
    operation_id: str
    transport_id: str
    transport_key_epoch: int


class StoreFence(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    lease_id: str
    owner_epoch: int
    store_uuid: str


class RetainedDispatchCommit(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    committed_version: int
    coordinator_lease_epoch: int | None = None
    coordinator_lease_id: str | None = None
    dispatch_launch: DispatchLaunch | None = None
    provider_attempt: ProviderAttempt | None = None
    store_fence: StoreFence | None = None


class AdmissionOperation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    compensation_status: str | None = None
    coordinator_lease_epoch: int | None = None
    coordinator_lease_id: str | None = None
    operation_id: str
    projected_dispatch_state: str | None = None
    projected_operation_version: int | None = None
    projected_state: str | None = None
    request_binding_hash: str | None = None
    request_id: str | None = None
    request_namespace_digest: str | None = None
    retained_dispatch_commit: RetainedDispatchCommit | None = None
    schema_: str | None = Field(None, alias="schema")
    store_fence: StoreFence | None = None
    tool_outcome_id: str | None = None
    tool_outcome_version: int | None = None
    trusted_time_unix_ms: int | None = None


class Attribution(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    delegation_depth: int | None = None
    grant_index: int | None = None
    issuer_key: str | None = None
    subject_key: str | None = None


class Authority(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authority_id: str
    lease_epoch: int
    lease_id: str


class Authorize(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    budget_commit_index: int | None = None
    committed_cost_units_after: int
    event_id: str | None = None
    exposure_units: int | None = None


class InvocationCapture(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    budget_commit_index: int
    event_id: str | None = None
    invocation_count_after: int


class MediatedSpend(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    profile: str


class Terminal(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    budget_commit_index: int | None = None
    budget_commit_index_decimal: str | None = None
    budget_commit_index_omitted: bool | None = None
    committed_cost_units_after: int | None = None
    disposition: str
    event_id: str | None = None
    event_id_omitted: bool | None = None
    event_id_sha256: str | None = None
    exposure_units: int | None = None
    realized_spend_units: int | None = None
    realized_spend_units_decimal: str | None = None
    realized_spend_units_omitted: bool | None = None


class BudgetAuthority(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    admission_may_be_retained: bool | None = None
    admission_release_unconfirmed: bool | None = None
    authority: Authority | None = None
    authority_profile: str | None = None
    authorize: Authorize | None = None
    budget_term: str | None = None
    cleanup_attempt_event_id: str | None = None
    cleanup_attempt_event_id_available: bool | None = None
    cleanup_capability_id: str | None = None
    cleanup_custody: str | None = None
    cleanup_grant_index: int | None = None
    cleanup_hold_id: str | None = None
    cleanup_mutation_kind: str | None = None
    cleanup_retains_prior_hold: bool | None = None
    execution_nonce_id: str | None = None
    guarantee_level: str | None = None
    hold_id: str | None = None
    invocation_capture: InvocationCapture | None = None
    mediated_spend: MediatedSpend | None = None
    metering_profile: str | None = None
    pre_dispatch_cleanup_unconfirmed: bool | None = None
    terminal: Terminal | None = None


class CapabilityLeaseRef(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    expires_at_unix_ms: int
    issuer: str
    lease_id: str


class Digest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    alg: str
    value: str


class GovernanceReceiptRef(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    digest: Digest
    kernel_id: str
    receipt_id: str


class ServerAVerdict(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    policy_id: str
    policy_version: str
    verdict: str


class ServerBVerdict(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    policy_id: str
    policy_version: str
    verdict: str


class PolicyEvaluationSummary(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    joint_disposition: str
    server_a_verdict: ServerAVerdict
    server_b_verdict: ServerBVerdict


class TreatyBindingRef(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    action_class_id: str
    admission_report_sha256: str
    consistency_model: str
    continuation_sha256: str
    governance_refs: list[str]
    ladder_intersection_sha256: str
    lease_refs: list[str]
    lineage_bundle_sha256: str
    local_receipt_sha256: str
    outcome_sha256: str
    remote_receipt_sha256: str
    request_sha256: str
    signer_kernel_ids: list[str]
    treaty_id: str
    treaty_scope_sha256: str


class FederationTreatyDsse(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    capability_lease_ref: CapabilityLeaseRef
    consistency_anchor: str
    consistency_model: str
    cross_org_visibility: str
    governance_receipt_ref: GovernanceReceiptRef | None = None
    policy_evaluation_summary: PolicyEvaluationSummary
    treaty_binding_ref: TreatyBindingRef


class Reference(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    claimDigest: str
    episodeId: str
    operationId: str


class OperationOwnedReplay(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    bundle_sha256: str
    plan_sha256: str
    reference: Reference
    resources_sha256: str
    swarm_evidence_sha256: str
    treaty_evidence_sha256: str


class PostEffectFault(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    code: str
    observed_at: int | None = None
    original_receipt_id: str | None = None
    step: str


class PreDispatchCleanupFault(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    hold_ids: list[str]
    reason: str
    step: str


class VerifiedSwarmRequestBinding(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    capability_sha256: str
    evidence_refs_sha256: str
    graph_id: str
    scope_sha256: str
    task_id: str


class Route(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    bridge: str
    protocolTarget: str
    selectedRoute: str


class VerifiedSwarmRouteMetadata(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    route: Route


class ChioRuntime(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    accepted: bool | None = None
    admission_id: str | None = None
    destructive: bool | None = None
    evaluation_started_at: int | None = None
    failure_code: str | None = None
    federation_treaty_dsse: FederationTreatyDsse | None = None
    governance_receipt_id: str | None = None
    identity_disposition: str | None = None
    lease_id: str | None = None
    observe_only: bool | None = None
    operation_owned_replay: OperationOwnedReplay | None = None
    post_effect_fault: PostEffectFault | None = None
    pre_dispatch_cleanup_failed: bool | None = None
    pre_dispatch_cleanup_faults: list[PreDispatchCleanupFault] | None = None
    pre_dispatch_cleanup_reason: str | None = None
    reservation_release_failed: bool | None = None
    reservation_retained: bool | None = None
    reservations_retained_fail_closed: bool | None = None
    reserved_destructive_lease_id: str | None = None
    reserved_treaty_continuation_id: str | None = None
    retained_destructive_lease_id: str | None = None
    retained_treaty_continuation_id: str | None = None
    retryable_after_resume: bool | None = None
    step_index: int | None = None
    trust_bundle_sha256: str | None = None
    verification_context_sha256: str | None = None
    verified_swarm_request_binding: VerifiedSwarmRequestBinding | None = None
    verified_swarm_route_metadata: VerifiedSwarmRouteMetadata | None = None
    workflow_grant_id: str | None = None
    workflow_id: str | None = None


class DeliveryContract(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    expected_digest: str
    observed_digest: str
    result: str
    schema_: str = Field(..., alias="schema")


class ExecutionNonce(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    hold_disposition: str | None = None
    stage: str
    tool_dispatched: bool


class AdapterMetadata(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    adapter: str


class ReportedCost(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class Payment(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    adapter_metadata: AdapterMetadata | None = None
    authorization_id: str
    budget_exposure_units: int | None = None
    preauthorized_units: int
    pricing_failure: str | None = None
    rail: str | None = None
    rail_mode: str | None = None
    recorded_units: int
    reported_cost: ReportedCost | None = None
    transaction_id: str | None = None


class CostBreakdown(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    payment: Payment


class OracleEvidence(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authority: str
    base: str
    cache_age_seconds: int
    converted_cost_units: int
    feed_address: str
    grant_currency: str
    max_age_seconds: int
    original_cost_units: int
    original_currency: str
    quote: str
    rate_denominator: int
    rate_numerator: int
    schema_: str = Field(..., alias="schema")
    source: str
    updated_at: int


class Financial(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    attempted_cost: int | None = None
    authorization_id: str | None = None
    budget_remaining: int | None = None
    budget_total: int | None = None
    cost_breakdown: CostBreakdown | None = None
    cost_charged: int | str | None = None
    cost_charged_decimal: str | None = None
    cost_charged_omitted: bool | None = None
    currency: str | None = None
    delegation_depth: int | None = None
    grant_index: int | None = None
    oracle_evidence: OracleEvidence | None = None
    payment_attempt_reference: str | None = None
    payment_authorization_ambiguous: bool | int | str | None = None
    payment_authorization_error_code: str | None = None
    payment_authorization_retained: bool | None = None
    payment_reference: int | str | None = None
    payment_reference_omitted: bool | None = None
    payment_reference_sha256: str | None = None
    payment_release_confirmed: bool | None = None
    rail_status: str | None = None
    release_outcome: str | None = None
    root_budget_holder: str | None = None
    settlement_status: str | None = None
    units: int | None = None


class StatusProof(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    feed_id: str
    key_domain_nonce: int
    map_epoch: int
    non_inclusion_checked_at: int
    proof_sha256: str
    root_hash: str
    status_epoch_artifact_sha256: str


class FindingDelivery(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    accepted_bid_envelope_sha256: str
    authoritative_payment_operation_id: str
    digest_check: str
    finding_id: str
    listing_id: str
    media_type_check: str
    purchase_intent_id: str
    reservation_id: str
    schema_: str = Field(..., alias="schema")
    settlement_mode: str
    status_proof: StatusProof | None = None
    transform_profile: str
    venue_admission_envelope_sha256: str


class Approval2(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    approval_artifact_digest: str | None = None
    approved: bool
    approver_key: str
    token_id: str


class Autonomy(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    delegationBondId: str | None = None
    tier: str


class UpstreamProof(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    chainId: str
    delegatorSubject: str
    expiresAt: int
    issuedAt: int
    originSubject: str
    parentReceiptId: str
    parentRequestId: str
    signature: str
    signer: str
    subject: str


class CallChain(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    chainId: str
    delegatorSubject: str
    evidenceClass: str
    evidenceSources: list[str] | None = None
    originSubject: str
    parentReceiptId: str | None = None
    parentRequestId: str
    upstreamProof: UpstreamProof | None = None


class Commerce(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    seller: str
    settlement_destination_ref: str | None = None
    shared_payment_token_id: str


class ApprovedMax(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class HoldAmount(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class SettlementCap(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class AmountBounds(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    approved_max: ApprovedMax
    hold_amount: HoldAmount | None = None
    settlement_cap: SettlementCap


class Budget(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    budget_remaining: int
    budget_total: int
    cost_charged: int
    currency: str
    delegation_depth: int | None = None
    grant_index: int | None = None
    root_budget_holder: str | None = None


class LiabilityRefs(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    bond_id: str
    dispute_policy_ref: str
    policy_id: str


class Merchant(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    merchant_id: str
    merchant_of_record: str | None = None
    order_ref: str | None = None


class Metering(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    billing_unit: str
    max_billable_units: int
    meter_profile_hash: str
    provider: str


class Payee(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    beneficiary_id: str
    settlement_destination_ref: str


class Payer(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    custody_provider: str | None = None
    funding_source_ref: str
    obligor_ref: str | None = None
    party_id: str


class PricingBasis(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    quote_expiry: int
    quote_hash: str
    tariff_hash: str


class Rail(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    asset: str
    contract_or_account_ref: str | None = None
    facilitator: str | None = None
    kind: str
    network: str | None = None


class Settlement(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    settlement_status: str


class EconomicAuthorization(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    amount_bounds: AmountBounds | None = None
    budget: Budget
    credit_authority_digest: str | None = None
    economic_intent_digest: str | None = None
    economic_mode: str
    liability_refs: LiabilityRefs | None = None
    merchant: Merchant | None = None
    metering: Metering | None = None
    payee: Payee | None = None
    payee_binding_digest: str | None = None
    payer: Payer | None = None
    pre_action_authority_digest: str | None = None
    pricing_basis: PricingBasis | None = None
    rail: Rail | None = None
    settlement: Settlement | None = None
    version: str


class MaxAmount(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class QuotedCost(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class Quote(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    billingUnit: str
    expiresAt: int
    issuedAt: int
    provider: str
    quoteId: str
    quotedCost: QuotedCost
    quotedUnits: int


class UsageEvidence(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    evidenceId: str
    evidenceKind: str
    evidenceSha256: str
    observedUnits: int


class MeteredBilling(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    maxBilledUnits: int
    quote: Quote
    settlementMode: str
    usageEvidence: UsageEvidence | None = None


class RuntimeAssurance(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    evidenceSha256: str
    schema_: str = Field(..., alias="schema")
    tier: str
    verifier: str
    verifierFamily: str


class GovernedTransaction(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    approval: Approval2 | None = None
    autonomy: Autonomy | None = None
    call_chain: CallChain | None = None
    commerce: Commerce | None = None
    economic_authorization: EconomicAuthorization | None = None
    intent_hash: str | None = None
    intent_id: str | None = None
    max_amount: MaxAmount | None = None
    metered_billing: MeteredBilling | None = None
    purpose: str | None = None
    runtime_assurance: RuntimeAssurance | None = None
    server_id: str | None = None
    tool_name: str | None = None


class ReceiptContext(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authorization_capability_hash: str | None = None
    authorization_correlation_id: str | None = None
    authorization_operation: str | None = None
    authorization_parameter_hash: str | None = None
    authorization_receipt_id: str | None = None
    authorization_resource: str | None = None
    evaluation_id: str | None = None
    request_id: str | None = None
    request_namespace_digest: str | None = None
    session_id: str | None = None
    tool_call_id: str | None = None


class Route1(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    bridge: str
    protocolTarget: str
    selectedRoute: str | None = None


class Metadata(BaseModel):
    active_defense_body: ActiveDefenseBody | None = None
    active_defense_evidence_id: str | None = None
    admission_operation: AdmissionOperation | None = None
    attribution: Attribution | None = None
    budget_authority: BudgetAuthority | None = None
    chio_receipt_signing_nonce: str | None = None
    chio_runtime: ChioRuntime | None = None
    delivery_contract: DeliveryContract | None = None
    execution_nonce: ExecutionNonce | None = None
    financial: str | Financial | None = None
    finding_delivery: FindingDelivery | None = None
    governed_transaction: GovernedTransaction | None = None
    occurred_at_unix_ms: int | None = None
    receipt_context: ReceiptContext | None = None
    route: Route1 | None = None


class Body197(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    action: Action
    actor_chain: list[ActorChainItem] | None = None
    boundary_class: str
    capability_id: str
    content_hash: str
    decision: Decision | None = None
    evidence: list[EvidenceItem] | None = None
    metadata: (
        list[list[Any] | bool | int | float | dict[str, Any] | str | None]
        | Metadata
        | None
    ) = None
    observation_outcome: str | None = None
    policy_hash: str
    receipt_kind: str
    redaction_mode: str
    signer: str
    subject: str | None = None
    tenant_id: str | None = None
    timestamp: int
    tool_name: str
    tool_origin: str
    tool_server: str
    trust_level: str


class ChioReceiptV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: Body197
    id: str
