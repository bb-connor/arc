use super::*;
use crate::admission_operation::{
    AdmissionAttachment, AdmissionBeginResult, AdmissionCaptureError, AdmissionCommandResult,
    AdmissionIdentifier, AdmissionOperationCommand, AdmissionOperationError, AdmissionOperationId,
    AdmissionOperationState, AdmissionOperationStore, AdmissionOperationStoreError,
    AdmissionOperationV1, AdmissionProjectionCapabilities, AdmissionReplayClassification,
    AdmissionReplayKey, AdmissionTerminal, AdmissionTerminalProjection, AdmissionTerminalReplay,
    QualifiedAdmissionOperationStore, StoreMutationFence, UntrustedAdmissionRecoveryClaim,
};
use crate::approval::{
    compute_parameter_hash, resume_with_decision, ApprovalDecision, ApprovalOutcome,
    ApprovalRequest, ApprovalStore, ApprovalToken, InMemoryApprovalStore,
};
use crate::compliance_score::{compliance_score, ComplianceScoreConfig, ComplianceScoreInputs};
use crate::execution_nonce::{
    mint_execution_nonce, verify_execution_nonce, ExecutionNonceConfig, ExecutionNonceError,
    InMemoryExecutionNonceStore, NonceBinding,
};
use crate::operator_report::ComplianceReport;
use crate::receipt_store::{QualifiedAdmissionProjectionStore, ReceiptStore, ReceiptStoreError};
use crate::threshold_approval::ThresholdApprovalRequirementResolver;
use crate::tool_outcome::{
    validate_evaluation_store_successor, validate_terminal_store_pair, CanonicalInvocationBlobV1,
    CanonicalResolvedOutputBlobV1, PostReturnEvaluationRecordV1, QualifiedToolOutcomeStore,
    RawInvocationOutcomeV1, ToolOutcomeInsertResultV1, ToolOutcomeRecordV1, ToolOutcomeStore,
    ToolOutcomeStoreError,
};
use chio_core::capability::features::CapabilityNegotiation;
use chio_core::capability::governance::{
    GovernedTransactionIntentBody, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
    THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRequirement, ThresholdApproverIdentity,
};
use chio_core::capability::{
    attenuation::{
        compute_attenuation_witness, scope_hash, AttenuationProof, DelegationLink,
        DelegationLinkBody,
    },
    governance::{
        CallChainContinuationAudience, CallChainContinuationToken, CallChainContinuationTokenBody,
        GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
        GovernedAutonomyContext, GovernedAutonomyTier, GovernedCallChainContext,
        GovernedTransactionIntent, GovernedUpstreamCallChainProof,
        GovernedUpstreamCallChainProofBody, GOVERNED_CALL_CHAIN_CONTINUATION_CONTEXT_KEY,
        GOVERNED_CALL_CHAIN_UPSTREAM_PROOF_CONTEXT_KEY,
    },
    scope::{
        ChioScope, Constraint, MonetaryAmount, Operation, PromptGrant, ResourceGrant, ToolGrant,
    },
    token::{CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody},
};
use chio_core::credit::{
    CreditBondArtifact, CreditBondDisposition, CreditBondLifecycleState, CreditBondPrerequisites,
    CreditBondReport, CreditBondSupportBoundary, CreditScorecardBand, CreditScorecardConfidence,
    CreditScorecardSummary, ExposureLedgerQuery, ExposureLedgerSummary, SignedCreditBond,
    CREDIT_BOND_ARTIFACT_SCHEMA, CREDIT_BOND_REPORT_SCHEMA,
};
use chio_core::crypto::{Keypair, PublicKey};
use chio_core::receipt::checkpoint::KernelCheckpoint;
use chio_core::receipt::evidence::{
    CapabilitySnapshot, EvidenceChildReceiptScope, EvidenceExportQuery,
};
use chio_core::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    metadata::GuardEvidence,
};
use chio_core::session::{
    CompleteOperation, CompletionArgument, CompletionReference, CreateMessageOperation,
    GetPromptOperation, OperationContext, RequestId, SamplingMessage, SamplingTool,
    SamplingToolChoice, SessionAnchorReference, SessionAuthContext, SessionId, SessionOperation,
    ToolCallOperation,
};
use chio_core::{
    PromptArgument, PromptDefinition, PromptMessage, PromptResult, ReadResourceOperation,
    ResourceContent, ResourceDefinition, ResourceTemplateDefinition,
};
use chio_core_types::capability::scope::ModelSafetyTier;
use chio_core_types::session::{
    EnterpriseFederationMethod, EnterpriseIdentityContext, OAuthBearerFederatedClaims,
    OAuthBearerSessionAuthInput,
};
use chio_core_types::{PlanEvaluationRequest, PlanVerdict, PlannedToolCall, StepVerdictKind};
use chio_federation::{
    bilateral::BilateralCoSigningError, bilateral::BilateralCoSigningProtocol,
    bilateral::DsseCoSigningRequest, bilateral::DsseCoSigningResponse,
    bilateral::InProcessCoSigner, trust_establishment::FederationPeer,
    trust_establishment::KernelTrustExchange, trust_establishment::PeerHandshakeEnvelope,
};
use chio_kernel_core::evidence_verify::build_inclusion_proof;
use chio_link::{ExchangeRate, PriceOracle, PriceOracleError};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::sync::Arc as StdArc;
use std::sync::{mpsc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use proptest::prelude::*;

use crate::budget_store::{
    BudgetAuthorizeHoldDecision, BudgetAuthorizeHoldRequest,
    BudgetCancelCapturedBeforeDispatchRequest, BudgetCaptureInvocationRequest,
    BudgetCapturedBeforeDispatchCancellationDecision, BudgetInvocationCaptureDecision,
    BudgetMutationKind, BudgetReconcileHoldRequest, BudgetReleaseHoldRequest,
    BudgetReverseHoldRequest,
};

#[path = "tests/support.rs"]
mod support;
use support::{
    assert_content_addressed_receipt_id, make_capability, make_chain_bound_capability,
    make_chain_bound_delegation_link, make_config, make_direct_attenuated_capability,
    make_elicited_content, make_grant, make_kernel, make_keypair, make_operation_context,
    make_request, make_request_with_arguments, make_scope, make_signed_receipt,
    make_v2_delegated_child, session_capability_list, session_completion, session_prompt_get,
    session_prompt_list, session_resource_list, session_resource_read, session_root_list,
    session_tool_call, set_capability_trust_root_for_scope, tool_call_stream_output,
    tool_call_value_output, unique_receipt_db_path, AppendOnlyReceiptStore, DeadWriterReceiptStore,
    DecliningPaymentAdapter, DocsResourceProvider, EchoServer, ErroringReceiptStore,
    EventDrainServer, FailingCheckpointHydrationReceiptStore, FailingEventDrainServer,
    FailingRequestLineageReceiptStore, FailingSessionAnchorReceiptStore, IncompleteServer,
    MockNestedFlowClient, NestedFlowServer, PointLookupReceiptStore, PrepaidSettledPaymentAdapter,
    RecordingSessionAnchorReceiptStore, RejectingDeadWriterReceiptStore,
    RetentionCapableReceiptStore, SideEffectServer, SnapshotTrackingDeadWriterStore,
    SqliteReceiptStore, SqliteRevocationStore, StreamingServer, StubPaymentAdapter,
    V2DelegatedChildInput,
};
#[path = "tests/support_providers.rs"]
mod support_providers;
use support_providers::{ExamplePromptProvider, FilesystemResourceProvider};

#[path = "tests/support_delegation_plain.rs"]
mod support_delegation_plain;
use support_delegation_plain::make_chain_bound_plain_capability;

#[path = "tests/support_monetary.rs"]
mod support_monetary;
#[path = "tests/support_tool_approval.rs"]
mod support_tool_approval;
use support::budget_store_impls::{
    delegate_authority_fenced_budget_methods, reject_authority_fenced_budget_methods,
};
use support_monetary::{
    attach_governed_call_chain_continuation_token, attach_governed_upstream_call_chain_proof,
    make_attestation_trust_policy, make_attested_attestation_trust_policy, make_credit_bond,
    make_dpop_kernel_and_cap, make_dpop_proof, make_governed_acp_intent,
    make_governed_acp_monetary_grant, make_governed_approval_token, make_governed_autonomy_context,
    make_governed_call_chain_context, make_governed_call_chain_continuation_token,
    make_governed_intent, make_governed_monetary_grant, make_governed_upstream_call_chain_proof,
    make_invocation_limited_grant, make_metered_billing_context, make_monetary_config,
    make_monetary_grant, make_runtime_attestation, make_sibling_sum_invocation_fixture,
    make_sibling_sum_monetary_fixture, make_trusted_azure_runtime_attestation,
    make_trusted_google_runtime_attestation, make_trusted_nitro_runtime_attestation,
    spawn_bound_acp_test_server, with_minimum_autonomy_tier, with_minimum_runtime_assurance,
    CountingMonetaryServer, CreditBondFixture, FailingMonetaryServer, GovernedAcpIntentFixture,
    GovernedCallChainContinuationTokenFixture, MonetaryCostServer, PendingMonetaryServer,
    ReverseFailingBudgetStore, SiblingSumInvocationFixture, SiblingSumMonetaryFixture,
    StaticPriceOracle, TrackingPaymentAdapter, UnmeasuredCostServer,
};
use support_tool_approval::bind_test_tool_approval;
#[path = "tests/capability_liveness.rs"]
mod capability_liveness;
#[path = "tests/capability_validation.rs"]
mod capability_validation;
#[path = "tests/decision_model_witness.rs"]
mod decision_model_witness;
#[path = "tests/guard_pipeline.rs"]
mod guard_pipeline;
#[path = "tests/hot_path_deadlines.rs"]
mod hot_path_deadlines;
#[path = "tests/settlement_rotation.rs"]
mod settlement_rotation;
#[path = "tests/settlement_routing.rs"]
mod settlement_routing;
use hot_path_deadlines::HangingToolServer;
#[path = "tests/approval_flow.rs"]
mod approval_flow;
#[path = "tests/approval_reservation_cleanup.rs"]
mod approval_reservation_cleanup;
#[path = "tests/budget.rs"]
mod budget;
#[path = "tests/budget_cross_currency.rs"]
mod budget_cross_currency;
#[path = "tests/budget_governed_assurance.rs"]
mod budget_governed_assurance;
#[path = "tests/budget_governed_call_chain.rs"]
mod budget_governed_call_chain;
#[path = "tests/budget_governed_fallback.rs"]
mod budget_governed_fallback;
#[path = "tests/budget_parent_expiry.rs"]
mod budget_parent_expiry;
#[path = "tests/constraint_variants.rs"]
mod constraint_variants;
#[path = "tests/continuation_session_anchor.rs"]
mod continuation_session_anchor;
#[path = "tests/emergency.rs"]
mod emergency;
#[path = "tests/inbound_authority.rs"]
mod inbound_authority;
#[path = "tests/plan_evaluation.rs"]
mod plan_evaluation;
#[path = "tests/receipts.rs"]
mod receipts;
#[path = "tests/reserved_session_metadata.rs"]
mod reserved_session_metadata;
#[path = "tests/security_dispatch.rs"]
mod security_dispatch;
#[path = "tests/session.rs"]
mod session;
#[path = "tests/session_sampling_elicitation.rs"]
mod session_sampling_elicitation;
#[path = "tests/session_security_context.rs"]
mod session_security_context;
use approval_flow::{hitl_make_request, hitl_sign_token, CoreKeypair, FixedThresholdRequirement};
#[path = "tests/approval_deadlines.rs"]
mod approval_deadlines;
#[path = "tests/boot_receipts.rs"]
mod boot_receipts;
#[path = "tests/execution_nonce_support.rs"]
mod execution_nonce_support;
#[path = "tests/session_reports.rs"]
mod session_reports;

#[path = "tests/protocol_refusal.rs"]
mod protocol_refusal;
#[path = "tests/threshold_issuance.rs"]
mod threshold_issuance;
#[path = "tests/threshold_verifiers.rs"]
mod threshold_verifiers;
use execution_nonce_support::{binding_for_request, kernel_with_nonce, mint_nonce_for_request};
#[path = "tests/execution_nonce.rs"]
mod execution_nonce;
use execution_nonce::{install_strict_nonce_store, reserve_request, StampFailingBudgetStore};
#[path = "tests/dispatch_credentials.rs"]
mod dispatch_credentials;
#[path = "tests/execution_nonce_transient_settle.rs"]
mod execution_nonce_transient_settle;
#[path = "tests/nonce_admission.rs"]
mod nonce_admission;
use dispatch_credentials::{
    post_dispatch_approval_commit_fixture, request_with_recording_execution_nonce_store,
    request_with_replayed_approval, CountingDispatchServer, PostDispatchApprovalCommitFailure,
};
#[path = "tests/budget_cleanup_custody.rs"]
mod budget_cleanup_custody;
#[path = "tests/compliance_score.rs"]
mod compliance_score;
#[path = "tests/immediate_dispatch_revalidation.rs"]
mod immediate_dispatch_revalidation;
#[path = "tests/multi_tenant_receipt.rs"]
mod multi_tenant_receipt;
#[path = "tests/nested_url_side_effects.rs"]
mod nested_url_side_effects;
#[path = "tests/payment_ambiguity.rs"]
mod payment_ambiguity;
#[path = "tests/payment_outcomes.rs"]
mod payment_outcomes;
#[path = "tests/post_payment_revalidation.rs"]
mod post_payment_revalidation;
#[path = "tests/prepared_dispatch_credentials.rs"]
mod prepared_dispatch_credentials;
#[path = "tests/prepay_custody.rs"]
mod prepay_custody;
#[path = "tests/session_nonce_binding.rs"]
mod session_nonce_binding;
use multi_tenant_receipt::oauth_auth_with_enterprise_tenant;
#[path = "tests/federation_cosign.rs"]
mod federation_cosign;
#[path = "tests/memory_provenance.rs"]
mod memory_provenance;
#[path = "tests/receipt_identity.rs"]
mod receipt_identity;
#[path = "tests/receipt_scope_isolation.rs"]
mod receipt_scope_isolation;
use federation_cosign::{handshake_and_pin, CountingRejectingCosigner, FailingAppendReceiptStore};
#[path = "tests/dpop_required_authority.rs"]
mod dpop_required_authority;
#[path = "tests/durable_admission.rs"]
mod durable_admission;
#[path = "tests/revocation_durability.rs"]
mod revocation_durability;
pub(super) use durable_admission::durable_admission_fixture;
use durable_admission::TestAdmissionOperationStore;
#[path = "tests/durable_admission_url_elicitation_support.rs"]
mod durable_admission_url_elicitation_support;
use durable_admission_url_elicitation_support::{
    assert_durable_url_elicitation, DurableUrlElicitationServer,
};
#[path = "tests/chio_runtime.rs"]
mod chio_runtime;
use chio_runtime::{
    authorize_fabricated_drop_hold, make_fabricated_drop_charge, AllowingRuntimeAdmissionHook,
    CancellationAfterSideEffectServer, FailingAfterSideEffectServer,
    FailingReleaseRuntimeAdmissionHook, IncompleteAfterSideEffectServer, NoopNestedFlowClient,
    ToolNotRegisteredDispatchServer, UrlElicitationBeforeSideEffectServer,
};
#[path = "tests/invocation_context.rs"]
mod invocation_context;
#[path = "tests/swarm_required.rs"]
mod swarm_required;
use invocation_context::CallerContextProbe;
#[path = "tests/chio_runtime_url_elicitation.rs"]
mod chio_runtime_url_elicitation;
#[path = "tests/drop_guard_proptest.rs"]
mod drop_guard_proptest;
#[path = "tests/formal_closure.rs"]
mod formal_closure;
#[path = "tests/invocation_dispatch.rs"]
mod invocation_dispatch;
#[path = "tests/post_effect_receipts.rs"]
mod post_effect_receipts;

#[path = "tests/automatic_active_response_fence.rs"]
mod automatic_active_response_fence;
#[path = "tests/sim_payment.rs"]
mod sim_payment;
use sim_payment::{make_mustprepay_intent, make_no_ceiling_mustprepay_grant};

#[path = "tests/financial_accounting.rs"]
mod financial_accounting;

#[path = "../../tests/support/treaty_dsse.rs"]
mod treaty_dsse;
use treaty_dsse::TreatyDsseAdmissionHook;

#[path = "tests/receipt_publication.rs"]
mod receipt_publication;

#[path = "tests/receipt_namespace.rs"]
mod receipt_namespace;

#[path = "tests/evidence_recovery.rs"]
mod evidence_recovery;
#[path = "tests/obligation_capacity.rs"]
mod obligation_capacity;

#[path = "key_resolver/tests.rs"]
mod key_resolver_tests;
