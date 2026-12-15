//! The predicate DAG guard: load-time refusals, verdict projection, the
//! receipt witness and the D12 work-metering stages.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use chio_core::canonical::canonical_json_bytes;
use chio_core::capability::attenuation::scope_hash;
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core::crypto::{sha256_hex, AuthorityRole, KeySet, Keypair, PublicKey, RoleSigner};
use chio_core::receipt::lineage::SignedExportEnvelope;
use chio_core::receipt::metadata::{
    DecisionModelEvaluation, DecisionModelFallbackReason, DecisionModelOutcome,
    DECISION_MODEL_WITNESS_METADATA_KEY,
};
use chio_fixed::Q16_16;
use chio_guards::{
    AtomPredicate, DecisionModelBinding, DecisionModelLoadError, ExactPredicateSource,
    ExactPredicateSourceError, JsonKind, PredicateDagGuard, ScoreError, ScoreSource, Scores,
};
use chio_kernel::{
    AuthorityProfile, ChioKernel, Guard, GuardContext, GuardDecision, KernelAuthorities,
    KernelAuthoritiesSpec, KernelConfig, KernelError, ToolCallRequest, ToolServerConnection,
    Verdict,
};
use chio_predicate_dag::{RulePolarity, ATOM_WORDS, MAX_ATOMS};
use chio_security_types::clock::FixedClock;
use chio_security_types::work::{VerificationBudget, WorkBudgetError};
use chio_weights::{
    verify_signed_model_card_at, ModelCard, StringSet, TrustedModelCardKeys, VerifiedModelCard,
    WeightsError,
};
use chrono::{DateTime, TimeZone, Utc};

const DENY_EVIDENCE: &str = "action=deny; reason=decision-model";
const ONE: i32 = 1 << 16;

/// A `chio.decision-model.v1` artifact of single-atom rules: rule `i` fires
/// on atom `atoms[i].0` with polarity `atoms[i].1`. Every atom is exact:
/// `tau_neg = tau_pos = 1.0`.
fn artifact(atom_count: u16, rules: &[(u16, RulePolarity)]) -> Vec<u8> {
    let mut ops: Vec<(u8, u8, u16, u64)> = Vec::new();
    for (id, (atom, polarity)) in rules.iter().enumerate() {
        ops.push((1, u8::try_from(atom / 64).unwrap(), 0, 1u64 << (atom % 64)));
        ops.push((5, 0, 0, 0));
        let code = match polarity {
            RulePolarity::Deny => 0,
            RulePolarity::Hold => 1,
            RulePolarity::Advisory => 2,
        };
        ops.push((6, code, u16::try_from(id).unwrap(), 0));
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"CDM1");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&atom_count.to_le_bytes());
    out.extend_from_slice(&u16::try_from(rules.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&u32::try_from(ops.len()).unwrap().to_le_bytes());
    for _ in 0..atom_count {
        out.extend_from_slice(&ONE.to_le_bytes());
        out.extend_from_slice(&ONE.to_le_bytes());
    }
    for (code, word, arg, mask) in ops {
        out.push(code);
        out.push(word);
        out.extend_from_slice(&arg.to_le_bytes());
        out.extend_from_slice(&mask.to_le_bytes());
    }
    out
}

// Publisher configuration is independent of the card and its issuer text.
// The key is generated once per test process, never derived from a fixed
// seed, so every call names the same publisher.
fn publisher() -> Keypair {
    static PUBLISHER: OnceLock<Keypair> = OnceLock::new();
    PUBLISHER.get_or_init(Keypair::generate).clone()
}

fn trusted_publishers() -> TrustedModelCardKeys {
    TrustedModelCardKeys::new([publisher().public_key()]).unwrap()
}

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 7, 1, 0, 0, 0).unwrap()
}

fn signed_card(artifact: &[u8], banned_tools: &[&str]) -> SignedExportEnvelope<ModelCard> {
    let card = ModelCard::new(
        sha256_hex(artifact),
        StringSet::new(["tool:*"]),
        StringSet::new(banned_tools.iter().copied()),
        "synthetic",
        "https://example.com/issuer",
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
    )
    .unwrap();
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(publisher()));
    SignedExportEnvelope::sign(card, &signer).unwrap()
}

fn card_for(artifact: &[u8], banned_tools: &[&str]) -> VerifiedModelCard {
    let trusted = trusted_publishers();
    let bytes = canonical_json_bytes(&signed_card(artifact, banned_tools)).unwrap();
    let card = verify_signed_model_card_at(&bytes, &trusted, fixed_now()).unwrap();
    assert_eq!(*card.signer(), publisher().public_key().id());
    card
}

fn binding() -> DecisionModelBinding {
    DecisionModelBinding {
        requested_scopes: StringSet::new(["tool:*"]),
        requested_tools: StringSet::new(["write_file"]),
    }
}

/// Atom 0: the call carries a `path` argument. Atom 1: the tool is
/// `delete_file`.
fn exact_source() -> Box<dyn ScoreSource> {
    Box::new(
        ExactPredicateSource::new(vec![
            AtomPredicate::ArgumentPresent("path".into()),
            AtomPredicate::ToolName("delete_file".into()),
        ])
        .unwrap(),
    )
}

struct FixedScores(Result<Scores, ScoreError>, usize);

impl ScoreSource for FixedScores {
    fn provided_atoms(&self) -> [u64; ATOM_WORDS] {
        let mut words = [0u64; ATOM_WORDS];
        for atom in 0..self.1 {
            words[atom / 64] |= 1 << (atom % 64);
        }
        words
    }
    fn scores(&self, _ctx: &GuardContext<'_>) -> Result<Scores, ScoreError> {
        self.0.clone()
    }
}

fn scores(values: &[i32], attested: &[bool]) -> Scores {
    let mut words = [0u64; ATOM_WORDS];
    for (atom, set) in attested.iter().enumerate() {
        if *set {
            words[atom / 64] |= 1 << (atom % 64);
        }
    }
    Scores {
        scores: values.iter().map(|v| Q16_16::from_bits(*v)).collect(),
        attested: words,
    }
}

fn tool_request(
    tool: &str,
    args: serde_json::Value,
    capability: CapabilityToken,
    agent_id: String,
) -> ToolCallRequest {
    ToolCallRequest {
        request_id: "req-dag".to_string(),
        capability,
        tool_name: tool.to_string(),
        server_id: "srv".to_string(),
        agent_id,
        arguments: args,
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    }
}

fn request(tool: &str, args: serde_json::Value) -> (ToolCallRequest, ChioScope, String, String) {
    let issuer = Arc::new(Keypair::generate());
    let issuer_pin = issuer.public_key();
    let subject = Keypair::generate().public_key().id();
    let scope = ChioScope::default();
    let now = u64::try_from(fixed_now().timestamp()).unwrap();
    let body = CapabilityTokenBody {
        id: "cap-dag".to_string(),
        issuer: issuer_pin.id(),
        subject,
        scope: scope.clone(),
        issued_at: now,
        expires_at: now + 300,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let signer = RoleSigner::new(AuthorityRole::Capability, issuer);
    let capability = CapabilityToken::sign(body, &signer).unwrap();
    assert!(capability.verify_signature_at(&issuer_pin, now).unwrap());
    let request = tool_request(tool, args, capability, subject.to_hex());
    (request, scope, subject.to_hex(), "srv".to_string())
}

fn decide(guard: &PredicateDagGuard, tool: &str, args: serde_json::Value) -> GuardDecision {
    let (request, scope, agent, server) = request(tool, args);
    let mut ctx = GuardContext::new(&request, &scope);
    ctx.agent_id = &agent;
    ctx.server_id = &server;
    guard.evaluate(&ctx).unwrap()
}

fn decide_with_budget(guard: &PredicateDagGuard, budget: &mut VerificationBudget) -> GuardDecision {
    let (request, scope, agent, server) = request("write_file", serde_json::json!({}));
    let mut ctx = GuardContext::new(&request, &scope);
    ctx.agent_id = &agent;
    ctx.server_id = &server;
    guard.evaluate_with_budget(&ctx, budget).unwrap()
}

fn load(
    artifact: &[u8],
    source: Box<dyn ScoreSource>,
    work_cap: u32,
) -> Result<PredicateDagGuard, DecisionModelLoadError> {
    PredicateDagGuard::load(
        &card_for(artifact, &[]),
        artifact,
        source,
        &binding(),
        work_cap,
        &trusted_publishers(),
        fixed_now(),
    )
}

fn deny_on_path() -> Vec<u8> {
    artifact(2, &[(0, RulePolarity::Deny)])
}

#[test]
fn allow_carries_a_validated_witness_bound_to_the_card_and_artifact() {
    let bytes = deny_on_path();
    let card = card_for(&bytes, &[]);
    let guard = PredicateDagGuard::load(
        &card,
        &bytes,
        exact_source(),
        &binding(),
        1_000,
        &trusted_publishers(),
        fixed_now(),
    )
    .unwrap();
    let decision = decide(&guard, "write_file", serde_json::json!({"content": "x"}));
    assert_eq!(decision.verdict, Verdict::Allow);
    assert!(decision.evidence.is_empty());
    let witness = decision.witness.expect("allow carries a witness");
    witness.validate_for_artifact(guard.op_count()).unwrap();
    assert_eq!(witness.outcome, DecisionModelOutcome::Allow);
    assert_eq!(witness.evaluation, DecisionModelEvaluation::Evaluated);
    assert_eq!(witness.artifact_digest, sha256_hex(&bytes));
    let mut preimage = b"chio.weights.model-card.body-digest.v1\0".to_vec();
    preimage.extend_from_slice(&canonical_json_bytes(card.card()).unwrap());
    assert_eq!(witness.model_card_digest, sha256_hex(&preimage));
    assert_eq!(witness.model_card_digest, card.body_digest());
    assert_eq!(witness.work_ops, guard.op_count());
}

#[test]
fn a_fired_deny_rule_denies_with_the_fixed_evidence_and_no_rule_id() {
    let guard = load(&deny_on_path(), exact_source(), 1_000).unwrap();
    let decision = decide(&guard, "write_file", serde_json::json!({"path": "/etc"}));
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(decision.evidence.len(), 1);
    assert_eq!(decision.evidence[0].guard_name, "predicate-dag");
    assert!(!decision.evidence[0].verdict);
    assert_eq!(decision.evidence[0].details.as_deref(), Some(DENY_EVIDENCE));
    let witness = decision.witness.unwrap();
    assert_eq!(witness.outcome, DecisionModelOutcome::Deny);
    assert_eq!(witness.evaluation, DecisionModelEvaluation::Evaluated);
    assert_eq!(witness.fallback_reason, None);
}

#[test]
fn a_fired_hold_rule_is_pending_approval() {
    let guard = load(
        &artifact(2, &[(1, RulePolarity::Hold)]),
        exact_source(),
        1_000,
    )
    .unwrap();
    let decision = decide(&guard, "delete_file", serde_json::json!({}));
    assert_eq!(decision.verdict, Verdict::PendingApproval);
    assert_eq!(
        decision.witness.unwrap().outcome,
        DecisionModelOutcome::Hold
    );
}

#[test]
fn an_unattested_atom_under_a_deny_rule_is_pending_approval() {
    let bytes = deny_on_path();
    let source = Box::new(FixedScores(Ok(scores(&[ONE, 0], &[false, true])), 2));
    let guard = load(&bytes, source, 1_000).unwrap();
    let decision = decide(&guard, "write_file", serde_json::json!({}));
    assert_eq!(decision.verdict, Verdict::PendingApproval);
    let witness = decision.witness.unwrap();
    assert_eq!(witness.outcome, DecisionModelOutcome::Hold);
    assert_eq!(witness.evaluation, DecisionModelEvaluation::Evaluated);
}

#[test]
fn equal_public_tuples_give_identical_witnesses_and_evidence_whatever_the_arguments() {
    let guard = load(&deny_on_path(), exact_source(), 1_000).unwrap();
    let a = decide(&guard, "write_file", serde_json::json!({"path": "/a"}));
    let b = decide(
        &guard,
        "write_file",
        serde_json::json!({"path": "/b", "mode": 7}),
    );
    assert_eq!(
        serde_json::to_vec(&a.witness).unwrap(),
        serde_json::to_vec(&b.witness).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&a.evidence).unwrap(),
        serde_json::to_vec(&b.evidence).unwrap()
    );
}

fn load_card(
    card: &VerifiedModelCard,
    bytes: &[u8],
    trusted: &TrustedModelCardKeys,
    now: DateTime<Utc>,
) -> Result<PredicateDagGuard, DecisionModelLoadError> {
    PredicateDagGuard::load(card, bytes, exact_source(), &binding(), 1_000, trusted, now)
}

#[test]
fn load_refuses_a_card_bound_to_other_weights() {
    let bytes = deny_on_path();
    let card = card_for(b"other weights", &[]);
    let refused = load_card(&card, &bytes, &trusted_publishers(), fixed_now());
    assert!(matches!(
        refused,
        Err(DecisionModelLoadError::Binding(
            WeightsError::CardMismatch { .. }
        ))
    ));
}

#[test]
fn load_refuses_a_card_banning_a_requested_tool() {
    let bytes = deny_on_path();
    let card = card_for(&bytes, &["write_file"]);
    let refused = load_card(&card, &bytes, &trusted_publishers(), fixed_now());
    assert!(matches!(
        refused,
        Err(DecisionModelLoadError::Binding(
            WeightsError::ToolBanned { .. }
        ))
    ));
}

#[test]
fn load_refuses_a_scope_outside_the_verified_card() {
    let bytes = deny_on_path();
    let card = card_for(&bytes, &[]);
    let request = DecisionModelBinding {
        requested_scopes: StringSet::new(["other"]),
        ..binding()
    };
    let refused = PredicateDagGuard::load(
        &card,
        &bytes,
        exact_source(),
        &request,
        1_000,
        &trusted_publishers(),
        fixed_now(),
    );
    assert!(matches!(
        refused,
        Err(DecisionModelLoadError::Binding(
            WeightsError::ScopeNotSubset { .. }
        ))
    ));
}

#[test]
fn a_changed_card_body_is_refused_before_guard_load() {
    let trusted = trusted_publishers();
    let mut envelope = signed_card(&deny_on_path(), &[]);
    let original = canonical_json_bytes(&envelope).unwrap();
    verify_signed_model_card_at(&original, &trusted, fixed_now()).unwrap();
    envelope.body.training_data_class = "Synthetic".into();
    let changed = canonical_json_bytes(&envelope).unwrap();
    assert_eq!(original.len(), changed.len());
    let changed_bytes = original
        .iter()
        .zip(&changed)
        .filter(|(a, b)| a != b)
        .count();
    assert_eq!(changed_bytes, 1);
    assert!(matches!(
        verify_signed_model_card_at(&changed, &trusted, fixed_now()),
        Err(WeightsError::SignatureRejected)
    ));
}

#[test]
fn load_rechecks_a_cached_card_against_current_publisher_policy() {
    let bytes = deny_on_path();
    let card = card_for(&bytes, &[]);
    let rotated = TrustedModelCardKeys::new([Keypair::generate().public_key()]).unwrap();
    assert!(matches!(
        load_card(&card, &bytes, &rotated, fixed_now()),
        Err(DecisionModelLoadError::Binding(
            WeightsError::SignerUntrusted
        ))
    ));
    assert!(load_card(&card, &bytes, &trusted_publishers(), fixed_now()).is_ok());
}

#[test]
fn load_rechecks_a_cached_card_against_the_authority_clock() {
    let bytes = deny_on_path();
    let card = card_for(&bytes, &[]);
    let trusted = trusted_publishers();
    let before_issue = Utc.with_ymd_and_hms(2025, 12, 31, 23, 59, 59).unwrap();
    let expiry = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
    assert!(matches!(
        load_card(&card, &bytes, &trusted, before_issue),
        Err(DecisionModelLoadError::Binding(WeightsError::NotYetValid))
    ));
    assert!(matches!(
        load_card(&card, &bytes, &trusted, expiry),
        Err(DecisionModelLoadError::Binding(
            WeightsError::Expired { .. }
        ))
    ));
}

#[test]
fn load_refuses_an_atom_the_source_does_not_provide() {
    let bytes = artifact(3, &[(2, RulePolarity::Deny)]);
    let refused = load(&bytes, exact_source(), 1_000);
    assert!(matches!(
        refused,
        Err(DecisionModelLoadError::UnprovidedAtom { atom: 2 })
    ));
}

#[test]
fn load_refuses_a_source_that_scores_atoms_the_artifact_lacks() {
    let bytes = artifact(1, &[(0, RulePolarity::Deny)]);
    assert!(matches!(
        load(&bytes, exact_source(), 1_000),
        Err(DecisionModelLoadError::SourceCoverage { atoms: 1 })
    ));
}

#[test]
fn load_refuses_a_malformed_artifact() {
    let mut bytes = deny_on_path();
    bytes[0] = b'X';
    assert!(matches!(
        load(&bytes, exact_source(), 1_000),
        Err(DecisionModelLoadError::Artifact(_))
    ));
}

#[test]
fn load_refuses_a_work_cap_below_the_schedule() {
    let bytes = deny_on_path();
    let ops = load(&bytes, exact_source(), 1_000).unwrap().op_count();
    assert!(matches!(
        load(&bytes, exact_source(), ops - 1),
        Err(DecisionModelLoadError::WorkCapBelowSchedule { cap, ops: o }) if cap == ops - 1 && o == ops
    ));
    assert!(load(&bytes, exact_source(), ops).is_ok());
}

#[test]
fn a_score_source_error_denies_with_a_scorer_error_fallback_and_charges_nothing() {
    let source = Box::new(FixedScores(Err(ScoreError::Unavailable), 2));
    let guard = load(&deny_on_path(), source, 1_000).unwrap();
    let mut budget = VerificationBudget::new(10, 1_000).unwrap();
    let decision = decide_with_budget(&guard, &mut budget);
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(decision.evidence[0].details.as_deref(), Some(DENY_EVIDENCE));
    let witness = decision.witness.unwrap();
    witness.validate().unwrap();
    assert_eq!(witness.outcome, DecisionModelOutcome::Deny);
    assert_eq!(witness.evaluation, DecisionModelEvaluation::Fallback);
    assert_eq!(
        witness.fallback_reason,
        Some(DecisionModelFallbackReason::ScorerError)
    );
    assert_eq!(witness.work_ops, 0);
    assert_eq!(budget.remaining(), 10);
}

#[test]
fn a_budget_one_below_the_schedule_falls_back_and_exhausts_the_meter() {
    let source = Box::new(FixedScores(Ok(scores(&[0, 0], &[true, true])), 2));
    let guard = load(&deny_on_path(), source, 1_000).unwrap();
    let n = guard.op_count();
    let mut budget = VerificationBudget::new(n - 1, 1_000).unwrap();
    let decision = decide_with_budget(&guard, &mut budget);
    assert_eq!(decision.verdict, Verdict::Deny);
    let witness = decision.witness.unwrap();
    assert_eq!(
        witness.fallback_reason,
        Some(DecisionModelFallbackReason::WorkExhausted)
    );
    assert_eq!(witness.work_ops, 0);
    assert_eq!(budget.remaining(), 0);
    assert_eq!(budget.charge(0), Err(WorkBudgetError::Exhausted));
}

#[test]
fn a_budget_equal_to_the_schedule_evaluates_and_leaves_zero() {
    let source = Box::new(FixedScores(Ok(scores(&[0, 0], &[true, true])), 2));
    let guard = load(&deny_on_path(), source, 1_000).unwrap();
    let n = guard.op_count();
    let mut budget = VerificationBudget::new(n, 1_000).unwrap();
    let decision = decide_with_budget(&guard, &mut budget);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.witness.unwrap().work_ops, n);
    assert_eq!(budget.remaining(), 0);
}

#[test]
fn a_budget_above_the_schedule_is_charged_exactly_once() {
    let source = Box::new(FixedScores(Ok(scores(&[0, 0], &[true, true])), 2));
    let guard = load(&deny_on_path(), source, 1_000).unwrap();
    let n = guard.op_count();
    let mut budget = VerificationBudget::new(n + 1, 1_000).unwrap();
    let decision = decide_with_budget(&guard, &mut budget);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(budget.remaining(), 1);
}

#[test]
fn exact_predicates_read_argument_types_without_copying_values() {
    let bytes = artifact(2, &[(0, RulePolarity::Deny)]);
    let source = Box::new(
        ExactPredicateSource::new(vec![
            AtomPredicate::ArgumentKind {
                key: "path".into(),
                kind: JsonKind::String,
            },
            AtomPredicate::ServerId("srv".into()),
        ])
        .unwrap(),
    );
    let guard = load(&bytes, source, 1_000).unwrap();
    assert_eq!(
        decide(&guard, "write_file", serde_json::json!({"path": "/x"})).verdict,
        Verdict::Deny
    );
    assert_eq!(
        decide(&guard, "write_file", serde_json::json!({"path": 3})).verdict,
        Verdict::Allow
    );
}

#[test]
fn a_scorer_failure_is_a_deny_decision_not_a_guard_error() {
    let source = Box::new(FixedScores(Err(ScoreError::Unavailable), 2));
    let guard = load(&deny_on_path(), source, 1_000).unwrap();
    let (request, scope, agent, server) = request("write_file", serde_json::json!({}));
    let mut ctx = GuardContext::new(&request, &scope);
    ctx.agent_id = &agent;
    ctx.server_id = &server;
    let result: Result<GuardDecision, KernelError> = guard.evaluate(&ctx);
    assert!(matches!(result, Ok(ref decision) if decision.verdict == Verdict::Deny));
}

struct EchoServer;

#[async_trait::async_trait]
impl ToolServerConnection for EchoServer {
    fn server_id(&self) -> &str {
        "srv"
    }
    fn tool_names(&self) -> Vec<String> {
        vec!["*".to_string()]
    }
    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn chio_kernel::NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        Ok(serde_json::json!({ "tool": tool_name, "echo": arguments }))
    }
}

fn kernel_with(guard: PredicateDagGuard) -> (ChioKernel, PublicKey) {
    let receipt = Arc::new(Keypair::generate());
    let receipt_pin = receipt.public_key();
    let issuer = Arc::new(Keypair::generate());
    let issuer_id = issuer.public_key().id();
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, receipt),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, Arc::new(Keypair::generate())),
            capability: RoleSigner::new(AuthorityRole::Capability, issuer),
            checkpoint: Some(RoleSigner::new(
                AuthorityRole::Checkpoint,
                Arc::new(Keypair::generate()),
            )),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )
    .unwrap();
    let root = scope_hash(&kernel_scope()).unwrap();
    let config = KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: BTreeMap::new(),
        capability_issuers: KeySet::default(),
        capability_trust_roots: BTreeMap::from([(issuer_id, root)]),
        max_delegation_depth: 5,
        policy_hash: sha256_hex(b"test-policy"),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: chio_kernel::DEFAULT_CHECKPOINT_BATCH_SIZE,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    };
    let clock = FixedClock::new(u64::try_from(fixed_now().timestamp()).unwrap());
    let mut kernel = ChioKernel::new_with_clock(config, Arc::new(clock)).unwrap();
    kernel.register_tool_server(Box::new(EchoServer));
    kernel.add_guard(Box::new(guard));
    (kernel, receipt_pin)
}

fn kernel_scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv".to_string(),
            tool_name: "*".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

async fn dispatch(args: serde_json::Value) -> (chio_kernel::ToolCallResponse, PublicKey) {
    let (kernel, receipt_pin) = kernel_with(load(&deny_on_path(), exact_source(), 1_000).unwrap());
    let agent = Keypair::generate().public_key();
    let capability = kernel
        .issue_capability(&agent, kernel_scope(), 300)
        .unwrap();
    let request = tool_request("write_file", args, capability, agent.id().to_hex());
    let response = kernel.evaluate_tool_call(&request).await.unwrap();
    (response, receipt_pin)
}

#[tokio::test]
async fn an_allow_receipt_signs_the_guard_witness() {
    let args = serde_json::json!({"content": "x"});
    let expected = decide(
        &load(&deny_on_path(), exact_source(), 1_000).unwrap(),
        "write_file",
        args.clone(),
    )
    .witness
    .unwrap();
    let (response, kernel_key) = dispatch(args).await;
    assert_eq!(response.verdict, Verdict::Allow);
    assert!(response.receipt.verify_signature(&kernel_key).unwrap());
    let metadata = response.receipt.metadata.unwrap();
    assert_eq!(
        metadata[DECISION_MODEL_WITNESS_METADATA_KEY],
        serde_json::to_value(&expected).unwrap()
    );
}

#[tokio::test]
async fn a_deny_receipt_signs_the_guard_witness_and_only_the_fixed_evidence() {
    let (response, kernel_key) = dispatch(serde_json::json!({"path": "/etc"})).await;
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.receipt.verify_signature(&kernel_key).unwrap());
    let dag_evidence: Vec<_> = response
        .receipt
        .evidence
        .iter()
        .filter(|evidence| evidence.guard_name == "predicate-dag")
        .collect();
    assert_eq!(dag_evidence.len(), 1);
    assert_eq!(dag_evidence[0].details.as_deref(), Some(DENY_EVIDENCE));
    let metadata = response.receipt.metadata.unwrap();
    let witness = &metadata[DECISION_MODEL_WITNESS_METADATA_KEY];
    assert_eq!(witness["outcome"], "deny");
    assert_eq!(witness["evaluation"], "evaluated");
}

/// The schedule storage holds about 1 MiB of ops. Loading must never stage
/// it on the stack, so a load on a thread far smaller than the storage
/// succeeds in an unoptimized build.
#[test]
fn load_never_stages_the_schedule_storage_on_the_stack() {
    // Isolate the loader from the stack requirements of publisher signing.
    let bytes = deny_on_path();
    let card = card_for(&bytes, &[]);
    let trusted = trusted_publishers();
    let loaded = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || load_card(&card, &bytes, &trusted, fixed_now()).is_ok())
        .unwrap()
        .join()
        .unwrap();
    assert!(loaded);
}

fn argument_predicates(count: usize) -> Vec<AtomPredicate> {
    (0..count)
        .map(|index| AtomPredicate::ArgumentPresent(format!("key-{index}")))
        .collect()
}

#[test]
fn an_exact_source_with_more_predicates_than_max_atoms_is_refused() {
    let refused = ExactPredicateSource::new(argument_predicates(MAX_ATOMS + 1));
    assert!(matches!(
        refused,
        Err(ExactPredicateSourceError::TooManyPredicates { count, max })
            if count == MAX_ATOMS + 1 && max == MAX_ATOMS
    ));
}

#[test]
fn an_exact_source_with_max_atoms_predicates_loads_and_evaluates() {
    let atoms = u16::try_from(MAX_ATOMS).unwrap();
    let bytes = artifact(atoms, &[(0, RulePolarity::Deny)]);
    let source = Box::new(ExactPredicateSource::new(argument_predicates(MAX_ATOMS)).unwrap());
    let guard = load(&bytes, source, 100_000).unwrap();
    assert_eq!(
        decide(&guard, "write_file", serde_json::json!({})).verdict,
        Verdict::Allow
    );
    assert_eq!(
        decide(&guard, "write_file", serde_json::json!({"key-0": 1})).verdict,
        Verdict::Deny
    );
}

#[test]
fn an_exact_source_with_more_predicates_than_the_artifact_atoms_is_refused_at_load() {
    let source = Box::new(ExactPredicateSource::new(argument_predicates(3)).unwrap());
    assert!(matches!(
        load(&deny_on_path(), source, 1_000),
        Err(DecisionModelLoadError::SourceCoverage { atoms: 2 })
    ));
}
