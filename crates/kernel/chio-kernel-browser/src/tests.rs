use super::*;
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use chio_core_types::{
    capability::{
        attenuation::{
            compute_attenuation_witness, delegate, scope_hash, AttenuationProof, DelegationLink,
            DelegationLinkBody, DelegationParent, ScopeHash,
        },
        features::{
            CapabilityNegotiation, AGGREGATE_INVOCATION_BUDGET, CUMULATIVE_APPROVAL_BUDGET,
        },
        scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody},
    },
    crypto::{sha256_hex, AuthorityRole, KeyId, KeySet, Keypair, PublicKey},
    delegation_receipt::ScopeAttenuation,
    receipt::{body::ChioReceipt, decision::ToolCallAction},
};
use chio_kernel_core::FixedClock;
use core::sync::atomic::{AtomicUsize, Ordering};
use serde_json::{json, Value};

#[path = "../tests/support/proof.rs"]
mod proof;
use proof::{authority, role, sign_subject_proof};

const ISSUED_AT: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = ISSUED_AT + 100_000;
const NOW: u64 = ISSUED_AT + 2;
const NONCE: &str = "browser-test-nonce-001";
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn store_id() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    format!(
        "a83b7806-2326-42b0-947f-{:012x}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn config(issuer: &Keypair, store: &str) -> Value {
    json!({
        "capability_issuers": [issuer.public_key().to_text()],
        "proof_replay_authority": authority(store)
    })
}

fn configured(config: &Value) -> Result<PortableKernelCore, BindingError> {
    let settings = KernelConfigJson::decode(&config.to_string()).map_err(kernel::config_error)?;
    PortableKernelCore::with_clock(settings, Arc::new(FixedClock::new(NOW)))
}

fn request() -> ToolCallRequestJson {
    ToolCallRequestJson {
        request_id: "req-1".into(),
        tool_name: "echo".into(),
        server_id: "srv-a".into(),
        arguments: json!({"msg":"hello"}),
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
    }
}

fn policy(delegable: bool) -> ChioScope {
    let mut operations = vec![Operation::Invoke];
    if delegable {
        operations.push(Operation::Delegate);
    }
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".into(),
            tool_name: "echo".into(),
            operations,
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn body(id: &str, subject: &Keypair, issuer: &Keypair) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: id.into(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope: policy(false),
        issued_at: ISSUED_AT,
        expires_at: EXPIRES_AT,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    }
}

struct Case {
    issuer: Keypair,
    subject: Keypair,
    store: String,
    kernel: PortableKernelCore,
}

impl Case {
    fn new() -> Self {
        Self::with_capacity(64)
    }

    fn with_capacity(capacity: usize) -> Self {
        let issuer = Keypair::generate();
        let store = store_id();
        let mut settings = config(&issuer, &store);
        settings["proof_nonce_capacity"] = json!(capacity);
        Self {
            issuer,
            subject: Keypair::generate(),
            store,
            kernel: configured(&settings).unwrap(),
        }
    }

    fn issue(&self, issuer: &Keypair) -> CapabilityToken {
        CapabilityToken::sign(
            body("cap-1", &self.subject, issuer),
            &role(issuer, AuthorityRole::Capability),
        )
        .unwrap()
    }

    fn proof(&self, token: &CapabilityToken, key: &Keypair, store: &str, nonce: &str) -> String {
        // The proof must postdate the instance start, within the policy's clock skew.
        sign_subject_proof(key, authority(store), &token.id, &request(), nonce, NOW + 1).unwrap()
    }

    fn evaluation(&self, token: CapabilityToken, pin: &ChioScope) -> EvaluateRequestJson {
        EvaluateRequestJson {
            request: request(),
            subject_key: Some(self.subject.public_key().to_text()),
            caller_proof: Some(self.proof(&token, &self.subject, &self.store, NONCE)),
            capability: token,
            session_filesystem_roots: None,
            peer_capabilities: None,
            direct_root_capability: None,
            capability_trust_roots: self.roots(pin),
            parent_budget_snapshots: vec![],
        }
    }

    fn roots(&self, pin: &ChioScope) -> BTreeMap<KeyId, ScopeHash> {
        BTreeMap::from([(self.issuer.public_key().id(), scope_hash(pin).unwrap())])
    }

    fn input(&self) -> EvaluateRequestJson {
        self.evaluation(self.issue(&self.issuer), &policy(false))
    }

    fn delegated(&self, oversubscribed: bool) -> EvaluateRequestJson {
        let parent = Keypair::generate();
        let mut child = body("cap-child", &self.subject, &self.issuer);
        child.scope = policy(true);
        child.delegation_chain.push(
            DelegationLink::sign(
                DelegationLinkBody {
                    capability_id: "cap-parent".into(),
                    delegator: parent.public_key().id(),
                    delegatee: child.subject,
                    attenuations: vec![],
                    timestamp: ISSUED_AT,
                    scope_hash: scope_hash(&policy(true)).unwrap(),
                    aggregate_budget: None,
                    cumulative_approval: None,
                },
                &role(&parent, AuthorityRole::Subject),
            )
            .unwrap(),
        );
        let token = CapabilityToken::sign_with_keys(
            child,
            KeySet::from_untrusted_keys([parent.public_key()]).unwrap(),
            &role(&self.issuer, AuthorityRole::Capability),
        )
        .unwrap();
        let mut input = self.evaluation(token, &policy(true));
        let mut snapshot = parent_budget_snapshot("cap-parent");
        if oversubscribed {
            snapshot.admitted_children.push(AdmittedChildBudgetJson {
                child_token_id: "sibling".into(),
                share_bps: 1,
            });
        }
        input.parent_budget_snapshots.push(snapshot);
        input
    }
}

fn parent_budget_snapshot(id: &str) -> ParentBudgetSnapshotJson {
    ParentBudgetSnapshotJson {
        parent_token_id: id.into(),
        parent_share_bps: 10_000,
        admitted_children: vec![],
    }
}

fn context(input: &EvaluateRequestJson) -> VerifyCapabilityRequestJson {
    VerifyCapabilityRequestJson {
        token: input.capability.clone(),
        peer_capabilities: input.peer_capabilities.clone(),
        direct_root_capability: input.direct_root_capability.clone(),
        capability_trust_roots: input.capability_trust_roots.clone(),
        parent_budget_snapshots: input.parent_budget_snapshots.clone(),
    }
}

fn assert_pending(verdict: &EvaluationVerdictJson) {
    assert_eq!(verdict.verdict, "pending_approval");
    assert_eq!(verdict.capability_verdict, "allow");
    assert!(!verdict.authorized);
    assert_eq!(verdict.authorization_basis, "capability_only");
    assert!(!verdict.guards_evaluated);
    assert!(verdict
        .reason
        .as_deref()
        .unwrap()
        .contains("mediated prevent receipt"));
    assert_eq!(verdict.matched_grant_index, Some(0));
}

#[test]
fn evaluate_pure_allow_path() {
    let c = Case::new();
    let verdict = c.kernel.evaluate(c.input()).unwrap();
    assert_pending(&verdict);
    assert_eq!(
        verdict.subject_key_id,
        Some(c.subject.public_key().id().to_hex())
    );
    assert_eq!(
        verdict.issuer_key_id,
        Some(c.issuer.public_key().id().to_hex())
    );
    assert_eq!(verdict.capability_id.as_deref(), Some("cap-1"));
}

#[test]
fn evaluate_pure_rejects_unsupported_authorization_extensions() {
    let c = Case::new();
    let mut input = c.input();
    input.caller_proof = None;
    input.request.supplemental_authorization = Some(json!({"signed_extension":"opaque"}));
    assert_eq!(
        c.kernel.evaluate(input).unwrap_err().code,
        "unsupported_authorization_extension"
    );
}

#[test]
fn browser_rejects_unnegotiated_approval_set_proposal_and_governed_intent() {
    let c = Case::new();
    let input = c.input();
    assert_pending(&c.kernel.evaluate(input.clone()).unwrap());
    for field in [
        "approval_tokens",
        "threshold_approval_proposal",
        "governed_intent",
        "approval_token",
        "supplemental_authorization",
    ] {
        let mut value = json!(input);
        value["request"][field] = if field == "approval_tokens" {
            json!([{"artifact":"one"}, {"artifact":"two"}])
        } else {
            json!({"artifact":field})
        };
        let changed = serde_json::from_value(value).unwrap();
        assert_eq!(
            c.kernel.evaluate(changed).unwrap_err().code,
            "unsupported_authorization_extension",
            "{field}"
        );
    }
}

#[test]
fn evaluate_pure_deny_on_expired_capability() {
    let c = Case::new();
    let mut expired = body("cap-1", &c.subject, &c.issuer);
    expired.expires_at = NOW;
    let mut input = c.input();
    input.capability =
        CapabilityToken::sign(expired, &role(&c.issuer, AuthorityRole::Capability)).unwrap();
    let verdict = c.kernel.evaluate(input).unwrap();
    assert_eq!(verdict.verdict, "deny");
    assert!(verdict.reason.unwrap().contains("expired"));
    assert!(verdict.capability_id.is_none());
}

#[test]
fn evaluate_pure_v2_without_trust_root_fails_closed() {
    let c = Case::new();
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: body("cap-v2", &c.subject, &c.issuer),
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: witness(&policy(false), &policy(false)),
            budget_share_bps: None,
        },
        &role(&c.issuer, AuthorityRole::Capability),
    )
    .unwrap();
    let mut input = c.evaluation(token, &policy(false));
    input.capability_trust_roots.clear();
    let verdict = c.kernel.evaluate(input).unwrap();
    assert_eq!(verdict.verdict, "deny");
    assert!(verdict.reason.unwrap().contains("trust-root"));
}

#[test]
fn evaluate_pure_allows_delegated_token_with_parent_budget_snapshot() {
    let c = Case::new();
    let verdict = c.kernel.evaluate(c.delegated(false)).unwrap();
    assert_pending(&verdict);
    assert_eq!(verdict.capability_id.as_deref(), Some("cap-child"));
}

#[test]
fn evaluate_pure_rejects_oversubscribed_delegated_sibling() {
    let c = Case::new();
    let verdict = c.kernel.evaluate(c.delegated(true)).unwrap();
    assert_eq!(verdict.verdict, "deny");
    assert!(verdict.reason.unwrap().contains("budget split rejected"));
}

#[test]
fn verify_capability_pure_untrusted() {
    let c = Case::new();
    let err = c
        .kernel
        .verify_capability(&c.issue(&Keypair::generate()))
        .unwrap_err();
    assert_eq!(err.code, "capability_verification_failed");
    assert!(err.message.contains("not in the trusted set"));
}

#[test]
fn verify_capability_pure_allows_delegated_token_with_parent_budget_snapshot() {
    let c = Case::new();
    let verified = c
        .kernel
        .verify_capability_with_context(context(&c.delegated(false)))
        .unwrap();
    assert_eq!(verified.id, "cap-child");
}

#[test]
fn verify_capability_pure_rejects_oversubscribed_delegated_sibling() {
    let c = Case::new();
    let err = c
        .kernel
        .verify_capability_with_context(context(&c.delegated(true)))
        .unwrap_err();
    assert_eq!(err.code, "capability_verification_failed");
    assert!(err.message.contains("sibling-sum budget split"));
}

fn witness(parent: &ChioScope, child: &ChioScope) -> AttenuationProof {
    AttenuationProof {
        parent_scope_hash: scope_hash(parent).unwrap(),
        child_scope_hash: scope_hash(child).unwrap(),
        normalized_subset_proof: compute_attenuation_witness(parent, child).unwrap(),
    }
}

fn cumulative_constraint(
    units: u64,
    binding: Option<
        chio_core_types::capability::cumulative_approval::CumulativeApprovalRootBinding,
    >,
) -> Constraint {
    Constraint::RequireCumulativeApprovalAbove {
        threshold: MonetaryAmount {
            units,
            currency: "USD".into(),
        },
        approval_budget_id: "budget-1".into(),
        approval_budget_epoch: 1,
        cumulative_approval_root_binding: binding.map(Box::new),
    }
}

/// Construct both families under the same issuer and explicit root policy.
fn exercise_family(cumulative: bool) -> TestResult {
    let c = Case::new();
    let delegator = Keypair::generate();
    let signer = role(&c.issuer, AuthorityRole::Capability);
    let mut authorized = policy(true);
    let mut parent_body = body("root", &delegator, &c.issuer);
    parent_body.scope = authorized.clone();
    if cumulative {
        parent_body.scope.grants[0]
            .constraints
            .push(cumulative_constraint(100, None));
    }
    let issue_root = |input| {
        if cumulative {
            CapabilityToken::sign_cumulative_approval_family_root(input, &signer)
        } else {
            CapabilityToken::sign_aggregate_family_root(input, 4, &signer)
        }
    };
    let root = issue_root(parent_body.clone())?;
    parent_body.id = "wrong-root".into();
    parent_body.subject = Keypair::generate().public_key().id();
    let wrong = issue_root(parent_body)?;
    let mut child = body("child", &c.subject, &c.issuer);
    child.issued_at = ISSUED_AT + 1;
    if cumulative {
        // The local issuer produces the signed binding before the parent is presented.
        let binding = root.scope.grants[0].constraints[0]
            .cumulative_approval_root_binding()
            .cloned()
            .unwrap();
        authorized.grants[0]
            .constraints
            .push(cumulative_constraint(100, Some(binding.clone())));
        child.scope.grants[0]
            .constraints
            .push(cumulative_constraint(80, Some(binding)));
    } else {
        child.aggregate_invocation_budget = root.aggregate_invocation_budget.clone();
    }
    let issuer_key = c.issuer.public_key();
    let trusted_scope_hash = scope_hash(&authorized)?;
    let parent = DelegationParent {
        token: &root,
        issuer_key: &issuer_key,
        trusted_scope_hash: &trusted_scope_hash,
    };
    let receipt = delegate(
        parent,
        &child.scope,
        &role(&delegator, AuthorityRole::Subject),
        &c.subject.public_key(),
        ScopeAttenuation::empty(),
        child.issued_at,
        [7; 16],
    )?;
    child.delegation_chain = receipt.complete_chain();
    let keys = KeySet::from_untrusted_keys([delegator.public_key()])?;
    let token = if cumulative {
        CapabilityToken::sign_cumulative_descendant(child, keys, parent, &signer)?
    } else {
        let attenuation_proof = witness(&authorized, &child.scope);
        CapabilityToken::sign_attenuated_with_keys(
            CapabilityTokenAttenuationBody {
                body: child,
                caveats: vec![],
                scope_attenuations: vec![],
                attenuation_proof,
                budget_share_bps: None,
            },
            keys,
            &signer,
        )?
    };
    let mut input = c.evaluation(token, &authorized);
    let mut peer = CapabilityNegotiation::v1_default();
    let (feature, unsupported) = if cumulative {
        (
            CUMULATIVE_APPROVAL_BUDGET,
            "cumulative approval enforcement",
        )
    } else {
        (
            AGGREGATE_INVOCATION_BUDGET,
            "aggregate invocation enforcement",
        )
    };
    peer.features.insert(feature.into(), true);
    input.peer_capabilities = Some(peer);
    input
        .parent_budget_snapshots
        .push(parent_budget_snapshot(&root.id));
    for (evidence, expected) in [
        (None, "direct-root"),
        (
            Some(wrong),
            "does not originate from the authenticated root",
        ),
    ] {
        input.direct_root_capability = evidence;
        let error = c
            .kernel
            .verify_capability_with_context(context(&input))
            .unwrap_err();
        assert_eq!(error.code, "capability_verification_failed");
        assert!(error.message.contains(expected), "{}", error.message);
        let verdict = c.kernel.evaluate(input.clone()).unwrap();
        assert_eq!(verdict.verdict, "deny");
        assert!(verdict.reason.unwrap().contains(expected));
    }
    input.direct_root_capability = Some(root);
    let verified = c
        .kernel
        .verify_capability_with_context(context(&input))
        .unwrap();
    assert_eq!(verified.id, "child");
    let verdict = c.kernel.evaluate(input).unwrap();
    assert_eq!(verdict.verdict, "deny");
    assert!(verdict.reason.unwrap().contains(unsupported));
    Ok(())
}

#[test]
fn negotiated_aggregate_family_requires_matching_root_and_evaluation_denies() -> TestResult {
    exercise_family(false)
}

#[test]
fn negotiated_cumulative_family_requires_matching_root_in_verify_and_evaluate() -> TestResult {
    exercise_family(true)
}
#[path = "../tests/support/invalid.rs"]
mod invalid;

fn decode(
    value: &Value,
) -> Result<EvaluateRequestJson, chio_core_types::canonical::UntrustedJsonError> {
    evaluate_input::decode_evaluate_request(&value.to_string(), MAX_JSON_INPUT_BYTES)
}

#[test]
fn evaluate_without_subject_proof_is_refused() {
    let c = Case::new();
    let input = c.input();
    for missing in ["subject_key", "caller_proof"] {
        let mut value = json!(input);
        value.as_object_mut().unwrap().remove(missing);
        assert_eq!(
            c.kernel.evaluate(decode(&value).unwrap()).unwrap_err().code,
            "subject_proof_required"
        );
    }
    assert_pending(&c.kernel.evaluate(input).unwrap());
}

#[test]
fn subject_proof_under_another_key_is_refused() {
    let c = Case::new();
    let input = c.input();
    let other = Keypair::generate();
    let mut wrong_id = input.clone();
    wrong_id.caller_proof = Some(c.proof(&input.capability, &other, &c.store, NONCE));
    let error = c.kernel.evaluate(wrong_id).unwrap_err();
    assert_eq!(error.code, "subject_proof_refused");
    assert!(error.message.contains("SignerNotSubject"));

    let mut wrong_signer = input.clone();
    wrong_signer.caller_proof = Some(
        proof::sign_for_subject(
            &other,
            c.subject.public_key().id(),
            authority(&c.store),
            &input.capability.id,
            &input.request,
            NONCE,
            NOW + 1,
        )
        .unwrap(),
    );
    let error = c.kernel.evaluate(wrong_signer).unwrap_err();
    assert_eq!(error.code, "subject_proof_refused");
    assert!(error.message.contains("Signature"));
    assert_pending(&c.kernel.evaluate(input).unwrap());
}

#[test]
fn replayed_subject_proof_is_refused() {
    let c = Case::new();
    let input = c.input();
    assert_pending(&c.kernel.evaluate(input.clone()).unwrap());
    let error = c.kernel.evaluate(input).unwrap_err();
    assert_eq!(error.code, "subject_proof_refused");
    assert!(error.message.contains("Replayed"));
}

#[test]
fn subject_proof_for_another_request_is_refused() {
    let c = Case::new();
    let input = c.input();
    for field in ["tool_name", "server_id", "arguments"] {
        let mut value = json!(input);
        value["request"][field] = json!("different");
        let error = c.kernel.evaluate(decode(&value).unwrap()).unwrap_err();
        assert_eq!(error.code, "subject_proof_refused");
        assert!(error.message.contains("Binding"));
    }
    assert_pending(&c.kernel.evaluate(input).unwrap());
}

#[test]
fn subject_proof_for_another_replay_authority_is_refused() {
    let c = Case::new();
    let mut input = c.input();
    input.caller_proof = Some(c.proof(&input.capability, &c.subject, &store_id(), NONCE));
    let error = c.kernel.evaluate(input).unwrap_err();
    assert_eq!(error.code, "subject_proof_refused");
    assert!(error.message.contains("Binding"));
}

#[test]
fn subject_proof_for_an_untrusted_capability_burns_no_nonce() {
    let c = Case::new();
    let input = c.input();
    let mut untrusted = input.clone();
    untrusted.capability = c.issue(&Keypair::generate());
    let verdict = c.kernel.evaluate(untrusted).unwrap();
    assert_eq!(verdict.verdict, "deny");
    assert!(verdict.reason.unwrap().contains("not a trusted CA"));
    let mut bad_scope = input.clone();
    bad_scope.capability_trust_roots = c.roots(&policy(true));
    assert_eq!(c.kernel.evaluate(bad_scope).unwrap().verdict, "deny");
    assert_pending(&c.kernel.evaluate(input).unwrap());
}

#[test]
fn full_proof_store_fails_closed() {
    let c = Case::with_capacity(1);
    let first = c.input();
    assert_pending(&c.kernel.evaluate(first.clone()).unwrap());
    let mut other = first.clone();
    other.caller_proof = Some(c.proof(
        &other.capability,
        &c.subject,
        &c.store,
        "browser-test-nonce-002",
    ));
    assert_eq!(
        c.kernel.evaluate(other).unwrap_err().code,
        "proof_store_unavailable"
    );
    assert!(c
        .kernel
        .evaluate(first)
        .unwrap_err()
        .message
        .contains("Replayed"));
}

#[test]
fn request_naming_agent_id_is_refused() {
    let c = Case::new();
    let mut value = json!(c.input());
    value["request"][invalid::CALLER_ID] = json!(c.subject.public_key().id());
    assert!(matches!(
        decode(&value),
        Err(chio_core_types::canonical::UntrustedJsonError::Decode(_))
    ));
}

#[test]
fn malformed_pk1_across_the_binding_is_refused_without_panicking() {
    let c = Case::new();
    let input = c.input();
    for malformed in invalid::malformed_keys(&c.subject.public_key().to_text()) {
        for role in ["capability_issuers", "receipt_signers"] {
            let mut value = config(&c.issuer, &store_id());
            value[role] = json!([malformed]);
            assert_eq!(configured(&value).err().unwrap().code, "invalid_key");
        }
        let mut changed = input.clone();
        changed.subject_key = Some(malformed);
        assert_eq!(c.kernel.evaluate(changed).unwrap_err().code, "invalid_key");
    }
}

#[test]
fn malformed_caller_proof_across_the_binding_is_refused_without_panicking() {
    let c = Case::new();
    let input = c.input();
    for text in ["==", "{}", "_", "e30"] {
        let mut changed = input.clone();
        changed.caller_proof = Some(text.into());
        let error = c.kernel.evaluate(changed).unwrap_err();
        assert_eq!(error.code, "subject_proof_refused");
        assert!(error.message.contains("Malformed"));
    }
}

#[test]
fn empty_capability_issuer_set_is_refused_at_construction() {
    let issuer = Keypair::generate();
    let mut value = config(&issuer, &store_id());
    value["capability_issuers"] = json!([]);
    assert_eq!(configured(&value).err().unwrap().code, "invalid_config");
    let mut value = config(&issuer, &store_id());
    value["receipt_signers"] = value["capability_issuers"].clone();
    assert_eq!(configured(&value).err().unwrap().code, "invalid_config");
}

#[test]
fn stale_trusted_issuers_member_is_refused() {
    let c = Case::new();
    let input = c.input();
    for old in ["trusted_issuers", "trusted_issuers_hex"] {
        let mut config = config(&c.issuer, &store_id());
        config[old] = json!([]);
        assert_eq!(configured(&config).err().unwrap().code, "invalid_config");
        let mut value = json!(input);
        value[old] = json!([]);
        assert!(matches!(
            decode(&value),
            Err(chio_core_types::canonical::UntrustedJsonError::Decode(_))
        ));
    }
}

#[test]
fn exported_api_has_no_clock_parameter() {
    let _: fn(KernelConfigJson) -> Result<PortableKernelCore, BindingError> =
        PortableKernelCore::new;
    let _: fn(
        &PortableKernelCore,
        EvaluateRequestJson,
    ) -> Result<EvaluationVerdictJson, BindingError> = PortableKernelCore::evaluate;
    let c = Case::new();
    let input = c.input();
    for field in ["clock_override_unix_secs", "now_secs"] {
        let mut value = json!(input);
        value[field] = json!(NOW);
        assert!(matches!(
            decode(&value),
            Err(chio_core_types::canonical::UntrustedJsonError::Decode(_))
        ));
        let mut verify = json!(context(&input));
        verify[field] = json!(NOW);
        assert!(
            serde_json::from_value::<VerifyCapabilityRequestJson>(verify)
                .unwrap_err()
                .is_data()
        );
    }
}

#[test]
fn only_json_objects_are_accepted_for_browser_records() {
    let c = Case::new();
    let input = c.input();
    let signing = signing_request();
    assert!(serde_json::from_value::<SignReceiptRequestJson>(json!([
        signing.body,
        signing.canonical_content
    ]))
    .unwrap_err()
    .is_data());
    let mut value = json!(input);
    value["request"] = json!(["req-1", "echo", "srv-a", {}]);
    assert!(matches!(
        decode(&value),
        Err(chio_core_types::canonical::UntrustedJsonError::Decode(_))
    ));
    for (key, positional) in [
        ("peer_capabilities", json!([])),
        ("parent_budget_snapshots", json!([["parent", 1000, []]])),
        (
            "parent_budget_snapshots",
            json!([{"parent_token_id":"parent","parent_share_bps":1000,"admitted_children":[["child",100]]}]),
        ),
    ] {
        let mut changed = json!(input);
        changed[key] = positional;
        assert!(matches!(
            decode(&changed),
            Err(chio_core_types::canonical::UntrustedJsonError::Decode(_))
        ));
    }
    assert!(serde_json::from_value::<EvaluateRequestJson>(json!([
        input.request,
        input.capability
    ]))
    .unwrap_err()
    .is_data());
    assert!(
        serde_json::from_value::<VerifyCapabilityRequestJson>(json!([input.capability]))
            .unwrap_err()
            .is_data()
    );
}

#[test]
fn second_kernel_with_the_same_replay_store_is_refused() {
    let settings = config(&Keypair::generate(), &store_id());
    let first = configured(&settings).unwrap();
    assert_eq!(
        configured(&settings).err().unwrap().code,
        "replay_store_in_use"
    );
    drop(first);
    drop(configured(&settings).unwrap());
}

#[test]
fn capability_issuer_listed_only_as_receipt_signer_is_untrusted() {
    let c = Case::new();
    let mut settings = config(&Keypair::generate(), &store_id());
    settings["receipt_signers"] = json!([c.issuer.public_key().to_text()]);
    let other = configured(&settings).unwrap();
    let verdict = other.evaluate(c.input()).unwrap();
    assert_eq!(verdict.verdict, "deny");
    assert!(verdict.reason.unwrap().contains("not a trusted CA"));
}

#[test]
fn outputs_carry_key_ids_only() {
    let c = Case::new();
    let input = c.input();
    let verified = c
        .kernel
        .verify_capability_with_context(context(&input))
        .unwrap();
    let verdict = c.kernel.evaluate(input).unwrap();
    for output in [json!(verified), json!(verdict)] {
        assert_eq!(
            output["subject_key_id"],
            c.subject.public_key().id().to_hex()
        );
        assert_eq!(output["issuer_key_id"], c.issuer.public_key().id().to_hex());
        assert!(!output.to_string().contains("pk1."));
    }
}
#[path = "../tests/support/receipt.rs"]
mod receipt;
use pure::{sign_json, SigningPath};
use receipt::{signable_body, CONTENT};

fn signing_request() -> SignReceiptRequestJson {
    SignReceiptRequestJson {
        body: signable_body().unwrap(),
        canonical_content: Some(CONTENT.to_vec()),
    }
}

fn signed_receipt(seed: u8) -> ChioReceipt {
    sign_receipt_pure(signing_request(), &mut [seed; 32]).unwrap()
}

fn receipt_kernel(pinned: &PublicKey) -> PortableKernelCore {
    let mut settings = config(&Keypair::generate(), &store_id());
    settings["receipt_signers"] = json!([pinned.to_text()]);
    configured(&settings).unwrap()
}

#[test]
fn sign_receipt_pure_round_trip() {
    let signer = Keypair::from_seed(&[1; 32]).public_key();
    let receipt = signed_receipt(1);
    assert_eq!(receipt.signer, signer.id());
    assert_eq!(receipt.subject, None);
    assert!(receipt.verify_signature(&signer).unwrap());
}

#[test]
fn sign_receipt_pure_refuses_without_canonical_content() {
    let mut input = signing_request();
    input.canonical_content = None;
    let error = sign_receipt_pure(input, &mut [9; 32]).unwrap_err();
    assert_eq!(error.code, "canonical_content_required");
}

#[test]
fn sign_receipt_relaying_trusted_body_pure_relays_without_preimage() {
    let mut input = signing_request();
    input.canonical_content = None;
    let receipt = sign_receipt_relaying_trusted_body_pure(input, &mut [7; 32]).unwrap();
    assert!(receipt
        .verify_signature(&Keypair::from_seed(&[7; 32]).public_key())
        .unwrap());
}

#[test]
fn sign_receipt_pure_recomputes_content_hash_when_preimage_present() {
    let receipt = signed_receipt(3);
    assert_eq!(receipt.content_hash, sha256_hex(CONTENT));
    assert!(receipt
        .verify_signature(&Keypair::from_seed(&[3; 32]).public_key())
        .unwrap());
}

#[test]
fn sign_receipt_pure_refuses_render_a_sign_b() {
    let mut input = signing_request();
    input.body.content_hash = sha256_hex(b"different");
    let mut seed = [5; 32];
    let error = sign_receipt_pure(input, &mut seed).unwrap_err();
    assert_eq!(error.code, "receipt_signing_failed");
    assert!(error.message.contains("WYSIWYS refused"));
    assert_eq!(seed, [0; 32]);
}

#[test]
fn sign_receipt_pure_refuses_zero_seed() {
    assert_eq!(
        sign_receipt_pure(signing_request(), &mut [0; 32])
            .unwrap_err()
            .code,
        "weak_entropy"
    );
}

#[test]
fn all_zero_seed_is_refused() {
    assert_eq!(
        sign_receipt_relaying_trusted_body_pure(signing_request(), &mut [0; 32])
            .unwrap_err()
            .code,
        "weak_entropy"
    );
}

#[test]
fn signing_seed_is_zeroized_on_every_path() {
    let valid = serde_json::to_string(&signing_request()).unwrap();
    let mut claimed = signing_request();
    claimed.body.subject = Some(Keypair::generate().public_key().id());
    let claimed = serde_json::to_string(&claimed).unwrap();
    for path in [SigningPath::Public, SigningPath::Relay] {
        for (text, mut seed, error) in [
            (valid.as_str(), vec![7; 32], None),
            (valid.as_str(), vec![0; 32], Some("weak_entropy")),
            (valid.as_str(), vec![7; 31], Some("invalid_seed_length")),
            (valid.as_str(), vec![7; 33], Some("invalid_seed_length")),
            ("{", vec![7; 32], Some("invalid_json_input")),
            (claimed.as_str(), vec![7; 32], Some("admission_mismatch")),
        ] {
            let result = sign_json(text, &mut seed, path);
            assert!(seed.iter().all(|byte| *byte == 0));
            assert_eq!(result.as_ref().err().map(|e| e.code.as_str()), error);
        }
    }
}

#[test]
fn seed_errors_do_not_echo_the_seed() {
    let mut seed = [171; 31];
    let err = sign_receipt_pure(signing_request(), &mut seed).unwrap_err();
    assert_eq!(err.code, "invalid_seed_length");
    assert!(!err.message.contains("171"));
    assert!(!err.message.contains("ab"));
}

#[test]
fn verify_receipt_without_receipt_signers_is_refused() {
    let kernel = Case::new().kernel;
    let error = kernel
        .verify_receipt(&serde_json::to_vec(&signed_receipt(9)).unwrap())
        .unwrap_err();
    assert_eq!(error.code, "receipt_signers_unconfigured");
}

#[test]
fn receipt_signed_by_a_capability_issuer_key_is_untrusted() {
    let issuer = Keypair::from_seed(&[9; 32]);
    let mut settings = config(&issuer, &store_id());
    settings["receipt_signers"] = json!([Keypair::generate().public_key().to_text()]);
    let kernel = configured(&settings).unwrap();
    let error = kernel
        .verify_receipt(&serde_json::to_vec(&signed_receipt(9)).unwrap())
        .unwrap_err();
    assert_eq!(error.code, "receipt_signer_untrusted");
}

#[test]
fn verify_receipt_pure_allow_path_with_pinned_trusted_signer() {
    let pinned = Keypair::from_seed(&[9; 32]).public_key();
    let receipt = signed_receipt(9);
    let result = receipt_kernel(&pinned)
        .verify_receipt(&serde_json::to_vec(&receipt).unwrap())
        .unwrap();
    assert_eq!(result.receipt_id, receipt.id);
    assert_eq!(result.signer_key_id, pinned.id().to_hex());
    assert!(result.authorized && result.parameter_hash_valid && result.receipt_id_valid);
    assert_eq!(result.decision, "allow");
    assert_eq!(result.receipt_kind, "mediated_decision");
    assert_eq!(result.boundary_class, "prevent");
    assert_eq!(result.result, "Authorized");
}

#[test]
fn verify_receipt_reports_signature_verified_only() {
    let pinned = Keypair::from_seed(&[10; 32]).public_key();
    let result = receipt_kernel(&pinned)
        .verify_receipt(&serde_json::to_vec(&signed_receipt(10)).unwrap())
        .unwrap();
    let value = json!(result);
    assert_eq!(value["verification"], "signature_verified");
    assert!(!value.to_string().contains("pk1."));
    for field in ["ok", "signature_valid", "signer_trusted"] {
        assert!(value.get(field).is_none());
    }
}

#[test]
fn verify_receipt_pure_rejects_untrusted_signer() {
    let kernel = receipt_kernel(&Keypair::generate().public_key());
    assert_eq!(
        kernel
            .verify_receipt(&serde_json::to_vec(&signed_receipt(11)).unwrap())
            .unwrap_err()
            .code,
        "receipt_signer_untrusted"
    );
}

#[test]
fn verify_receipt_pure_rejects_tampered_signature() {
    let pinned = Keypair::from_seed(&[13; 32]).public_key();
    let mut receipt = signed_receipt(13);
    receipt.signature = signed_receipt(14).signature;
    assert_eq!(
        receipt_kernel(&pinned)
            .verify_receipt(&serde_json::to_vec(&receipt).unwrap())
            .unwrap_err()
            .code,
        "receipt_signature_invalid"
    );
}

#[test]
fn receipt_with_one_body_byte_changed_is_refused() {
    let pinned = Keypair::from_seed(&[13; 32]).public_key();
    let mut receipt = signed_receipt(13);
    receipt.tool_name = "ech0".into();
    assert_eq!(
        receipt_kernel(&pinned)
            .verify_receipt(&serde_json::to_vec(&receipt).unwrap())
            .unwrap_err()
            .code,
        "receipt_signature_invalid"
    );
}

#[test]
fn verify_receipt_pure_rejects_malformed_envelope() {
    let kernel = receipt_kernel(&Keypair::generate().public_key());
    assert_eq!(
        kernel.verify_receipt(b"{").unwrap_err().code,
        "invalid_receipt_envelope"
    );
}

const RECEIPT_RECORD_SCHEMA: &str = "receipt/record.schema.json";

fn repo_fixture(relative: &str) -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(relative);
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture exists"))
        .expect("fixture parses")
}

fn receipt_vector_cases() -> std::vec::Vec<serde_json::Value> {
    repo_fixture("tests/bindings/vectors/receipt/v1.json")["cases"]
        .as_array()
        .expect("receipt vector cases")
        .clone()
}

fn inject_once(text: &str, anchor: &str, inserted: &str) -> String {
    assert_eq!(text.matches(anchor).count(), 1, "anchor {anchor}");
    text.replacen(anchor, &std::format!("{anchor}{inserted}"), 1)
}

#[test]
fn verify_receipt_pure_rejects_raw_duplicate_key_receipts_at_original_bytes() {
    let corpus = repo_fixture("tests/bindings/fixtures/protocol-primitives-v1.json");
    let valid = corpus["cases"]
        .as_array()
        .expect("cases array")
        .iter()
        .find(|case| case["name"] == "receipt-internal-origin")
        .expect("valid receipt case");
    assert_eq!(valid["valid"], serde_json::json!(true));
    let mut rejected = std::vec::Vec::new();
    for case in corpus["raw_cases"].as_array().expect("raw_cases array") {
        if case["schema_file"] != RECEIPT_RECORD_SCHEMA {
            continue;
        }
        let name = case["name"].as_str().expect("raw case name");
        let text = case["instance_text"]
            .as_str()
            .expect("raw case instance_text");
        let collapsed: serde_json::Value = serde_json::from_str(text).expect("raw case is JSON");
        assert_eq!(collapsed, valid["instance"], "raw case {name} collapses");
        let kernel = receipt_kernel(&corpus_signer());

        for envelope in [
            serde_json::to_vec(&collapsed).unwrap(),
            serde_json::to_vec_pretty(&collapsed).unwrap(),
            chio_core_types::canonical_json_bytes(&collapsed).unwrap(),
        ] {
            let result = kernel.verify_receipt(&envelope);
            assert!(
                result.is_ok(),
                "valid corpus receipt {name} must decode: {result:?}"
            );
        }

        match kernel.verify_receipt(text.as_bytes()) {
            Err(error) => assert_eq!(error.code, "invalid_receipt_envelope", "raw case {name}"),
            Ok(result) => panic!("raw case {name} with duplicate keys was decoded: {result:?}"),
        }
        rejected.push(name.to_string());
    }
    assert_eq!(
        rejected,
        ["receipt-duplicate-id", "receipt-duplicate-parameter"]
    );
}

#[test]
fn verify_receipt_pure_rejects_duplicate_keys_in_a_validly_signed_receipt() {
    let kernel = receipt_kernel(&Keypair::from_seed(&[15; 32]).public_key());
    let receipt = json!(signed_receipt(15));
    let compact = receipt.to_string();
    assert!(
        kernel
            .verify_receipt(compact.as_bytes())
            .unwrap()
            .authorized
    );

    for (label, forged) in [
        (
            "nested action.parameters",
            inject_once(&compact, r#""parameters":{"#, r#""path":"/etc/shadow","#),
        ),
        (
            "nested metadata",
            inject_once(&compact, r#""metadata":{"#, r#""surface":"forged","#),
        ),
        (
            "top-level tool_name",
            compact.replacen('{', r#"{"tool_name":"shell_exec","#, 1),
        ),
    ] {
        let collapsed: serde_json::Value = serde_json::from_str(&forged).unwrap();
        assert_eq!(collapsed, receipt, "{label} collapses last-wins");
        match kernel.verify_receipt(forged.as_bytes()) {
            Err(error) => assert_eq!(error.code, "invalid_receipt_envelope", "{label}"),
            Ok(result) => panic!("duplicate {label} key was decoded: {result:?}"),
        }
    }
}

// The receipt corpus generator (chio-binding-helpers/tests/vector_fixtures.rs)
// uses this public test key. Never resolve a signer from an envelope.
fn corpus_signer() -> PublicKey {
    Keypair::from_seed(&[7; 32]).public_key()
}

#[test]
fn verify_receipt_pure_matches_receipt_binding_vectors_natively() {
    let pinned = corpus_signer();
    let kernel = receipt_kernel(&pinned);
    for case in receipt_vector_cases() {
        let id = case["id"].as_str().unwrap();
        let expected = &case["expected"];
        for envelope in [
            serde_json::to_vec(&case["receipt"]).unwrap(),
            serde_json::to_vec_pretty(&case["receipt"]).unwrap(),
        ] {
            let result = kernel.verify_receipt(&envelope);
            if expected["signature_valid"] == true
                && expected["parameter_hash_valid"] == true
                && expected["receipt_id_valid"] == true
            {
                let result = json!(result
                    .expect("wave 8 requires a signed receipt from the pinned corpus producer"));
                assert_eq!(result["verification"], "signature_verified");
                assert_eq!(result["signer_key_id"], pinned.id().to_hex());
                assert_eq!(result["receipt_id"], case["receipt"]["id"]);
                for field in [
                    "decision",
                    "receipt_kind",
                    "boundary_class",
                    "result",
                    "receipt_id_valid",
                    "parameter_hash_valid",
                ] {
                    assert_eq!(result[field], expected[field], "vector {id} field {field}");
                }
                assert_eq!(result["authorized"], expected["result"] == "Authorized");
            } else {
                assert_eq!(
                    result.unwrap_err().code,
                    "receipt_signature_invalid",
                    "vector {id}"
                );
            }
        }
    }
}

#[test]
fn verify_receipt_pure_accepts_full_width_integers_and_nested_parameters() {
    let mut seed = [17u8; 32];
    let kernel = receipt_kernel(&Keypair::from_seed(&seed).public_key());
    let parameters = serde_json::json!({
        "limits": {"max": u64::MAX, "min": i64::MIN, "zero": 0},
        "nested": [{"path": "/workspace/a", "flags": [true, false, null]}, [1, [2, [3]]]],
        "ratio": 0.25,
        "unicode": "caf\u{e9} \u{2028}",
    });
    let mut body = signable_body().unwrap();
    body.timestamp = u64::MAX;
    body.action = ToolCallAction::from_parameters(parameters).unwrap();
    body.metadata = Some(serde_json::json!({"sequence": u64::MAX, "window": {"offset": i64::MIN}}));
    let receipt = sign_receipt_relaying_trusted_body_pure(
        SignReceiptRequestJson {
            body,
            canonical_content: None,
        },
        &mut seed,
    )
    .unwrap();

    for envelope in [
        serde_json::to_vec(&receipt).unwrap(),
        serde_json::to_vec_pretty(&receipt).unwrap(),
    ] {
        assert!(std::str::from_utf8(&envelope)
            .unwrap()
            .contains("18446744073709551615"));
        let result = kernel
            .verify_receipt(&envelope)
            .expect("full-width signed receipt decodes");
        assert_eq!(result.verification, "signature_verified");
        assert!(result.parameter_hash_valid);
        assert!(result.receipt_id_valid);
        assert_eq!(result.receipt_id, receipt.id);
    }
}
