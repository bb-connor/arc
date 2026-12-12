//! Restriction admission on the HTTP authority projection, driven by the
//! shared `capability/restrictions-v1.json` vectors and by tokens built here.

use super::route_restrictions::enforced_by_presented_token_match;
use super::*;
use chio_core_types::capability::{
    attenuation::{DelegationLink, DelegationLinkBody},
    restriction::CapabilityRestriction,
    scope::{Constraint, MonetaryAmount},
};
use std::collections::BTreeSet;

use chio_test_support::prelude::*;

const RESTRICTION_VECTORS: &str =
    include_str!("../../../../../tests/bindings/vectors/capability/restrictions-v1.json");

fn vectors() -> Value {
    serde_json::from_str(RESTRICTION_VECTORS).test_unwrap()
}

fn vector_issuer() -> PublicKey {
    let vectors = vectors();
    let issuer = vectors["issuer_public_key_hex"].as_str().test_unwrap();
    PublicKey::from_hex(issuer).test_unwrap()
}

fn vector_case(id: &str) -> Value {
    vectors()["cases"]
        .as_array()
        .test_unwrap()
        .iter()
        .find(|case| case["id"] == id)
        .cloned()
        .test_unwrap()
}

fn vector_capability_json(id: &str) -> String {
    serde_json::to_string(&vector_case(id)["capability"]).test_unwrap()
}

fn caller() -> CallerIdentity {
    CallerIdentity {
        subject: "tester".to_string(),
        auth_method: crate::AuthMethod::Anonymous,
        verified: false,
        tenant: None,
        agent_id: None,
    }
}

fn authority_trusting(issuer: PublicKey) -> HttpAuthority {
    HttpAuthority::new_ephemeral_with_approval_store_and_trusted_issuers(
        Keypair::generate(),
        "policy-hash".to_string(),
        Arc::new(InMemoryApprovalStore::new()),
        vec![issuer],
    )
}

/// Evaluate `capability` on a deny-by-default proxy route. The projection
/// names the HTTP authority tool, so grant admission sees a named tool.
fn evaluate_on_proxy_route(authority: &HttpAuthority, capability: &str) -> HttpAuthorityEvaluation {
    let query = HashMap::new();
    authority
        .evaluate(HttpAuthorityInput {
            request_id: "req-restriction-proxy".to_string(),
            method: HttpMethod::Post,
            route_pattern: "/pets".to_string(),
            path: "/pets",
            query: &query,
            caller: caller(),
            body_hash: Some("abc".to_string()),
            body_length: 3,
            session_id: None,
            capability_id_hint: None,
            presented_capability: Some(capability),
            requested_tool_server: None,
            requested_tool_name: None,
            requested_arguments: None,
            model_metadata: None,
            unsupported_authorization_extension: None,
            execution_nonce: None,
            policy: HttpAuthorityPolicy::DenyByDefault,
        })
        .test_unwrap()
}

/// Evaluate `capability` on a session-allow route with no tool named.
fn evaluate_without_named_tool(
    authority: &HttpAuthority,
    capability: &str,
) -> HttpAuthorityEvaluation {
    let query = HashMap::new();
    authority
        .evaluate(HttpAuthorityInput {
            request_id: "req-restriction-session".to_string(),
            method: HttpMethod::Get,
            route_pattern: "/pets".to_string(),
            path: "/pets",
            query: &query,
            caller: caller(),
            body_hash: None,
            body_length: 0,
            session_id: Some("session-1".to_string()),
            capability_id_hint: None,
            presented_capability: Some(capability),
            requested_tool_server: None,
            requested_tool_name: None,
            requested_arguments: None,
            model_metadata: None,
            unsupported_authorization_extension: None,
            execution_nonce: None,
            policy: HttpAuthorityPolicy::SessionAllow,
        })
        .test_unwrap()
}

fn denial_details(result: &HttpAuthorityEvaluation) -> String {
    assert!(
        result.verdict.is_denied(),
        "expected a denial, got {:?}",
        result.verdict
    );
    result
        .receipt
        .evidence
        .iter()
        .filter_map(|evidence| evidence.details.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_refused_with(result: &HttpAuthorityEvaluation, code: &str) {
    let details = denial_details(result);
    assert!(
        details.contains(&format!("{code}: ")),
        "expected reason code {code}, got {details}"
    );
    assert!(result.receipt.capability_id.is_none());
}

fn grant(server_id: &str, tool_name: &str) -> ToolGrant {
    ToolGrant {
        server_id: server_id.to_string(),
        tool_name: tool_name.to_string(),
        operations: vec![Operation::Invoke],
        constraints: Vec::new(),
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    }
}

fn http_authority_grant() -> ToolGrant {
    grant(HTTP_AUTHORITY_SERVER_ID, HTTP_AUTHORITY_TOOL_NAME)
}

fn signed_token(
    issuer: &Keypair,
    subject: &PublicKey,
    id: &str,
    scope: ChioScope,
    delegation_chain: Vec<DelegationLink>,
) -> CapabilityToken {
    let now = chrono::Utc::now().timestamp() as u64;
    CapabilityToken::sign(
        CapabilityTokenBody {
            id: id.to_string(),
            issuer: issuer.public_key(),
            subject: subject.clone(),
            scope,
            issued_at: now.saturating_sub(60),
            expires_at: now + 3600,
            delegation_chain,
            aggregate_invocation_budget: None,
        },
        issuer,
    )
    .test_unwrap()
}

fn scope_of(grants: Vec<ToolGrant>) -> ChioScope {
    ChioScope {
        grants,
        ..ChioScope::default()
    }
}

/// A link whose `delegator` names `delegator` but whose signature was made by
/// `forger`.
fn forged_link(capability_id: &str, delegator: &Keypair, delegatee: &PublicKey) -> DelegationLink {
    let forger = Keypair::generate();
    let mut link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: capability_id.to_string(),
            delegator: forger.public_key(),
            delegatee: delegatee.clone(),
            attenuations: Vec::new(),
            timestamp: chrono::Utc::now().timestamp() as u64 - 30,
            scope_hash: None,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &forger,
    )
    .test_unwrap();
    link.delegator = delegator.public_key();
    link
}

/// Every test-side constraint kind with one instance. The match in
/// [`constraint_kind`] is exhaustive, so a new [`Constraint`] variant does not
/// compile until it is listed here and classified by the route.
fn every_constraint_kind() -> Vec<Constraint> {
    use chio_core_types::capability::scope::{
        ContentReviewTier, FindingPurchaseMarkerV1, FindingRecoveryMarkerV1,
        FindingSettlementSelector, ModelSafetyTier, SqlOperationClass,
    };
    use chio_core_types::capability::{
        governance::GovernedAutonomyTier, runtime_attestation::RuntimeAssuranceTier,
    };
    let digest = "ab".repeat(32);
    vec![
        Constraint::PathPrefix("/srv".to_string()),
        Constraint::DomainExact("example.com".to_string()),
        Constraint::DomainGlob("*.example.com".to_string()),
        Constraint::RegexMatch("^a$".to_string()),
        Constraint::MaxLength(10),
        Constraint::MaxArgsSize(10),
        Constraint::GovernedIntentRequired,
        Constraint::RequireApprovalAbove { threshold_units: 1 },
        Constraint::RequireCumulativeApprovalAbove {
            threshold: MonetaryAmount {
                units: 1,
                currency: "USD".to_string(),
            },
            approval_budget_id: "budget".to_string(),
            approval_budget_epoch: 0,
            cumulative_approval_root_binding: None,
        },
        Constraint::SellerExact("seller".to_string()),
        Constraint::MinimumRuntimeAssurance(RuntimeAssuranceTier::Attested),
        Constraint::MinimumAutonomyTier(GovernedAutonomyTier::Delegated),
        Constraint::Custom("key".to_string(), "value".to_string()),
        Constraint::TableAllowlist(vec!["t".to_string()]),
        Constraint::ColumnDenylist(vec!["t.c".to_string()]),
        Constraint::MaxRowsReturned(1),
        Constraint::OperationClass(SqlOperationClass::ReadOnly),
        Constraint::AudienceAllowlist(vec!["a".to_string()]),
        Constraint::ContentReviewTier(ContentReviewTier::Strict),
        Constraint::MaxTransactionAmountUsd("1.00".to_string()),
        Constraint::RequireDualApproval(true),
        Constraint::ModelConstraint {
            allowed_model_ids: vec!["m".to_string()],
            min_safety_tier: Some(ModelSafetyTier::Standard),
        },
        Constraint::MemoryStoreAllowlist(vec!["s".to_string()]),
        Constraint::MemoryWriteDenyPatterns(vec!["x".to_string()]),
        Constraint::OutputDigestSha256(digest.clone()),
        Constraint::RequireFindingPurchase(Box::new(FindingPurchaseMarkerV1 {
            finding_id: "f".to_string(),
            listing_id: "l".to_string(),
            settlement: FindingSettlementSelector::LocalReversibleHold,
        })),
        Constraint::RequireFindingRecovery(Box::new(FindingRecoveryMarkerV1 {
            recovery_id: digest,
            finding_id: "f".to_string(),
            listing_id: "l".to_string(),
            original_capability_id: "c".to_string(),
            original_delivery_receipt_id: "r".to_string(),
            purchase_key: "p".to_string(),
            max_recoveries: 1,
        })),
    ]
}

/// Wire kind of a constraint. Exhaustive on purpose: see
/// [`every_constraint_kind`].
fn constraint_kind(constraint: &Constraint) -> &'static str {
    match constraint {
        Constraint::PathPrefix(_) => "path_prefix",
        Constraint::DomainExact(_) => "domain_exact",
        Constraint::DomainGlob(_) => "domain_glob",
        Constraint::RegexMatch(_) => "regex_match",
        Constraint::MaxLength(_) => "max_length",
        Constraint::MaxArgsSize(_) => "max_args_size",
        Constraint::GovernedIntentRequired => "governed_intent_required",
        Constraint::RequireApprovalAbove { .. } => "require_approval_above",
        Constraint::RequireCumulativeApprovalAbove { .. } => "require_cumulative_approval_above",
        Constraint::SellerExact(_) => "seller_exact",
        Constraint::MinimumRuntimeAssurance(_) => "minimum_runtime_assurance",
        Constraint::MinimumAutonomyTier(_) => "minimum_autonomy_tier",
        Constraint::Custom(_, _) => "custom",
        Constraint::TableAllowlist(_) => "table_allowlist",
        Constraint::ColumnDenylist(_) => "column_denylist",
        Constraint::MaxRowsReturned(_) => "max_rows_returned",
        Constraint::OperationClass(_) => "operation_class",
        Constraint::AudienceAllowlist(_) => "audience_allowlist",
        Constraint::ContentReviewTier(_) => "content_review_tier",
        Constraint::MaxTransactionAmountUsd(_) => "max_transaction_amount_usd",
        Constraint::RequireDualApproval(_) => "require_dual_approval",
        Constraint::ModelConstraint { .. } => "model_constraint",
        Constraint::MemoryStoreAllowlist(_) => "memory_store_allowlist",
        Constraint::MemoryWriteDenyPatterns(_) => "memory_write_deny_patterns",
        Constraint::OutputDigestSha256(_) => "output_digest_sha256",
        Constraint::RequireFindingPurchase(_) => "require_finding_purchase",
        Constraint::RequireFindingRecovery(_) => "require_finding_recovery",
    }
}

#[test]
fn every_restriction_member_and_unenforced_constraint_kind_has_a_vector() {
    let vectors = vectors();
    let members: Vec<CapabilityRestriction> =
        serde_json::from_value(vectors["restriction_members"].clone()).test_unwrap();
    assert_eq!(
        members,
        CapabilityRestriction::ALL.to_vec(),
        "restriction_members must list every CapabilityRestriction in order"
    );

    let cases = vectors["cases"].as_array().test_unwrap();
    let mut covered_members = BTreeSet::new();
    let mut covered_kinds = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for case in cases {
        let id = case["id"].as_str().test_unwrap();
        assert!(ids.insert(id.to_string()), "duplicate vector id {id}");
        // An unknown member name fails to decode here.
        let listed: Vec<CapabilityRestriction> =
            serde_json::from_value(case["restrictions"].clone()).test_unwrap();
        let token: CapabilityToken =
            serde_json::from_value(case["capability"].clone()).test_unwrap();
        assert_eq!(
            listed,
            CapabilityRestriction::present_in_token(&token),
            "vector {id} must list exactly the members its token carries"
        );
        covered_members.extend(listed);
        if let Some(kind) = case["constraint_kind"].as_str() {
            let constraints: Vec<&Constraint> = token
                .scope
                .grants
                .iter()
                .flat_map(|grant| grant.constraints.iter())
                .collect();
            assert_eq!(constraints.len(), 1, "vector {id} carries one constraint");
            assert_eq!(constraint_kind(constraints[0]), kind, "vector {id}");
            covered_kinds.insert(kind.to_string());
        }
    }

    for member in CapabilityRestriction::ALL {
        assert!(
            covered_members.contains(&member),
            "restriction member {member} has no vector"
        );
    }
    for constraint in every_constraint_kind() {
        let kind = constraint_kind(&constraint);
        if !enforced_by_presented_token_match(&constraint) {
            assert!(
                covered_kinds.contains(kind),
                "constraint kind {kind} is not enforced on the HTTP authority route and has no vector"
            );
        }
    }
    assert_eq!(
        every_constraint_kind()
            .iter()
            .map(constraint_kind)
            .collect::<BTreeSet<_>>()
            .len(),
        every_constraint_kind().len(),
        "every_constraint_kind lists each kind once"
    );
}

#[test]
fn restriction_vectors_match_the_http_authority_projection() {
    let authority = authority_trusting(vector_issuer());
    let vectors = vectors();
    for case in vectors["cases"].as_array().test_unwrap() {
        let id = case["id"].as_str().test_unwrap();
        let capability = serde_json::to_string(&case["capability"]).test_unwrap();
        let expect = &case["expect"]["http_authority"];
        for result in [
            evaluate_on_proxy_route(&authority, &capability),
            evaluate_without_named_tool(&authority, &capability),
        ] {
            match expect["verdict"].as_str().test_unwrap() {
                "allow" => assert!(
                    result.verdict.is_allowed(),
                    "vector {id}: expected allow, got {:?}",
                    result.verdict
                ),
                "refuse" => {
                    let code = expect["reason_code"].as_str().test_unwrap();
                    let details = denial_details(&result);
                    assert!(
                        details.contains(&format!("{code}: ")),
                        "vector {id}: expected {code}, got {details}"
                    );
                }
                other => panic!("vector {id}: unknown verdict {other}"),
            }
        }
    }
}

#[test]
fn forged_link_signed_by_a_non_delegator_and_appended_to_a_genuine_token_is_refused() {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let delegator = Keypair::generate();
    let authority = authority_trusting(issuer.public_key());
    let genuine = signed_token(
        &issuer,
        &subject.public_key(),
        "cap-genuine",
        scope_of(vec![http_authority_grant()]),
        Vec::new(),
    );
    let link = forged_link("cap-parent", &delegator, &subject.public_key());

    // Appended after issuance: the issuer signature no longer covers the body.
    let mut appended = serde_json::to_value(&genuine).test_unwrap();
    appended["delegation_chain"] = serde_json::to_value(vec![link.clone()]).test_unwrap();
    let appended = serde_json::to_string(&appended).test_unwrap();
    let result = evaluate_on_proxy_route(&authority, &appended);
    assert!(denial_details(&result).contains("capability signature verification failed"));
    assert!(result.receipt.capability_id.is_none());

    // Signed into the token by a trusted issuer: the forged link is refused
    // before any grant is weighed.
    let resigned = signed_token(
        &issuer,
        &subject.public_key(),
        "cap-resigned",
        scope_of(vec![http_authority_grant()]),
        vec![link],
    );
    let resigned = serde_json::to_string(&resigned).test_unwrap();
    assert_refused_with(
        &evaluate_on_proxy_route(&authority, &resigned),
        DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE,
    );
    assert_refused_with(
        &evaluate_without_named_tool(&authority, &resigned),
        DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE,
    );

    // The shared vector carries the same shape.
    let authority = authority_trusting(vector_issuer());
    assert_refused_with(
        &evaluate_on_proxy_route(
            &authority,
            &vector_capability_json("delegation-chain-forged-link"),
        ),
        DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE,
    );
}

#[test]
fn delegated_token_whose_final_delegatee_is_not_the_subject_is_refused() {
    let authority = authority_trusting(vector_issuer());
    let capability = vector_capability_json("delegation-chain-wrong-final-delegatee");
    assert_refused_with(
        &evaluate_on_proxy_route(&authority, &capability),
        DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE,
    );
    // A genuine chain is refused too: the route cannot admit the sibling
    // budget share or check ancestor lineage.
    assert_refused_with(
        &evaluate_on_proxy_route(&authority, &vector_capability_json("delegation-chain")),
        DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE,
    );
}

#[test]
fn presented_token_aggregate_budget_is_charged_or_refused() {
    // The projection holds no counter for the presented token, so the budget
    // is refused here; the mediated route charges it.
    let authority = authority_trusting(vector_issuer());
    let capability = vector_capability_json("aggregate-invocation-budget");
    for result in [
        evaluate_on_proxy_route(&authority, &capability),
        evaluate_without_named_tool(&authority, &capability),
    ] {
        assert_refused_with(&result, RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE);
        assert!(denial_details(&result).contains("aggregate_invocation_budget"));
    }
}

#[test]
fn presented_grant_max_invocations_is_charged_or_refused() {
    let issuer = Keypair::generate();
    let authority = authority_trusting(issuer.public_key());
    let limited = |mut grant: ToolGrant| {
        grant.max_invocations = Some(1);
        grant
    };
    let capability = signed_token(
        &issuer,
        &issuer.public_key(),
        "cap-max-invocations",
        scope_of(vec![limited(http_authority_grant())]),
        Vec::new(),
    );
    let capability = serde_json::to_string(&capability).test_unwrap();
    // A second presentation is refused the same way: nothing was charged.
    for _ in 0..2 {
        let result = evaluate_on_proxy_route(&authority, &capability);
        assert_refused_with(&result, RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE);
        assert!(denial_details(&result).contains("max_invocations"));
    }
}

#[test]
fn presented_grant_cost_limits_are_refused() {
    let issuer = Keypair::generate();
    let authority = authority_trusting(issuer.public_key());
    let usd = |units| MonetaryAmount {
        units,
        currency: "USD".to_string(),
    };
    let mut per_call = http_authority_grant();
    per_call.max_cost_per_invocation = Some(usd(10));
    let mut total = http_authority_grant();
    total.max_total_cost = Some(usd(100));
    for (grant, member) in [
        (per_call, "max_cost_per_invocation"),
        (total, "max_total_cost"),
    ] {
        let capability = signed_token(
            &issuer,
            &issuer.public_key(),
            "cap-cost",
            scope_of(vec![grant]),
            Vec::new(),
        );
        let capability = serde_json::to_string(&capability).test_unwrap();
        let result = evaluate_on_proxy_route(&authority, &capability);
        assert_refused_with(&result, RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE);
        assert!(denial_details(&result).contains(member));
    }
}

#[test]
fn deferred_restriction_on_the_proxy_route_is_refused() {
    let issuer = Keypair::generate();
    let authority = authority_trusting(issuer.public_key());
    for constraint in every_constraint_kind() {
        let kind = constraint_kind(&constraint);
        let mut matched = http_authority_grant();
        matched.constraints = vec![constraint.clone()];
        let capability = signed_token(
            &issuer,
            &issuer.public_key(),
            "cap-deferred",
            scope_of(vec![matched]),
            Vec::new(),
        );
        let capability = serde_json::to_string(&capability).test_unwrap();
        let result = evaluate_on_proxy_route(&authority, &capability);
        if enforced_by_presented_token_match(&constraint) {
            // Enforced by the scope match itself; it never reaches an allow
            // through this route's restriction refusal.
            if result.verdict.is_denied() {
                assert!(
                    !denial_details(&result).contains(RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE),
                    "{kind} is enforced by the scope match and must not be refused as unenforced"
                );
            }
        } else {
            assert_refused_with(&result, RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE);
        }
    }
}

#[test]
fn deferred_restriction_on_a_grant_for_another_tool_is_weighed_only_without_a_named_tool() {
    let issuer = Keypair::generate();
    let authority = authority_trusting(issuer.public_key());
    let mut other = grant("math", "double");
    other.constraints = vec![Constraint::GovernedIntentRequired];
    let capability = signed_token(
        &issuer,
        &issuer.public_key(),
        "cap-sibling",
        scope_of(vec![http_authority_grant(), other]),
        Vec::new(),
    );
    let capability = serde_json::to_string(&capability).test_unwrap();

    // The proxy route names the HTTP authority tool; the sibling grant cannot
    // be selected for it.
    let named = evaluate_on_proxy_route(&authority, &capability);
    assert!(named.verdict.is_allowed(), "{:?}", named.verdict);

    // With no tool named, any grant could be the one relied on.
    assert_refused_with(
        &evaluate_without_named_tool(&authority, &capability),
        RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE,
    );
}

#[test]
fn wildcard_grant_with_a_deferred_restriction_is_refused_for_a_named_tool() {
    let issuer = Keypair::generate();
    let authority = authority_trusting(issuer.public_key());
    let mut wildcard = grant("*", "*");
    wildcard.constraints = vec![Constraint::RequireApprovalAbove { threshold_units: 1 }];
    let capability = signed_token(
        &issuer,
        &issuer.public_key(),
        "cap-wildcard",
        scope_of(vec![http_authority_grant(), wildcard]),
        Vec::new(),
    );
    let capability = serde_json::to_string(&capability).test_unwrap();
    assert_refused_with(
        &evaluate_on_proxy_route(&authority, &capability),
        RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE,
    );
}

#[test]
fn dpop_required_grant_is_refused_on_the_projection() {
    let issuer = Keypair::generate();
    let authority = authority_trusting(issuer.public_key());
    let mut bound = http_authority_grant();
    bound.dpop_required = Some(true);
    let capability = signed_token(
        &issuer,
        &issuer.public_key(),
        "cap-dpop",
        scope_of(vec![bound]),
        Vec::new(),
    );
    let capability = serde_json::to_string(&capability).test_unwrap();
    let result = evaluate_on_proxy_route(&authority, &capability);
    assert_refused_with(&result, RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE);
    assert!(denial_details(&result).contains("dpop_required"));

    // An explicit `false` is no restriction.
    let mut unbound = http_authority_grant();
    unbound.dpop_required = Some(false);
    let capability = signed_token(
        &issuer,
        &issuer.public_key(),
        "cap-dpop-false",
        scope_of(vec![unbound]),
        Vec::new(),
    );
    let capability = serde_json::to_string(&capability).test_unwrap();
    assert!(evaluate_on_proxy_route(&authority, &capability)
        .verdict
        .is_allowed());
}

#[test]
fn route_refusal_starts_with_its_reason_code() {
    let token: CapabilityToken =
        serde_json::from_value(vector_case("caveats")["capability"].clone()).test_unwrap();
    let refusal = route_restrictions::refuse_unenforced_token_restrictions(&token)
        .test_expect_err("a caveat is refused");
    let rendered = refusal.to_string();
    assert!(rendered.starts_with("restriction_not_enforced_on_this_route: caveats: "));
    assert!(rendered.ends_with("present it to the kernel-mediated /v1/evaluate route"));
}
